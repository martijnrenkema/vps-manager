#!/bin/bash
# =============================================================================
# VPS Backup Script
# Backs up restorable VPS data: site content, databases, web/server config,
# cron/systemd metadata, and checksums for NAS verification.
# Runs daily via cron: 0 3 * * * root /usr/local/bin/vps-backup.sh
# =============================================================================

set -Eeuo pipefail
umask 027
# Jobs in /etc/cron.d get PATH=/usr/bin:/bin, which lacks runuser.
export PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"

BACKUP_ENV="${BACKUP_ENV:-/var/www/vps-manager/data/.backup_env}"
# Load overrides first: the defaults below are derived from each other
# (SKIP_CONFIG_DIRS from SKIP_DIRS, CHECKSUM_FILE from BACKUP_DIR), so values
# set in $BACKUP_ENV must be known before those are computed.
if [ -f "$BACKUP_ENV" ]; then
    # shellcheck disable=SC1090
    source "$BACKUP_ENV"
fi

BACKUP_DIR="${BACKUP_DIR:-/var/backups/vps}"
DATE=$(date +%Y%m%d)
RETENTION_DAYS="${RETENTION_DAYS:-7}"
CHECKSUM_FILE="$BACKUP_DIR/checksums_$DATE.sha256"
LOG="${LOG:-/var/log/vps-backup.log}"
WEBHOOK_URL="${WEBHOOK_URL:-http://127.0.0.1:5050/api/backup/webhook}"
WWW_DIR="${WWW_DIR:-/var/www}"
LOCK_FILE="$BACKUP_DIR/.vps-backup.lock"
# Optional: user that may read the backups (for the rsync pull from the NAS).
# Empty = no chown, backups stay owned by root.
BACKUP_READ_USER="${BACKUP_READ_USER:-}"
# The manager's data/ is NOT in git (config.json with 2FA secret,
# .secret_key, VAPID keys) so it must be included in the backup even
# though the manager directory itself is skipped.
MANAGER_DATA_DIR="${MANAGER_DATA_DIR:-/var/www/vps-manager/data}"

# Directories in /var/www that are not backup targets.
# vps-manager is redeployable from git; its data/ is backed up separately
# via MANAGER_DATA_DIR. Override SKIP_DIRS if your deploy dir has another name.
SKIP_DIRS="${SKIP_DIRS:-html vps-manager}"
SKIP_CONFIG_DIRS="${SKIP_CONFIG_DIRS:-$SKIP_DIRS}"

# Data of apps that live outside $WWW_DIR (e.g. a self-hosted tool in /opt).
# Both are space-separated lists of absolute paths.
# EXTRA_SQLITE_DBS: SQLite databases, snapshotted to databases/.
# EXTRA_CONFIG_PATHS: files or directories, packed into configs/extra_DATE.tar.gz.
EXTRA_SQLITE_DBS="${EXTRA_SQLITE_DBS:-}"
EXTRA_CONFIG_PATHS="${EXTRA_CONFIG_PATHS:-}"

WEBHOOK_SECRET="${WEBHOOK_SECRET:-}"

# Problems that must not stop the run (the sites still get backed up) but do
# turn the final report into a failure.
WARNINGS=""
add_warning() {
    WARNINGS="$WARNINGS; $1"
    echo "$(date): WARNING: $1" >> "$LOG"
}

mkdir -p "$BACKUP_DIR/databases" "$BACKUP_DIR/configs" "$BACKUP_DIR/sites" "$(dirname "$LOG")"

json_escape() {
    # -I: never import modules from the current directory (this runs as root)
    python3 -I -c 'import json,sys; print(json.dumps(sys.stdin.read().strip()))'
}

webhook_secret_config() {
    # curl config syntax: a quoted value, with \ and " escaped; newlines dropped
    local v
    v=$(printf '%s' "$WEBHOOK_SECRET" | tr -d '\r\n')
    v=${v//\\/\\\\}
    v=${v//\"/\\\"}
    printf 'header = "X-Webhook-Secret: %s"\n' "$v"
}

report_status() {
    local status="$1"
    local details="$2"
    [ -n "$WEBHOOK_SECRET" ] || return 0
    local escaped
    escaped=$(printf '%s' "$details" | json_escape)
    # The secret goes to curl as a config file on stdin (-K -), not as a
    # command-line argument, where every local user could read it in `ps`.
    # -K - works on all curl versions (unlike -H @file, which needs >= 7.55).
    # "source" keeps this run apart from the NAS pull on the dashboard.
    # --max-time: a dashboard that accepts the connection but never answers kept
    # this run (and its lock) alive forever, so no later backup ran either.
    webhook_secret_config | curl -fsS -K - --max-time 30 --retry 2 --retry-delay 5 --retry-connrefused \
        -X POST "$WEBHOOK_URL" \
        -H "Content-Type: application/json" \
        -d "{\"status\": \"$status\", \"source\": \"vps\", \"details\": $escaped}" > /dev/null 2>>"$LOG" \
        || echo "$(date): WARNING: could not report '$status' to the dashboard" >> "$LOG"
}

report_failure() {
    local err_msg="Backup failed at line $1: $2"
    echo "$(date): $err_msg" >> "$LOG"
    report_status "failure" "$err_msg"
}
trap 'report_failure $LINENO "$BASH_COMMAND"' ERR

# Append mode: the lock file's mtime is the start time of the run holding it.
exec 9>>"$LOCK_FILE"
if ! flock -n 9; then
    echo "$(date): Backup already running, exiting" >> "$LOG"
    # Two overlapping starts are harmless, a run that hangs is not: until it
    # ends no backup is made at all.
    if [ -n "$(find "$LOCK_FILE" -mmin +360 2>/dev/null)" ]; then
        report_status "failure" "Backup skipped: the run started at $(date -r "$LOCK_FILE" '+%Y-%m-%d %H:%M') is still running"
    fi
    exit 1
fi
touch "$LOCK_FILE"

# A symlinked web root: find does not descend into a symlink argument
[ ! -d "$WWW_DIR" ] || WWW_DIR=$(readlink -f "$WWW_DIR")

find_www() {
    # find below $WWW_DIR (first argument = maxdepth), including site
    # directories that are a symlink to another disk. Links to another site in
    # $WWW_DIR are skipped: those files are found under their real name.
    # `|| true`: a directory that vanishes during the scan is not an error, and
    # the ERR trap also fires inside < <(...).
    local depth="$1" link target
    shift
    {
        find "$WWW_DIR" -maxdepth "$depth" "$@"
        for link in "$WWW_DIR"/*; do
            [ -L "$link" ] && [ -d "$link" ] || continue
            target=$(readlink -f "$link")
            case "$target/" in "$WWW_DIR"/*) continue ;; esac
            find "$link/" -maxdepth "$((depth - 1))" "$@"
        done
    } 2>/dev/null || true
}

# Access model: root (and BACKUP_READ_USER, the account the NAS pulls with)
# may read file contents; nobody else.
READ_GROUP=0
READ_USER_OK=0
if [ -n "$BACKUP_READ_USER" ]; then
    if id -u "$BACKUP_READ_USER" >/dev/null 2>&1; then
        READ_USER_OK=1
        # Primary group instead of assuming a group named like the user
        READ_GROUP=$(id -gn "$BACKUP_READ_USER")
    else
        echo "$(date): WARNING: BACKUP_READ_USER '$BACKUP_READ_USER' does not exist - backups stay root-only" >> "$LOG"
    fi
fi

secure_dumps() {
    # Called after each section, not only at the end: when a later step stops
    # the run, the NAS must still be able to read the dumps that were made.
    if [ "$READ_USER_OK" -eq 1 ]; then
        chown -R "$BACKUP_READ_USER:$READ_GROUP" "$BACKUP_DIR/databases" "$BACKUP_DIR/configs" 2>/dev/null || true
    fi
    find "$BACKUP_DIR/databases" "$BACKUP_DIR/configs" -type d -exec chmod 750 {} \; 2>/dev/null || true
    find "$BACKUP_DIR/databases" "$BACKUP_DIR/configs" -type f -exec chmod 640 {} + 2>/dev/null || true
}

is_listed() {
    local needle="$1"
    local item
    for item in $2; do
        [ "$item" = "$needle" ] && return 0
    done
    return 1
}

safe_rsync() {
    # Exit 24 ("some files vanished before they could be transferred") is
    # normal on a live site (sessions, cache files); under set -e it aborted
    # the whole backup. Every other non-zero exit is returned to the caller.
    # The caller's filters come first: rsync uses the first one that matches.
    # Composer packages can have a source directory called cache/ (psr/cache).
    local rc=0
    rsync -a --delete --delete-excluded "$@" \
        --include='vendor/**/cache/' \
        --exclude='.git/' \
        --exclude='.hg/' \
        --exclude='.svn/' \
        --exclude='.claude/' \
        --exclude='__pycache__/' \
        --exclude='*.pyc' \
        --exclude='.DS_Store' \
        --exclude='._*' \
        --exclude='node_modules/' \
        --exclude='venv/' \
        --exclude='.venv/' \
        --exclude='.cache/' \
        --exclude='cache/' \
        --exclude='*.log' \
        || rc=$?
    if [ "$rc" -eq 24 ]; then
        echo "$(date): WARNING: files vanished during rsync of ${*: -2:1} (rsync exit 24), continuing" >> "$LOG"
        return 0
    fi
    [ "$rc" -eq 0 ] || echo "$(date): rsync of ${*: -2:1} failed (exit $rc)" >> "$LOG"
    return "$rc"
}

# =============================================================================
# DATABASES - MariaDB and SQLite data
# =============================================================================
SYSTEM_DBS="information_schema|performance_schema|mysql|sys"
DATABASES=""
DB_COUNT=0
# Dumps that the retention below must keep: without a new one, the last good
# dump would otherwise be deleted after RETENTION_DAYS.
KEEP_DUMPS=()
# MariaDB 11+ may install only the mariadb/mariadb-dump names
MYSQL_BIN=$(command -v mysql || command -v mariadb || true)
MYSQLDUMP_BIN=$(command -v mysqldump || command -v mariadb-dump || true)
# Hosts without a MySQL/MariaDB client simply have no databases to dump. But if
# the client IS installed, a failing listing (MariaDB down, missing
# /root/.my.cnf, auth error) must fail the backup: previously `|| true` hid it
# and a run with 0 dumped databases was reported as success.
# That only applies when a LOCAL server exists: hosts with just the client
# (remote database, client-only tooling) log a warning and continue.
# MYSQL_BACKUP=no in .backup_env skips this entirely.
MYSQL_BACKUP="${MYSQL_BACKUP:-auto}"
MYSQL_NOTE=""
local_mysql_server() {
    if command -v systemctl >/dev/null 2>&1; then
        systemctl is-active --quiet mariadb 2>/dev/null && return 0
        systemctl is-active --quiet mysql 2>/dev/null && return 0
        systemctl is-active --quiet mysqld 2>/dev/null && return 0
    fi
    [ -S /run/mysqld/mysqld.sock ] || [ -S /var/run/mysqld/mysqld.sock ] || [ -S /var/lib/mysql/mysql.sock ] && return 0
    # Installed but stopped is still a local server whose data is not backed up
    command -v mariadbd >/dev/null 2>&1 || command -v mysqld >/dev/null 2>&1 \
        || [ -x /usr/sbin/mariadbd ] || [ -x /usr/sbin/mysqld ]
}
if [ "$MYSQL_BACKUP" = "no" ]; then
    :
elif [ -z "$MYSQL_BIN" ] || [ -z "$MYSQLDUMP_BIN" ]; then
    if local_mysql_server; then
        add_warning "MariaDB/MySQL is installed but its client (mysql, mysqldump) is not - no database dumped (set MYSQL_BACKUP=no if that is intended)"
        KEEP_DUMPS=(! -name '*.sql.gz')
    fi
elif db_list=$("$MYSQL_BIN" -N -e "SHOW DATABASES" 2>/dev/null); then
    # grep exits 1 when only system databases exist; that is not an error
    DATABASES=$(printf '%s\n' "$db_list" | grep -Ev "^($SYSTEM_DBS)$" || true)
elif local_mysql_server; then
    # Not a reason to skip the configs and sites as well
    add_warning "could not list MariaDB/MySQL databases (local server down or no credentials in /root/.my.cnf?)"
    KEEP_DUMPS=(! -name '*.sql.gz')
else
    MYSQL_NOTE=" (MySQL client present but no local server - skipped; set MYSQL_BACKUP=no to silence)"
    echo "$(date): WARNING: mysql client found but no local MariaDB/MySQL server - database dump skipped" >> "$LOG"
fi

dump_mariadb() {
    local db="$1" tmp="$2" err
    # --routines/--events: left out by default, so stored procedures, functions
    # and scheduled events were missing after a restore.
    local opts=(--single-transaction --quick --routines --events --max-allowed-packet=512M)

    "$MYSQLDUMP_BIN" "${opts[@]}" "$db" 2>>"$LOG" | gzip -c > "$tmp" && return 0
    "$MYSQLDUMP_BIN" "${opts[@]}" --skip-extended-insert "$db" 2>>"$LOG" | gzip -c > "$tmp" && return 0

    # One object that cannot be dumped (a view on a dropped table, no rights on
    # events): save everything else, but report the dump as incomplete.
    err=$("$MYSQLDUMP_BIN" "${opts[@]}" --force "$db" 2>&1 >"$tmp.sql" | head -n 1 || true)
    if tail -n 5 "$tmp.sql" | grep -q '^-- Dump completed' && gzip -c "$tmp.sql" > "$tmp"; then
        rm -f "$tmp.sql"
        add_warning "dump of $db is incomplete (${err:-unknown error})"
        return 0
    fi
    rm -f "$tmp" "$tmp.sql"
    return 1
}

while IFS= read -r db; do
    [ -n "$db" ] || continue
    tmp="$BACKUP_DIR/databases/${db}_$DATE.sql.gz.tmp"
    dest="$BACKUP_DIR/databases/${db}_$DATE.sql.gz"
    if dump_mariadb "$db" "$tmp" && mv "$tmp" "$dest"; then
        DB_COUNT=$((DB_COUNT + 1))
    else
        add_warning "dump of $db failed"
        KEEP_DUMPS+=(! -name "${db}_*.sql.gz")
    fi
done <<< "$DATABASES"

# Users and grants. The mysql system database is excluded above, so without
# this a restore brings back every table but no DB user or privilege, and no
# site can reach its data. --system=users is MariaDB-only (10.2.37+); on MySQL
# or older MariaDB this logs a warning instead of failing the backup.
if [ -n "$DATABASES" ]; then
    grants_tmp="$BACKUP_DIR/databases/_grants_$DATE.sql.gz.tmp"
    if "$MYSQLDUMP_BIN" --system=users 2>/dev/null | gzip -c > "$grants_tmp"; then
        mv "$grants_tmp" "$BACKUP_DIR/databases/_grants_$DATE.sql.gz"
    else
        rm -f "$grants_tmp"
        echo "$(date): WARNING: could not dump DB users/grants (mysqldump --system=users needs MariaDB)" >> "$LOG"
    fi
fi

# SQLite snapshots. Python's backup API takes a consistent snapshot while the
# app keeps writing; a cp of a live database (certainly one in WAL mode) can be
# corrupt. The snapshot runs as the file's owner: if root opened a WAL database
# while it had no -wal/-shm files, SQLite would create them owned by root and
# the app could no longer write to its own database.
# $3 = gzip writes a compressed copy, otherwise a plain database file.
snapshot_sqlite() {
    local src="$1" dest="$2" compress="${3:-}" owner work rc=0
    owner=$(stat -c %U "$src")
    work=$(mktemp -d)
    chown "$owner" "$work"
    # -I: never import modules from the current directory (may be root)
    # timeout: backup() keeps retrying while an app holds an exclusive lock
    timeout 900 runuser -u "$owner" -- python3 -I - "$src" "$work/snapshot.sqlite" <<'PY' || rc=$?
import sqlite3, sys
src = sqlite3.connect(sys.argv[1])
dst = sqlite3.connect(sys.argv[2])
src.backup(dst)
result = dst.execute("PRAGMA integrity_check").fetchone()[0]
dst.close()
src.close()
if result != "ok":
    sys.exit("integrity_check: " + result)
PY
    # Plain cp (no -p) / gzip: the copy gets today's mtime, otherwise the
    # retention `find -mtime +N -delete` below would remove it in the very
    # run that made it.
    if [ "$rc" -eq 0 ]; then
        if [ "$compress" = gzip ]; then
            { gzip -c "$work/snapshot.sqlite" > "$dest.tmp" && mv "$dest.tmp" "$dest"; } || rc=$?
        else
            { cp "$work/snapshot.sqlite" "$dest.tmp" && mv "$dest.tmp" "$dest"; } || rc=$?
        fi
    fi
    rm -rf "$work"
    rm -f "$dest.tmp"
    return "$rc"
}

# Auto-detect SQLite databases in /var/www. Exclude dependencies and skipped apps.
declare -A sqlite_names=()
while IFS= read -r -d '' dbfile; do
    relative="${dbfile#"$WWW_DIR"/}"
    sitename="${relative%%/*}"
    is_listed "$sitename" "$SKIP_DIRS" && continue

    safename=$(printf '%s' "$relative" | sed 's|/|_|g; s|\.db$||')
    # data/main.db and data_main.db would share a name: never overwrite the first
    if [ -n "${sqlite_names[$safename]:-}" ]; then
        safename="${safename}_$(printf '%s' "$relative" | sha256sum | cut -c1-8)"
    fi
    sqlite_names[$safename]=1
    dest="$BACKUP_DIR/databases/${safename}_$DATE.db"
    # Not every *.db is SQLite (e.g. Thumbs.db): those are copied as-is, as
    # is a database whose snapshot fails (that one does make the run
    # incomplete). A cp only reads, so it never creates -wal/-shm files.
    if [ "$(head -c 15 "$dbfile" 2>/dev/null)" = "SQLite format 3" ]; then
        snapshot_sqlite "$dbfile" "$dest" && continue
        add_warning "snapshot of $dbfile failed, copied it as-is"
    fi
    [ -e "$dbfile" ] || continue
    { cp "$dbfile" "$dest.tmp" && mv "$dest.tmp" "$dest"; } || add_warning "could not copy $dbfile"
done < <(find_www 5 -name "*.db" -type f \
    ! -path "*/node_modules/*" ! -path "*/venv/*" ! -path "*/.venv/*" -print0 | sort -z)

# SQLite databases outside $WWW_DIR. Only absolute paths: a relative one would
# be resolved against whatever directory cron or the admin started us in.
# The backup name keeps the full file name, so db.sqlite and db.sqlite3 in
# one directory no longer end up in the same file.
EXTRA_SQLITE_COUNT=0
extra_sqlite_names=" "
for dbfile in $EXTRA_SQLITE_DBS; do
    case "$dbfile" in
        /*) ;;
        *)
            add_warning "EXTRA_SQLITE_DBS entry $dbfile is not an absolute path - skipped"
            continue
            ;;
    esac
    if [ ! -f "$dbfile" ]; then
        add_warning "EXTRA_SQLITE_DBS entry $dbfile not found"
        continue
    fi
    safename=$(printf '%s' "${dbfile#/}" | sed 's|/|_|g')
    # / becomes _, so /opt/a_b/x.db and /opt/a/b_x.db still share a name:
    # never let the second one overwrite the first.
    case "$extra_sqlite_names" in
        *" $safename "*)
            add_warning "EXTRA_SQLITE_DBS entry $dbfile has the same backup name as an earlier entry - skipped"
            continue
            ;;
    esac
    extra_sqlite_names="$extra_sqlite_names$safename "
    if snapshot_sqlite "$dbfile" "$BACKUP_DIR/databases/${safename}_$DATE.sqlite.gz" gzip; then
        EXTRA_SQLITE_COUNT=$((EXTRA_SQLITE_COUNT + 1))
    else
        add_warning "snapshot of $dbfile failed"
    fi
done

find "$BACKUP_DIR/databases" -type f -mtime +"$RETENTION_DAYS" "${KEEP_DUMPS[@]}" -delete
secure_dumps

# =============================================================================
# CONFIGS - webserver, TLS, env files, WordPress config, cron/system metadata
# =============================================================================
pack() {
    # pack NAME TAR-ARGUMENTS...
    local name="$1" rc=0
    shift
    tar czf "$BACKUP_DIR/configs/${name}_$DATE.tar.gz" "$@" 2>>"$LOG" || rc=$?
    # 1 = a file changed while tar read it, normal on a live system
    [ "$rc" -le 1 ] || add_warning "could not pack everything for ${name}_$DATE.tar.gz"
}

# The whole directory: sites-available/ alone cannot be restored without the
# snippets, htpasswd files and nginx.conf it refers to.
[ ! -d /etc/nginx ] || pack nginx -C /etc/nginx .
[ ! -d /etc/caddy ] || pack caddy -C /etc caddy/
[ ! -d /etc/letsencrypt ] || pack letsencrypt -C /etc letsencrypt/

# /var/spool/cron: the crontabs of root and other users (`crontab -e`, and the
# Cronjobs page of the dashboard)
system_paths=()
for p in /etc/cron.d /etc/crontab /var/spool/cron /etc/systemd/system /etc/php /etc/mysql \
    /etc/fail2ban /etc/ufw /etc/ssh/sshd_config /etc/ssh/sshd_config.d \
    /root/.pm2/dump.pm2 /home/*/.pm2/dump.pm2; do
    [ ! -e "$p" ] || system_paths+=("${p#/}")
done
[ "${#system_paths[@]}" -eq 0 ] || pack system --ignore-failed-read -C / "${system_paths[@]}"

# VPS Manager state: secrets and settings that cannot be restored from git.
# -h: data/ may be a symlink, and tar would pack only the link.
if [ -d "$MANAGER_DATA_DIR" ]; then
    manager_dir=$(dirname "$MANAGER_DATA_DIR")
    manager_paths=("$(basename "$MANAGER_DATA_DIR")")
    [ ! -f "$manager_dir/.env" ] || manager_paths+=(.env)
    pack vps-manager-data -h --exclude='*.tmp' -C "$manager_dir" "${manager_paths[@]}"
fi

extra_paths=()
for p in $EXTRA_CONFIG_PATHS; do
    # Only absolute paths: tar packs them relative to /, while the -e check
    # would resolve a relative one against the current directory.
    case "$p" in
        /*) ;;
        *)
            add_warning "EXTRA_CONFIG_PATHS entry $p is not an absolute path - skipped"
            continue
            ;;
    esac
    p="${p%/}"
    if [ -e "$p" ]; then
        extra_paths+=("${p#/}")
        # Of a symlink tar packs only the link itself
        if [ -L "$p" ]; then
            target=$(readlink -f "$p")
            extra_paths+=("${target#/}")
        fi
    else
        add_warning "EXTRA_CONFIG_PATHS entry $p not found"
    fi
done
if [ "${#extra_paths[@]}" -gt 0 ]; then
    pack extra -C / "${extra_paths[@]}"
fi

# Process substitution instead of a pipe: in a pipe subshell a failing cp
# would be invisible to set -e and the ERR trap (backup would report success).
# Plain cp (no -p) so the copy is dated today: with -p a config that had not
# changed for RETENTION_DAYS kept its old mtime and the retention find below
# deleted it again in the same run. The .env suffix makes the copy match the
# checksum glob configs/*_DATE.* further down.
while IFS= read -r envfile; do
    sitename=$(basename "$(dirname "$envfile")")
    is_listed "$sitename" "$SKIP_CONFIG_DIRS" && continue
    cp "$envfile" "$BACKUP_DIR/configs/${sitename}-env_$DATE.env" || add_warning "could not copy $envfile"
done < <(find_www 2 -name ".env" -type f)

while IFS= read -r wpconfig; do
    sitename=$(basename "$(dirname "$wpconfig")")
    is_listed "$sitename" "$SKIP_CONFIG_DIRS" && continue
    cp "$wpconfig" "$BACKUP_DIR/configs/${sitename}-wp-config_$DATE.php" || add_warning "could not copy $wpconfig"
done < <(find_www 2 -name "wp-config.php" -type f)

find "$BACKUP_DIR/configs" -type f -mtime +"$RETENTION_DAYS" -delete
secure_dumps

# =============================================================================
# SITES - restorable site data without dependencies, caches, or manager source
# =============================================================================
for skip in $SKIP_DIRS; do
    case "$skip" in
        ""|*/*|.|..) ;;
        *) rm -rf "$BACKUP_DIR/sites/$skip" ;;
    esac
done

mirror() {
    # One site that cannot be read completely must not stop the others
    safe_rsync "$@" || add_warning "site $sitename was not copied completely"
}

for sitedir in "$WWW_DIR"/*/; do
    [ -d "$sitedir" ] || continue
    sitename=$(basename "$sitedir")
    is_listed "$sitename" "$SKIP_DIRS" && continue

    destdir="$BACKUP_DIR/sites/$sitename"
    mkdir -p "$destdir"

    # Python virtualenvs, whatever their name is
    venvs=()
    while IFS= read -r -d '' cfg; do
        venv="${cfg#"$sitedir"}"
        venv=$(printf '%s' "${venv%/pyvenv.cfg}" | sed 's/[][*?\\]/\\&/g')
        venvs+=("--exclude=/$venv/")
    done < <(find "$sitedir" -maxdepth 5 -name node_modules -prune -o -name pyvenv.cfg -print0 2>/dev/null || true)

    if [ -f "$sitedir/wp-config.php" ]; then
        # Plugins and themes are code: a cache/ in there is source, not a cache
        for subdir in uploads themes plugins; do
            if [ -d "$sitedir/wp-content/$subdir" ]; then
                filters=()
                [ "$subdir" = uploads ] || filters=(--include='cache/')
                mirror "${filters[@]}" "$sitedir/wp-content/$subdir/" "$destdir/wp-content-$subdir/"
            fi
        done
        # The rest of wp-content: mu-plugins, languages, drop-ins such as
        # object-cache.php. Without the archives of other backup plugins.
        if [ -d "$sitedir/wp-content" ]; then
            mirror --exclude='/uploads/' --exclude='/themes/' --exclude='/plugins/' \
                --exclude='/upgrade/' --exclude='/upgrade-temp-backup/' \
                --exclude='/backup*/' --exclude='/updraft/' \
                --exclude='/ai1wm-backups/' --exclude='/wpvividbackups/' \
                "$sitedir/wp-content/" "$destdir/wp-content-other/"
        fi
        # Anchored with a leading /: only WordPress core in the root of the
        # site. Without it these names were dropped in every subdirectory,
        # including the index.php of another app or a second WordPress.
        mirror "${venvs[@]}" \
            --exclude='/wp-admin/' --exclude='/wp-includes/' \
            --exclude='/wp-content/' --exclude='/wp-*.php' \
            --exclude='/index.php' --exclude='/license.txt' \
            --exclude='/readme.html' --exclude='/xmlrpc.php' \
            "$sitedir" "$destdir/custom/"
    elif [ -f "$sitedir/package.json" ]; then
        filters=(--exclude='.next/' --exclude='/coverage/' --exclude='/certificates/' --exclude='/backups/')
        # Build output can only be rebuilt when the source is here too
        [ ! -d "$sitedir/src" ] || filters+=(--exclude='/dist/' --exclude='/build/')
        mirror "${venvs[@]}" "${filters[@]}" "$sitedir" "$destdir/"
    else
        mirror "${venvs[@]}" "$sitedir" "$destdir/"
    fi
done

# =============================================================================
# MANIFEST, CHECKSUMS & PERMISSIONS
# =============================================================================
find "$BACKUP_DIR" -maxdepth 1 -name "checksums_*.sha256" -mtime +"$RETENTION_DAYS" -delete

MANIFEST_FILE="$BACKUP_DIR/configs/manifest_$DATE.txt"
{
    echo "date=$DATE"
    echo "generated_at=$(date -Is)"
    echo "backup_dir=$BACKUP_DIR"
    echo "skip_dirs=$SKIP_DIRS"
    echo
    echo "[sites]"
    find "$BACKUP_DIR/sites" -maxdepth 1 -mindepth 1 -type d -printf '%f\n' 2>/dev/null | sort
    echo
    echo "[databases]"
    printf '%s\n' "$DATABASES" | sed '/^$/d' | sort
    echo
    echo "[extra_sqlite]"
    printf '%s\n' $EXTRA_SQLITE_DBS
    echo
    echo "[extra_config]"
    printf '%s\n' $EXTRA_CONFIG_PATHS
} > "$MANIFEST_FILE"

cd "$BACKUP_DIR"
tmp_checksum="$CHECKSUM_FILE.tmp"
: > "$tmp_checksum"
for f in databases/*_"$DATE".* configs/*_"$DATE".*; do
    [ -f "$f" ] && sha256sum "$f" >> "$tmp_checksum"
done
find sites -type f -print0 2>/dev/null | sort -z | xargs -0r sha256sum >> "$tmp_checksum"
mv "$tmp_checksum" "$CHECKSUM_FILE"

# Site mirrors contain each site's .env and other secrets, so site files are 640
# with group = the read user's primary group (root if no read user is
# configured). Previously they were 644, which undid `umask 027` and let every
# local user read all site secrets.
# Directories stay 755 on purpose: names/sizes/mtimes are not secret and the
# dashboard (which may run unprivileged) walks sites/ to show backup sizes.
find "$BACKUP_DIR" -type d -exec chmod 755 {} +
chgrp -R "$READ_GROUP" "$BACKUP_DIR/sites"
find "$BACKUP_DIR/sites" -type f -exec chmod 640 {} +
secure_dumps
if [ "$READ_USER_OK" -eq 1 ]; then
    chown "$BACKUP_READ_USER:$READ_GROUP" "$CHECKSUM_FILE" 2>/dev/null || true
fi
chmod 644 "$CHECKSUM_FILE"

CHECKSUM_COUNT=$(wc -l < "$CHECKSUM_FILE")
BACKUP_SIZE=$(du -sh "$BACKUP_DIR" | cut -f1)
SITE_COUNT=$(find "$BACKUP_DIR/sites" -maxdepth 1 -mindepth 1 -type d 2>/dev/null | wc -l)

message="$SITE_COUNT sites, $DB_COUNT MariaDB databases$MYSQL_NOTE"
if [ "$EXTRA_SQLITE_COUNT" -gt 0 ]; then
    message="$message, $EXTRA_SQLITE_COUNT extra SQLite databases"
fi
message="$message - $BACKUP_SIZE on disk - $CHECKSUM_COUNT checksums"
if [ -n "$WARNINGS" ]; then
    # Reason first: the dashboard alert and notifications show only the first
    # 80 characters, which used to be the "Backup completed - ..." summary.
    message="Backup incomplete:${WARNINGS#;} - $message"
    echo "$(date): $message" >> "$LOG"
    report_status "failure" "$message"
else
    message="Backup completed - $message"
    echo "$(date): $message" >> "$LOG"
    report_status "success" "$message"
fi
