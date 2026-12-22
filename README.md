# VPS Manager

Web dashboard for managing Ubuntu VPS servers. Runs on the VPS itself and provides a complete management interface via the browser. Built for Ubuntu/Debian systems using `apt`, `systemctl`, `ufw`, and `fail2ban`.

![Python](https://img.shields.io/badge/Python-3.10+-blue)
![Flask](https://img.shields.io/badge/Flask-Web_Dashboard-green)
![Ubuntu](https://img.shields.io/badge/Ubuntu-24.04_LTS-orange)
![License](https://img.shields.io/badge/License-MIT-green)

![VPS Manager dashboard in the dark theme](docs/screenshots/dashboard-dark.png)

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/dashboard-light.png" alt="Dashboard in the light theme"><br><sub>Light theme: follows your OS or the toggle</sub></td>
    <td width="50%"><img src="docs/screenshots/websites.png" alt="Websites page with HTTP status per site"><br><sub>Websites with live HTTP status</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/backup.png" alt="Backup status with NAS pull verification"><br><sub>Backup health and NAS pull verification</sub></td>
    <td width="50%"><img src="docs/screenshots/security.png" alt="Security audit with hardening checks"><br><sub>Security audit with recommendations</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/pm2-light.png" alt="PM2 process management"><br><sub>PM2 processes with bulk actions</sub></td>
    <td width="50%"></td>
  </tr>
</table>

<sub>Screenshots use fictional demo data.</sub>

## Features

### Server Management
- **Server Overview** - CPU, RAM, disk, swap, load average and network with 1h/6h/24h charts, alert thresholds drawn in
- **Service Monitoring** - Nginx, PHP-FPM, MariaDB, Fail2ban status with restart/stop/start and bulk actions
- **Process Manager** - Top 25 processes sorted by memory or CPU, kill functionality
- **Network Overview** - Network interfaces, listening ports, active connection count
- **System Updates** - Categorized updates (security, regular, phased, ESM) with one-click install
- **Auto-Update** - Check GitHub releases, streaming self-update with real-time step-by-step progress via SSE

### Web & Application
- **Website Management** - All hosted sites with HTTP status checks (Nginx and Caddy)
- **Uptime Monitoring** - HTTP health checks for all sites, response time history chart (24h), dashboard alerts on downtime
- **PM2 Processes** - Node.js process management (restart, stop, logs) with bulk actions
- **Nginx / Caddy Support** - Full support for both web servers (either/or, configurable in Settings with auto-detection)
- **Web Server Logs** - Expandable error entries, per-site log viewer, PHP-FPM errors (Nginx plain text + Caddy JSON format)
- **Config Editor** - Edit site configs with syntax highlighting: Nginx (`nginx -t` validation, enable/disable via symlinks) or Caddyfile (`caddy validate`, enable/disable via `.disabled` extension)
- **SSL Certificates** - Nginx: Let's Encrypt via certbot with manual renewal. Caddy: automatic HTTPS via built-in ACME
- **DNS Record Viewer** - Per-domain DNS lookup (A, AAAA, MX, CNAME, TXT, NS records)
- **PHP Management** - Installed PHP versions, FPM pool status, per-site PHP mapping, FPM restart
- **MariaDB Databases** - Database sizes, table counts, phpMyAdmin link

### System Tools
- **Cronjob Editor** - Full CRUD for user and root crontabs with schedule validation, human-readable descriptions
- **Disk Usage** - Per-site disk usage breakdown
- **File Browser & Editor** - Browse, upload (drag & drop, multi-file), download, delete, permission management (chmod matrix + chown), in-browser file editing
- **Web Terminal** - Browser-based command execution with allowlist-based command filtering

### Security
- **Firewall & Security** - UFW rules with search, fail2ban/manual filter and paging; Fail2ban config, IPv4/IPv6 banning/unbanning, ban duration tracking, whitelist management; warns before changes that would lock you out of SSH
- **DDoS Detection** - Connection monitoring, SYN flood detection, per-IP thresholds
- **2FA Authentication** - TOTP authenticator app or email-based 2FA with configurable SMTP
- **Passkeys** - Sign in with Touch ID, a fingerprint, face unlock or a security key in one step (WebAuthn, user verification required); password + 2FA stays as a fallback
- **Backup Monitoring** - Status tracking, history timeline, backup file downloads, webhook endpoint
- **Audit Log** - Full audit trail for all actions with user, IP, and timestamp
- **Terminal Allowlist** - Command allowlist approach with subshell escape blocking, all blocked commands logged
- **Symlink Protection** - File browser resolves symlinks to prevent directory traversal escapes
- **Atomic JSON Writes** - All config and state files written atomically via temp file + rename to prevent corruption
- **No External Resources** - Bootstrap, Chart.js and the IBM Plex fonts are served locally; the browser never contacts a CDN

### UX & Interface
- **Graphite Design** - Calm dark and light themes that use colour only for status; follows the OS setting or a toggle
- **Needs Attention** - Dashboard list of everything that needs action, with a 0-100 health score
- **Sidebar Status Hints** - Problems visible from every page, e.g. `SSL 9d`, `PM2 1 err`, `Services 1 off`
- **Command Palette** - Quick navigation with `Ctrl+K` / `Cmd+K`, fuzzy search across all pages
- **Grouped Sidebar** - Navigation grouped into Web, Server, Security and Tools
- **Info Tooltips** - Contextual help on all card headers explaining technical concepts
- **In-place Updates** - Actions update the UI instantly without page reloads
- **Bulk Actions** - Select multiple PM2 processes or services for batch restart/stop
- **Mobile Responsive** - Card-based table layout on small screens
- **Dashboard Quick Actions** - Restart services and PM2 processes directly from the dashboard
- **Alert Dismiss** - A dismissed alert stays hidden while the problem lasts and comes back if it returns
- **Push Notifications** - Web Push alerts for critical events, configurable categories, deduplication
- **PWA Support** - Install as a standalone app on desktop and mobile (see below)
- **Settings Panel** - All configuration via web UI, config validation, password management

## Quick Start

```bash
# Clone repository
git clone https://github.com/martijnrenkema/vps-manager.git
cd vps-manager

# Upload to VPS
rsync -avz --exclude='venv/' --exclude='data/' --exclude='__pycache__/' \
  web/ your-vps:/var/www/vps-manager/

# On VPS: setup
cd /var/www/vps-manager
python3 -m venv venv
venv/bin/pip install -r requirements.txt

# Set credentials
export VPS_MANAGER_USER=admin
export VPS_MANAGER_PASS=your-secure-password

# Run with PM2
pm2 start "cd /var/www/vps-manager && venv/bin/python app.py" \
  --name vps-manager
pm2 save
```

The app serves via [Waitress](https://docs.pylonsproject.org/projects/waitress/)
(production WSGI server) and exposes an unauthenticated `GET /health` endpoint
for uptime monitoring, PM2 health checks, or reverse proxy checks.

Self-updates installed via the Updates page are guarded by a watchdog: if the
freshly restarted app fails its health check, the update is automatically
rolled back to the previous version and a notification is recorded. The
watchdog probes the address from `VPS_MANAGER_HOST`/`VPS_MANAGER_PORT`
(loopback when unset or `0.0.0.0`), health-checks the rolled-back version too,
and only one watchdog runs at a time.

## Updating

The dashboard has a built-in auto-update system. Go to **Updates** in the sidebar to check for new versions and install with a visual step-by-step progress indicator (git fetch, file install, dependency check, cache clear, restart). This requires the deployment directory to be a git repository:

```bash
# On VPS: initialize git (one-time setup)
cd /var/www/vps-manager
git init
git remote add origin https://github.com/martijnrenkema/vps-manager.git
git fetch origin && git reset --hard origin/main
```

After setup, updates are handled entirely through the web interface.

## Project Structure

```
web/
├── app.py              # Flask web dashboard
├── config.py           # Configuration loader with defaults
├── VERSION             # Current version number
├── vps-backup.sh       # VPS backup script
├── nas-pull-backup.sh  # Synology/NAS pull + verify + snapshot script
├── requirements.txt    # Python dependencies
├── static/
│   ├── style.css       # Dark theme stylesheet
│   ├── sw.js           # Service worker (push notifications)
│   ├── passkeys.js     # Passkey sign-in and registration (WebAuthn)
│   ├── manifest.json   # PWA manifest
│   ├── *.png           # App icons
│   └── vendor/         # Bootstrap CSS/JS + Inter font (no CDN)
└── templates/
    ├── base.html        # Layout with sidebar navigation
    ├── login.html       # Login, 2FA and passkey sign-in
    ├── dashboard.html   # Server overview with metrics charts
    ├── websites.html    # Hosted sites
    ├── uptime.html      # Uptime monitoring with response chart
    ├── pm2.html         # PM2 processes
    ├── nginx_logs.html  # Nginx log viewer
    ├── nginx_config.html # Nginx site config editor
    ├── caddy_logs.html  # Caddy log viewer (JSON format)
    ├── caddy_config.html # Caddy config editor
    ├── ssl.html         # SSL certificates (certbot + Caddy auto-HTTPS)
    ├── dns.html         # DNS record viewer
    ├── services.html    # Service monitoring
    ├── processes.html   # System process manager
    ├── network.html     # Network interfaces & ports
    ├── databases.html   # MariaDB databases
    ├── php.html         # PHP version & FPM management
    ├── cronjobs.html    # Cronjob CRUD editor & timers
    ├── disk.html        # Disk usage
    ├── files.html       # File browser, editor & permissions
    ├── firewall.html    # Firewall, banning & whitelist
    ├── backup.html      # Backup status & downloads
    ├── updates.html     # System + app updates
    ├── terminal.html    # Web terminal
    ├── notifications.html # Push notification settings
    ├── audit.html       # Audit log viewer
    ├── settings.html    # Configuration panel
    └── icons.html       # SVG icon macros
```

## Configuration

The dashboard uses `data/config.json` for all settings. On first run, defaults are used. Configuration can be changed via the Settings page or by editing the JSON file directly.

### Authentication

Set credentials via environment variables (recommended) or config:

```bash
export VPS_MANAGER_USER=admin
export VPS_MANAGER_PASS=your-password
```

#### Passkeys

Settings → Passkeys → **Add passkey** registers Touch ID, Windows Hello, an Android fingerprint or a security key (your current password is asked first). The login page then shows **Sign in with passkey**, which signs you in in one step, without password or 2FA code. Every sign-in requires user verification (fingerprint, face or device PIN), so a passkey counts as two factors, and it can't be phished: the browser only hands it to the address it was created on. The server stores only the public key.

- Passkeys need HTTPS and a domain name (or `http://localhost`); they don't work on a bare IP address.
- A passkey is tied to the hostname it was added on. Moving the dashboard to another hostname means adding new passkeys there; the old ones are listed as "other address" and can be removed.
- Removing a passkey signs out all other sessions.
- Lost all your devices? Sign in with password + 2FA as usual. The passkeys live in `auth.passkeys` in `data/config.json`.

### Web Server

Supports both **Nginx** and **Caddy** as the web server. Configure in Settings with auto-detection. The entire dashboard adapts: site listing, config editor, log viewer, SSL management, sidebar labels, and command palette.

For Nginx, the site directories are set under Settings → Nginx: **Sites enabled** (default `/etc/nginx/sites-enabled/`) and **Sites available** (default `/etc/nginx/sites-available/`). The site list, PHP mapping and config editor (read, save, enable/disable via symlinks) use these directories and only touch files directly inside them. Both must be a directory under `/etc/nginx/`; an empty or invalid value falls back to the default.

### Monitored Services

Default: `nginx`, `php8.3-fpm`, `mariadb`, `fail2ban`. Configurable in settings. When using Caddy, replace `nginx` with `caddy` (auto-detected via the Detect button).

### Alert Thresholds

| Metric | Warning | Critical |
|--------|---------|----------|
| Disk usage | 80% | 95% |
| Memory usage | 85% | - |
| Swap usage | 50% | - |
| SSL expiry | 14 days | 3 days |

SSL thresholds apply when fewer days are left than the threshold (with 14 days, a certificate with 13 days left warns, one with 14 does not). Dashboard alerts, the certificate tables, the SSL page and the sidebar hint use the same boundary.

### Push Notifications

Web Push notifications with configurable categories:

| Category | Default | Triggers |
|----------|---------|----------|
| Critical Errors | On | Site down, services down, disk >95%, SSL expired |
| Warnings | On | Disk >80%, RAM >85%, high load |
| Security | On | Fail2ban bans, suspicious SSH activity |
| DDoS Detection | On | High connections, SYN floods |
| Backup | On | Backup failures, no backup in 48h |
| System Updates | Off | Available package updates |

## PWA (Progressive Web App)

VPS Manager can be installed as a standalone app on any device. This is especially useful for push notifications — browsers only deliver Web Push notifications to installed PWAs or pages with an active service worker.

**Benefits of installing as PWA:**
- **Push notifications** work reliably in the background, even when the browser is closed
- **Standalone window** without browser chrome (address bar, tabs) for a native app feel
- **Home screen / dock icon** for quick access
- **Offline fallback** for static assets (icons, styles) via service worker caching
- **Faster loading** through cached static assets

**How to install:**
- **Desktop (Chrome/Edge):** Click the install icon in the address bar, or use the install banner that appears at the bottom
- **iOS Safari:** Tap the share button, then "Add to Home Screen"
- **Android Chrome:** Tap the three-dot menu, then "Install app" or use the install banner

The PWA uses a network-first strategy for pages and API calls (server data is always live), and cache-first for static assets (icons, fonts).

## Backup Monitoring

The dashboard tracks backup status via a webhook endpoint (`POST /api/backup/webhook`). No extra ports or inbound connections are needed — the architecture is designed so all connections are outbound or local:

1. **VPS backup script** runs via cron, reports status to `http://127.0.0.1:5050` (localhost)
2. **Remote backup pull** (e.g. NAS) connects to VPS via SSH to rsync files, then reports status to the dashboard's public HTTPS URL

```
┌─────────┐  03:00 cron   ┌──────────────────────┐
│   VPS   │──────────────→ │  vps-backup.sh       │
│         │                │  webhook → localhost  │
│         │                └──────────────────────┘
│         │
│         │  03:30 cron   ┌──────────────────────┐
│         │ ←─── SSH ──── │  NAS pull-backup.sh  │
│         │               │  webhook → HTTPS     │
└─────────┘               └──────────────────────┘
```

The two jobs are tracked separately: each has its own last success and last failure on the Backup page, in the dashboard alerts and in the security audit. A failed VPS backup therefore stays visible after a later successful NAS pull, and the other way round; "no successful run in 48 hours" is also checked per job. The scripts send `"source": "vps"` or `"source": "nas"` with every report:

```json
{"status": "success", "source": "vps", "details": "Backup completed - ..."}
```

`source` is optional. Reports without it (older copies of the scripts, your own scripts) are assigned by their text: `details` starting with `NAS pull` count as the NAS pull, everything else as the VPS backup. Any other value than `vps` or `nas` is rejected with HTTP 400.

### VPS Backup Script

Install the VPS-side script as root:

```bash
sudo install -m 750 web/vps-backup.sh /usr/local/bin/vps-backup.sh
sudo install -m 640 /dev/null /var/www/vps-manager/data/.backup_env
sudo sh -c 'printf "WEBHOOK_SECRET=%s\n" "your-webhook-secret" > /var/www/vps-manager/data/.backup_env'
echo '0 3 * * * root /usr/local/bin/vps-backup.sh' | sudo tee /etc/cron.d/vps-backup
sudo cp deploy/logrotate-vps-manager /etc/logrotate.d/vps-manager
```

The app's own PM2 logs (`~/.pm2/logs/vps-manager-*.log`) also grow without limit. Install their rotation as the user that runs PM2 (not with `sudo -i`), so the paths and user are filled in:

```bash
sed "s|APPHOME|$HOME|; s/APPUSER/$(id -un)/; s/APPGROUP/$(id -gn)/" \
    deploy/logrotate-vps-manager-pm2 | sudo tee /etc/logrotate.d/vps-manager-pm2 >/dev/null
```

What it backs up:
- MariaDB dumps for all non-system databases, including stored procedures, functions and events, plus SQLite `.db` files under included sites (`/var/www/<site>/prisma/dev.db` becomes `databases/<site>_prisma_dev_DATE.db`). These are snapshotted with SQLite's backup API as the user that owns the file, so a site that opens its database during the backup is never left with root-owned `-wal`/`-shm` files. A `.db` file that is not SQLite is copied as-is; a failed snapshot is copied as-is too, and the run is reported as incomplete.
- Site data from `/var/www`, excluding `html` and the manager's own directory (`vps-manager`) by default — override with `SKIP_DIRS` in `.backup_env`.
- WordPress: `wp-content` uploads/themes/plugins, everything else in `wp-content` (`mu-plugins`, `languages`, drop-ins such as `object-cache.php`) in `wp-content-other/`, and all custom files in `custom/`. Not WordPress core in the root of the site, `wp-content/cache` and `upgrade*`, or the archives of backup plugins (`backup*/`, `updraft/`, `ai1wm-backups/`, `wpvividbackups/`).
- Node/Python/static site files without rebuildable dependencies such as `node_modules`, `.next`, virtualenvs, `.git`, caches (directories named `cache/`, except in `vendor/`, plugins and themes), logs and bytecode. Of a site with a `package.json`, the top-level `coverage/`, `certificates/` and `backups/` are skipped too, and `dist/` and `build/` when there is a `src/` to rebuild them from.
- The complete `/etc/nginx` or `/etc/caddy`, Let's Encrypt, cron (including the crontabs of root and other users)/systemd/PHP/MySQL/fail2ban/UFW/SSH metadata, plus selected site `.env` and `wp-config.php` files.
- VPS Manager state (`data/` with `config.json`, secret key, VAPID keys, and the manager's own `.env`) — these are not in git, so this tarball is the only way to recover 2FA and push subscriptions.
- MariaDB users and grants (`_grants_DATE.sql.gz`), so a restore also brings back the database accounts the sites log in with.
- A daily checksum manifest covering current-day DB/config files and all mirrored site files.
- Optionally, apps that live outside `/var/www` (e.g. a self-hosted tool in `/opt`): list their SQLite databases in `EXTRA_SQLITE_DBS` and their config files or directories in `EXTRA_CONFIG_PATHS` (space-separated absolute paths in `.backup_env`). Each database is snapshotted with SQLite's backup API as the user that owns the file, checked with `PRAGMA integrity_check` and stored as `databases/<path>_DATE.sqlite.gz`, where `<path>` is the full path with `/` replaced by `_`, file name and extension included (`/opt/bugsink/data/db.sqlite3` becomes `databases/opt_bugsink_data_db.sqlite3_DATE.sqlite.gz`); the config paths go into `configs/extra_DATE.tar.gz`. A relative path, a missing path, two entries that map to the same backup name, or a failed snapshot does not stop the run: that entry is skipped and the run is reported as incomplete.

```bash
# in .backup_env:
EXTRA_SQLITE_DBS="/opt/bugsink/data/db.sqlite3"
EXTRA_CONFIG_PATHS="/opt/bugsink/bugsink_conf.py"
```

**Manager installed somewhere else than `/var/www/vps-manager`?** The script looks for `.backup_env` there by default, so pass its real path in the cron line and set the matching directories in `.backup_env` (example for `/var/www/vps.example.com`):

```bash
echo '0 3 * * * root BACKUP_ENV=/var/www/vps.example.com/data/.backup_env /usr/local/bin/vps-backup.sh' | sudo tee /etc/cron.d/vps-backup
# in .backup_env:
SKIP_DIRS="html vps.example.com"
MANAGER_DATA_DIR=/var/www/vps.example.com/data
```

If listing the databases fails (MariaDB down, no credentials in `/root/.my.cnf`) or a local server has no client installed, the backup is reported as failed instead of succeeding with 0 dumps. Set `MYSQL_BACKUP=no` in `.backup_env` on hosts whose databases should not be dumped.

A problem with one database or site does not stop the run: everything else is still backed up, and the run is reported as incomplete with the reason. As long as a database cannot be dumped, its older dumps are kept, whatever `RETENTION_DAYS` says.

**After updating VPS Manager:** the updater does not replace `/usr/local/bin/vps-backup.sh` or the script on your NAS. The Backup page tells you when the installed script on the VPS differs from the one in this version; run the `install` command above again to update it. Your settings in `.backup_env` are kept.

Backup files are not world-readable: site mirrors (which include each site's `.env`) are `640` with group = the primary group of `BACKUP_READ_USER` (root if unset); database dumps and configs are `640`, owned by `BACKUP_READ_USER`. Directories stay `755` so the dashboard can show backup sizes. When the NAS pulls as a non-root SSH user, set `BACKUP_READ_USER` to that user in `.backup_env` and make sure its primary group is not shared with other users.

### Remote Pull Script (NAS / offsite)

Install the NAS-side script on Synology:

```bash
mkdir -p /volume1/Backup/vps
install -m 750 web/nas-pull-backup.sh /volume1/Backup/vps/pull-backup.sh
install -m 600 /dev/null /volume1/Backup/vps/.backup_env
cat > /volume1/Backup/vps/.backup_env <<'EOC'
VPS=youruser@your-vps-hostname
SSH_PORT=22
WEBHOOK_URL=https://your-dashboard-domain/api/backup/webhook
WEBHOOK_SECRET=your-webhook-secret
EOC
```

Configure Synology Task Scheduler to run:

```bash
/bin/bash /volume1/Backup/vps/pull-backup.sh
```

The NAS script:
- Pulls `/var/backups/vps/` to `/volume1/Backup/vps/data/`. If `BACKUP_DIR` on the VPS is somewhere else, set `REMOTE_DIR` to that path in the NAS `.backup_env`; `LOCAL_DIR` changes the NAS side.
- Uses a lock file to prevent overlapping runs.
- Verifies the latest checksum manifest. If a checksum fails it pulls once more with `--checksum`, which repairs a file that got damaged on the NAS, and reports failure if it still does not match.
- Creates daily hard-link snapshots in `/volume1/Backup/vps/snapshots/YYYYMMDD`.
- Keeps snapshots for 14 days by default (`RETENTION_DAYS=14`), but always keeps the newest 3 (`KEEP_MIN_SNAPSHOTS=3`), so a long VPS outage never prunes every snapshot.
- Reports failure when the newest VPS checksum manifest is older than 8 days (`MAX_BACKUP_AGE_DAYS=8`, `0` disables), i.e. the VPS backup itself stopped running. The default tolerates a weekly VPS backup schedule; with the daily default cron job you can tighten it to `MAX_BACKUP_AGE_DAYS=2` in the NAS `.backup_env`.
- Dashboard only reachable over Tailscale, and the NAS can't look up its `*.ts.net` name (no MagicDNS, e.g. Synology with its own DNS servers)? Point the name at the tailnet IP of the VPS for the webhook call: `WEBHOOK_RESOLVE=vps.example.ts.net:443:100.x.y.z` in the NAS `.backup_env` (passed to curl as `--resolve`).

### Restore Checklist

Use the matching dated NAS snapshot when restoring site files:

```bash
cd /volume1/Backup/vps/snapshots/YYYYMMDD
sha256sum -c checksums_YYYYMMDD.sha256
```

Restore order:
1. Reinstall base OS packages, Nginx/Caddy, MariaDB/PHP/Node/Python as needed.
2. Restore `/etc` web/system config from `configs/*_YYYYMMDD.tar.gz` (`nginx_*` unpacks into `/etc/nginx`, `system_*` into `/`). Crontabs are in `system_*` under `var/spool/cron/crontabs/`; they must be owned by their user, group `crontab`, mode `600`.
3. Restore site files from `sites/<site>/`. For WordPress: install the same core version, then put `custom/` in the site root, `wp-content-uploads/`, `-themes/` and `-plugins/` in the matching `wp-content` folders and the contents of `wp-content-other/` in `wp-content/`. Set the owner again: the mirror does not keep file modes.
4. Restore `.env` / `wp-config.php` from `configs/`.
5. Restore MariaDB: per database `mysql -e "CREATE DATABASE IF NOT EXISTS <db>"` and `gunzip -c databases/<db>_YYYYMMDD.sql.gz | mysql <db>` (the dumps contain no `CREATE DATABASE`/`USE`). Then restore users and grants with `gunzip -c databases/_grants_YYYYMMDD.sql.gz | mysql --force` (`--force` skips accounts that already exist, such as `root`).
6. Restore SQLite `.db` files to their original paths and fix ownership. Databases from `EXTRA_SQLITE_DBS` are gzipped and named after their full original path (`gunzip -c databases/opt_bugsink_data_db.sqlite3_YYYYMMDD.sqlite.gz > /opt/bugsink/data/db.sqlite3`, with the app stopped, and remove any leftover `-wal`/`-shm` files next to it; backups made before this naming have the extension stripped, e.g. `opt_bugsink_data_db_YYYYMMDD.sqlite.gz`); the original paths are listed in `configs/manifest_YYYYMMDD.txt` and their config files are in `configs/extra_YYYYMMDD.tar.gz` (`tar xzf ... -C /`).
7. Restore the VPS Manager `data/` directory from `configs/vps-manager-data_YYYYMMDD.tar.gz` (2FA, secret key, VAPID keys, settings, and the manager's `.env` next to it).
8. Restart services/PM2 and verify HTTP, database login and SSL.

## Dependencies

- [Flask](https://flask.palletsprojects.com/) - Web framework
- [Waitress](https://docs.pylonsproject.org/projects/waitress/) - Production WSGI server
- [Flask-WTF](https://flask-wtf.readthedocs.io/) - CSRF protection
- [pywebpush](https://github.com/web-push-libs/pywebpush) - Web Push notifications
- [cryptography](https://cryptography.io/) - VAPID key generation
- [pyotp](https://github.com/pyauth/pyotp) - TOTP two-factor authentication
- [qrcode](https://github.com/lincolnloop/python-qrcode) - QR code generation for 2FA setup
- [webauthn](https://github.com/duo-labs/py_webauthn) - Passkey (WebAuthn) verification

## Reverse Proxy Configuration

Example reverse proxy config for the web dashboard. The proxy must send `X-Forwarded-For` and `X-Forwarded-Proto` (both examples below do): the app uses them for the real client IP (login rate limiting, audit log) and to know it is served over HTTPS (passkeys). Only a proxy connecting from `127.0.0.1` is trusted; for a proxy on another address (e.g. a Docker bridge), set `VPS_MANAGER_TRUSTED_PROXY=<its IP>` in `.env`. Direct connections from anywhere else can't fake these headers.

### Nginx

```nginx
server {
    server_name vps.example.com;

    location / {
        proxy_pass http://127.0.0.1:5050;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    listen 443 ssl;
    ssl_certificate /etc/letsencrypt/live/vps.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/vps.example.com/privkey.pem;
}
```

### Caddy

```caddyfile
vps.example.com {
    reverse_proxy localhost:5050
}
```

Caddy automatically provisions and renews SSL certificates via Let's Encrypt.

### Tailscale only (no public access)

The dashboard can run root commands, so it doesn't have to be on the internet at all. With [Tailscale](https://tailscale.com/) on the server, `tailscale serve` publishes it only inside your tailnet, with its own HTTPS certificate (`https://<machine>.<tailnet>.ts.net`). Your public sites are not affected.

```bash
sudo tailscale up --accept-dns=false      # keep the server's own DNS as it is
sudo tailscale serve --bg --https=443 http://127.0.0.1:8081
```

Keep nginx in between for the rate limits and phpMyAdmin, on a loopback-only port. `tailscale serve` puts the tailnet IP of the client in `X-Forwarded-For`; pass that on so login rate limiting and the audit log see the real device:

```nginx
server {
    listen 127.0.0.1:8081;
    server_name _;                   # '_' keeps it out of the site list and uptime checks

    set_real_ip_from 127.0.0.1;
    real_ip_header X-Forwarded-For;

    location / {
        proxy_pass http://127.0.0.1:5050;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
    }
}
```

Then remove the public server block of the dashboard and its certificate (`sudo certbot delete --cert-name vps.example.com`). Things to check:
- The VPS backup script already reports to `http://127.0.0.1:5050`. A NAS that reports over the tailnet without MagicDNS needs `WEBHOOK_RESOLVE` (see Remote Pull Script).
- In the Tailscale admin console, disable key expiry for the server; otherwise it drops off the tailnet after 180 days. SSH stays available as a way back in: `ssh -L 5050:127.0.0.1:5050 server`, then open `http://localhost:5050`.
- Passkeys belong to a hostname: add them on the `ts.net` address.

## Changelog

### v2.4.3 - Complete Backups and Missed Alerts
- **Backup script: files that were silently left out** (reinstall `vps-backup.sh`, see Backup setup) - WordPress `mu-plugins`, `languages` and drop-ins; an `index.php` or a second WordPress in a subdirectory; WordPress with `wp-config.php` one level above the web root; `cache/` source directories of Composer packages, plugins and themes; `dist/`/`build/` of a Node app deployed without source; stored procedures, functions and events; the crontabs of root and other users; everything in `/etc/nginx` except `sites-available` and `conf.d`; site directories, `MANAGER_DATA_DIR` and `EXTRA_CONFIG_PATHS` that are a symlink; the manager's own `.env`
- **Backup script: one problem no longer stops the rest** - A view on a dropped table or one unreadable directory ended the run, so later databases, configs and sites were skipped. The run now continues and is reported as incomplete with the reason; older dumps of a database that cannot be dumped are kept. Also works with only the `mariadb`/`mariadb-dump` client names, and a missing client on a server with a local database is reported
- **Backup scripts cannot hang** - A locked SQLite database or a dashboard that never answered kept the lock forever, so no later backup ran. Both have a time limit now, a run that is still busy after 6 hours is reported, and a failed webhook call is logged
- **NAS pull repairs damaged files** - A file damaged on the NAS with the same size and date was never replaced, so every later pull failed. It is now pulled again with `--checksum`
- **Backup page: outdated script notice** - Shows when the installed `/usr/local/bin/vps-backup.sh` differs from the one in this version
- **Alerts: a second outage was never reported** - A site or service that recovered and failed again within the cooldown (1 hour) stayed silent for as long as that second outage lasted
- **Alerts: a failed measurement no longer counts as "all fine"** - When `pm2`, `certbot`, MySQL or systemd did not answer, their list was cached as empty and running alerts disappeared
- **Alerts: dismissed ones come back** - A dismissed alert that recovered and returned while nobody had the dashboard open stayed hidden
- **Alerts: push notifications no longer replace each other** - A second critical alert silently overwrote the first; connection and disk forecast alerts are not re-sent for every changed number; one large upload no longer gives a "disk full in N days" warning
- **Config editor on phones** - The text you saw and the text you edited had different font sizes, so a tap ended up on another line, further off with every line
- **File editor** - Saving on a full disk emptied the file; unsaved changes were lost when the session expired, when leaving the page and with Escape in the command palette; Windows line endings are kept
- **Uploads keep their name** - `.htaccess` became `htaccess`, `__init__.py` became `init__.py`
- **Restarting the panel, nginx or Caddy from the panel** - Always ended in an error message; it now answers first. nginx and Caddy are only restarted when their configuration is valid
- **2FA: signing in again during the code step** - A correct password counted as a wrong code and towards the login rate limit
- **Notification settings** - Saving after a failed load switched all email alerts off; a device the server no longer knows is no longer shown as enabled
- **Security** - `.secret_key` and the VAPID key get mode `600`. If other users on the server could read `.secret_key`, a new one is made and everyone signs in again. An unreadable `config.json` stops the app instead of starting it without 2FA
- **Terminal** - Commands ending in `;`, `&` or a comment gave no output, syntax errors are shown, and `|`, `;` and `&` inside quotes are allowed
- **Pages** - Cron descriptions (`30 * * * *` was "Daily at 0*:30"), CPU list based on all processes, process names on the Network page, owner names in directories that need sudo, readable update history, sites that answer HEAD with an error are no longer "down", a redirect to a dead HTTPS site is no longer "301", unban says whether a UFW rule was removed, cron "Run now" uses `PATH=`/`SHELL=` from the crontab, dialogs stay open when a text selection ends outside them
- **PM2 process with another name** - Updates and rollbacks restart the process the app really runs in, instead of always `vps-manager`

### v2.4.2 - Password Check for 2FA Changes and a Tailscale-Aware Audit
- **2FA setup asks for your current password** - Adding a passkey, turning off 2FA and changing the password already did; turning on 2FA (authenticator app or email) did not, so a taken-over session could switch 2FA to the attacker's own authenticator and lock the owner out at the next sign-in
- **Password checks in Settings count towards the login rate limit** - The password asked for passkeys, 2FA and password changes could be guessed without limit from an open session; five wrong attempts in five minutes now block further attempts from that address, sign-ins included
- **Email 2FA: setup code and sign-in code kept apart** - They shared one code slot, so a code sent to a new, unverified address could complete a pending sign-in, a sign-in code could complete the setup of another address, and starting setup invalidated a sign-in code that had just been sent
- **Security audit: Tailscale ports are not public** - Listeners on the Tailscale interface or a tailnet address (tailscaled, `tailscale serve`) were reported as "unexpected public ports", so a Tailscale-only dashboard always got this warning and a lower score
- **File browser: `chown -h`** - Changing ownership no longer follows a symlink that a site user swaps in right after the path check

### v2.4.1 - Real Client IP and HTTPS Behind the Proxy
- **Fix: passkeys could not be added** - Settings said "Passkeys need HTTPS" on an HTTPS dashboard. Waitress removed the `X-Forwarded-Proto` header of the reverse proxy before the app could read it, so the app always thought it was served over plain HTTP
- **Fix: every visitor had IP 127.0.0.1 (since v1.9.0)** - Waitress also removed `X-Forwarded-For`. The login rate limit was therefore shared by all visitors: five wrong passwords from anywhere locked everyone out for five minutes, including you. The audit log and the "you are about to ban your own IP" warning had no real IPs either. Waitress now trusts the reverse proxy on `127.0.0.1` (`VPS_MANAGER_TRUSTED_PROXY` for a proxy elsewhere); direct connections still can't fake these headers. The HTTPS referrer check of the CSRF protection stays off, as it effectively was, so proxies that pass a different `Host` keep working

### v2.4.0 - Passkeys
- **Sign in with a passkey** - Touch ID, Windows Hello, an Android fingerprint or a security key signs you in in one step instead of password + 2FA code. Passkeys are added and removed under Settings → Passkeys (current password required to add one). Every sign-in requires user verification, challenges are single-use and bound to the session, failed attempts count towards the login rate limit, and the server stores only public keys. Password + 2FA keeps working as a fallback. Needs HTTPS and a domain name; the new `webauthn` dependency is installed by the in-app update (skipped on Python 3.8, where the app runs without passkeys)
- **Tailscale-only setup documented** - How to serve the dashboard only inside a tailnet with `tailscale serve`, with nginx on a loopback port in between (README, Reverse Proxy Configuration)
- **NAS pull: `WEBHOOK_RESOLVE`** - `nas-pull-backup.sh` can pin the dashboard name to an address (`curl --resolve`), for a dashboard only reachable over Tailscale while the NAS has no MagicDNS

### v2.3.2 - Quieter Alerts and Separate Backup Status
- **Load alerts on the 15-minute average** - The load alert used the 1-minute average, so every cron job or backup that briefly pushed it above the number of cores sent a notification (89 of the last 100 on one server). It now uses the 15-minute average. Load, RAM and swap alerts are no longer re-sent every time their number changes; after recovery and the cooldown a new one follows
- **VPS backup and NAS pull tracked separately** - Both jobs shared one "last success", so a successful NAS pull hid a failed VPS backup (and the reverse). Each now has its own status on the Backup page, in the dashboard alerts and in the security audit, including the 48-hour staleness check. The scripts send a `source` field; reports without it are assigned by their text, so older scripts keep working. Webhook updates are now locked and written atomically
- **SQLite backups as the file owner** - `vps-backup.sh` snapshots the `.db` files under `/var/www` as the user that owns them, with SQLite's backup API and an integrity check, so no root-owned `-wal`/`-shm` files are left behind for the site. Files that are not SQLite (e.g. `Thumbs.db`) are copied as-is
- **`EXTRA_SQLITE_DBS` / `EXTRA_CONFIG_PATHS` fixes** - Relative paths are skipped with a warning (the run reports as incomplete). Backup names keep the full file name, so `db.sqlite` and `db.sqlite3` in one folder no longer overwrite each other; two entries that would still share a name give a warning
- **Monitor** - The app's own `apt list --upgradable` check no longer counts as "updates running" (only root package processes do), and "self-healing gave up" is no longer re-sent after a long update
- **Nginx directories from Settings** - The config editor, site list and PHP mapping use the Sites enabled / Sites available directories from Settings (new field) instead of fixed `/etc/nginx/sites-*` paths
- **SSH logs without auth.log** - SSH logs, attacker stats and recent login attempts fall back to the systemd journal when there is no `/var/log/auth.log` (e.g. Debian 12)
- **SSL boundary day** - The sidebar hint, dashboard table and SSL page now use the same "fewer days than the threshold" rule as the dashboard alerts
- **PM2 log rotation** - New `deploy/logrotate-vps-manager-pm2` for the app's PM2 logs, which grew without limit (see Backup setup)

### v2.3.1 - Ask Before Replacing Uploaded Files
- **Uploads no longer overwrite silently** - Uploading a file with the same name as an existing one (e.g. `index.php` in a live site) replaced it without asking. The Files page now checks first and asks once per upload: "Replace" overwrites the existing files, "Skip" (or Esc) uploads only the new ones. The server also refuses to overwrite without that confirmation, so a file that appears in the meantime or an upload from an old open page is never replaced unasked. A folder with the same name is never replaced. The audit log records whether a file was replaced

### v2.3.0 - New Look & Quieter Alerts
- **New look** - The interface now shares its style with muxdeck and the regiekamer: slate neutrals, flat panels with a thin edge, and teal as the one accent for links, focus and primary buttons. Status colours keep one meaning each (green = fine, amber = attention, red = wrong). The sidebar marks the current page with a teal bar, group headers are small caps, usage bars are teal until they cross a threshold, and large figures are lighter. The light theme follows the same palette
- **System fonts** - IBM Plex is replaced by the system font stack, the same as muxdeck. Pages no longer download web fonts
- **No more false alerts during updates** - Automatic updates (unattended-upgrades with needrestart) restart services such as fail2ban, which can take over a minute to stop. That produced an e-mail like "Service 'fail2ban' is deactivating". Service and PM2 alerts are now held while apt, dpkg, unattended-upgrade or needrestart runs, and a service that is in the middle of a restart gets up to 150 seconds to finish. Anything that is still down afterwards is reported as before
- **Backup: extra SQLite databases and config files** - `EXTRA_SQLITE_DBS` and `EXTRA_CONFIG_PATHS` in `.backup_env` back up apps outside `/var/www` (e.g. a tool in `/opt`). A failed backup now starts its alert with the reason (`Backup incomplete: ...`) instead of the summary
- **Fix: Updates history missed automatic upgrades** - The unattended-upgrades log is only readable for root and group adm, so the history never showed them
- **Fix: Backup page looked empty** when the backup log, `databases/` or `configs/` were root-only: no latest log, "No backup directory found" and no database dumps in the download list
- **Fix: false SSL expiry alert on Caddy** when an older certificate from another issuer was still on disk next to the valid one
- **Fix: fail2ban whitelist could be wiped** by a malformed save request (missing or invalid `ips`); it is now rejected
- **Fix: template units** such as `postgresql@16-main` could not be saved in Settings, restarted from the Services page or restarted by self-healing
- **NAS pull** - The VPS backup directory is configurable with `REMOTE_DIR` in the NAS `.backup_env`
- **Fix: Cronjobs** - Escape on the save confirmation also closed the edit dialog and lost your input
- **Fix: Notifications** - E-mail preferences were not saved when this device's push subscription no longer existed on the server

### v2.2.0 - Calmer Pages & Bug Fix Round
- **Collapsible sections** - Advanced and rarely used parts are folded away by default on Settings, Firewall, Backup, SSH logs, Updates, PHP, Cronjobs, Notifications, Network and Security audit. Headers show a short status (e.g. "No attack detected", "2FA active") and the open/closed state is remembered per browser. Settings opens the right section when a field is invalid
- **Fix: missed alerts after a restart** - With an empty notification log, the first monitor run after every start marked all active alerts as already sent. A service that failed to come up after a reboot was then never reported
- **Fix: stopped services vanished** - Auto-discovered services (PHP-FPM versions not in the config, ssh, cron, ufw) disappeared from the list when they went down instead of showing as down. Template instances such as `postgresql@16-main` can now be monitored
- **Fix: Backup page stayed green after a failed run**, and the webhook example was missing the required `X-Webhook-Secret` header
- **Fix: "Check" on the Updates page** only reloaded the cached list; it now really checks. The page also refreshes after an install
- **Fix: NAS pull failed for sites containing `.tmp` files** (checksum mismatch every day, no snapshot). A file vanishing during the VPS backup (rsync exit 24) no longer aborts the whole run
- **Security: fail2ban whitelist** accepted an IPv6 scope id with line breaks, which were written into `jail.local`
- **Security: own files stay protected** - Downloading, recursively chown/chmod-ing or deleting a folder that contains the VPS Manager installation no longer exposes or touches its config and secrets. Backup paths are validated more strictly
- **Security: terminal** - `sudo` commands no longer accept quotes, `$`, backslashes or braces, and abbreviated or combined forms of blocked options are caught
- **Fix: "Top attacking IPs" could be spoofed** through the username of an SSH login attempt
- **Firewall** - Lock-out confirmation also covers an SSH rule limited to your own address and deny rules for a network that includes it; `22/udp` no longer counts as an SSH rule; rules with logging are parsed correctly; unban reports a partial result instead of an error
- **Cronjobs** - Commands keep their exact whitespace, "Run now" follows cron's `%` rules, and the dialog keeps your input when saving fails
- **Caddy** - Sites with a placeholder address (`{$DOMAIN}`) no longer produce phantom sites or misplaced log blocks; the Config link opens the file the site is defined in
- **Locale-independent** - Commands run with a fixed locale, so UFW status, memory and other checks also work on non-English systems
- **Smaller fixes** - SSL page uses the configured warning thresholds, Stop/Start buttons follow the new state, a second upload no longer cancels the first, the permissions dialog works for files owned by system users, audit log filters cover their whole category, geo lookups are retried after a failure, the security audit detects services bound to a public address, several 500 errors on malformed input

### v2.1.1 - New App Icon
- **New app icon** - Standard icon (transparent corners), separate Android maskable icons with the glyph inside the safe zone, a full-bleed Apple touch icon and PNG favicons (32/16 px) replace the previous icon set and SVG favicon
- **Fix: Android notification badge was a white square** - The badge is drawn as a monochrome silhouette; a dedicated silhouette image is now used instead of the full-colour icon
- **Stable icon URLs** - `/manifest.json` versions icon URLs by file hash, so installed apps pick up a changed icon once without repeated "update icon" prompts. On iOS, re-add the app to the home screen to see the new icon

### v2.1.0 - Firewall Improvements
- **Fix: permanent bans did not block web traffic** - "Ban IP" and deny rules from the "Add rule" form were appended to the end of the UFW rule list. UFW uses the first matching rule, so a ban added after `allow 80/443` let the IP keep reaching the websites once fail2ban's temporary ban expired. Deny rules are now placed at the top (`ufw prepend`); allow rules still go at the end. Existing ban rules are left alone - see the release notes to check yours
- **UFW rule search and paging** - Search by port, IP, action or comment, filter on manual or fail2ban rules, 25/50/100 per page and a rule count; servers with hundreds of fail2ban rules no longer get one endless table
- **Lock-out protection** - Deleting the last rule that lets clients reach the SSH port, denying the SSH port from anywhere, or banning the IP you are connected from now asks for explicit confirmation first
- **IPv6 bans from the UI** - The ban form accepted IPv4 only, although the server already supported IPv6
- **Whitelist shows unsaved changes** - Adding or removing an entry is only applied on Save; the page now says so and warns before you leave with unsaved edits

### v2.0.2 - NAS Pull Script Fix
- **Fix: `LOCAL_DIR` in the NAS `.backup_env` was only half applied** - `nas-pull-backup.sh` derived `DATA_DIR`, `SNAPSHOT_DIR`, `LOG` and the lock file from the default `/volume1/Backup/vps` before reading `.backup_env`. A custom `LOCAL_DIR` there therefore still pulled into, snapshotted and locked the default location. `.backup_env` is now read first (the same fix `vps-backup.sh` got in v2.0.1)

### v2.0.1 - Backup Script Fixes
- **Fix: `.backup_env` overrides were applied too late** - The script derived `SKIP_CONFIG_DIRS`, the checksum file and the lock file from the defaults *before* reading `.backup_env`. A custom `SKIP_DIRS` therefore still copied `.env`/`wp-config.php` from the skipped directories, and a custom `BACKUP_DIR` wrote the checksum manifest and lock file to the default location. `.backup_env` is now read first
- **Database users and grants are backed up again** - A restore brought back every table but no DB user or privilege, so no site could connect. `vps-backup.sh` now writes `databases/_grants_DATE.sql.gz` (MariaDB `mysqldump --system=users`); on MySQL it logs a warning instead of failing the backup
- **README** - New screenshots of the v2.0 design (with fictional demo data) and an updated feature list
- **Docs** - Installing the manager outside `/var/www/vps-manager` needs `BACKUP_ENV` in the cron line plus `SKIP_DIRS`/`MANAGER_DATA_DIR` in `.backup_env`; see *VPS Backup Script*

### v2.0.0 - New Design, Much Faster, Security & Reliability Overhaul
- **New design** - Calmer interface with dark and light themes (follows the OS or a toggle), sidebar status hints, a "Needs attention" dashboard with one resources panel (1h/6h/24h), tables with problems first, self-hosted IBM Plex fonts; no external resources at all
- **Much faster** - Slow collectors (apt, certbot, HTTP checks, log scans, disk usage) are served from cache and refreshed in the background (stale-while-revalidate, single-flight); parallel dashboard collection; log pages read only the tail of large logs; long-lived static caching and gzip
- **Security** - Web terminal `sudo` limited to read-only commands (several allowed commands could yield a root shell); the file browser can no longer read the manager's own secrets; sessions are revoked on password/2FA changes; SMTP TLS certificate verification (opt-in for existing setups); stricter config validation; IPv6-aware login rate limiting
- **Reliability** - Failed self-updates roll back; the update keeps running when the browser tab closes; cron/UFW edits verify that the target did not change; config editors can no longer save empty or stale content; nginx/Caddy saves validate and restore properly; dismissed alerts return when the problem recurs
- **Fixes** - Expired push subscriptions were never removed, duplicate nginx `access_log` lines, phased-update parsing hid security updates, loopback DDoS false alarms, PM2 monitoring going blind, backup script deleting config copies in the same run, command palette Enter rebooting without confirmation, many HTTP 500s on unusual input — full list in `ANALYSIS-2.0.0.md`
- **Upgrade notes** - See `RELEASE.md`: reinstall `vps-backup.sh`/`nas-pull-backup.sh` manually; password/2FA changes now log out other sessions; alert categories are key-based ("High connection count" is now DDoS)

### v1.10.2 - Update Button Fallback
- **In-app updater falls back automatically** - If the update progress stream fails before delivering a single event (as it did in v1.9.0/v1.10.0), the button now automatically installs the update via the plain install endpoint instead of stranding the user. No live step-by-step progress in that case, but the update completes and the page reloads

### v1.10.1 - Critical Fix: In-App Updater Broken Since v1.9.0
- **Fix: in-app updater failed instantly** - The update progress stream set a hop-by-hop `Connection: keep-alive` header, which waitress (the production server since v1.9.0) rejects before sending anything; clicking *Install update* did nothing. Updating from v1.9.0/v1.10.0 requires one manual update (`git fetch origin && git reset --hard origin/main`, `venv/bin/pip install -r requirements.txt`, `pm2 restart vps-manager`)
- **Fix: update lock could leak** - A stream that failed before starting never released the update lock, blocking every retry (including apt updates) with "Another update operation is already running" until a restart
- **Fix: silent failure in the update UI** - A failed token request (e.g. expired session) left the progress stepper stuck with no error; it now shows a clear message

### v1.10.0 - Security Audit, Self-Healing Services & Smarter Alerts
- **Security Audit page** - Nine read-only hardening checks with a weighted score and concrete recommendations: SSH root login & password authentication (effective `sshd -T` config), UFW active, fail2ban running, unattended-upgrades enabled, pending security updates, pending reboot, dashboard 2FA, backup freshness, and unexpected publicly listening ports
- **Self-healing services (opt-in)** - The monitor automatically restarts a down service (capped per service per 24h, default 3×) with audit logging and notifications; a service that keeps failing triggers a "gave up" alert instead of an endless restart loop
- **Predictive disk-full alert** - A linear fit over the collected metrics history warns when `/` is projected to be full within 14 days (error within 3 days) — before the disk fills up, not after
- **Reboot-required alert** - Detects `/var/run/reboot-required` (e.g. kernel updates) and surfaces it on the dashboard and in the daily update notification
- **Health score** - The dashboard shows an overall 0-100 health score computed from active alerts, with color-coded label
- **Fix: dashboard restart button never worked** - It called `/service/<name>/restart` while the route is `/services/restart/<name>`; every click was a silent 404
- **Fix: monitor loop skipped its pause after the first cycle** - After seeding existing alerts at startup, `continue` bypassed the pacing sleep and immediately started a second full monitoring cycle
- **Fix: IPv6 addresses could not be banned/unbanned** - fail2ban bans IPv6 too, but the ban/unban endpoints only accepted IPv4
- **Fix: HTTP 500 on non-ASCII 2FA codes** - TOTP and email code verification now compare bytes; garbage input gets "Invalid code" instead of a server error
- **Fix: websites page could crash** - An nginx `access_log`/`error_log` directive without a value caused an `IndexError` that broke the whole site list
- **Fix: push preferences for an unknown device reported success** - Now returns 404, consistent with the per-device endpoint

### v1.9.0 - Production Server, Update Rollback & Bug Fixes
- **Production WSGI server** - The app now serves via waitress instead of the Flask dev server (with automatic fallback if waitress is missing); SSE update progress streams per event
- **Self-update rollback watchdog** - The updater arms a detached watchdog before restarting; if the new version fails its `/health` check, it automatically rolls back to the previous commit, restarts, and records an audit entry plus a notification. A broken release can no longer leave the dashboard unreachable
- **Health endpoint** - New unauthenticated `GET /health` for uptime monitoring, PM2 health checks and reverse proxy checks
- **Manager state now backed up** - `vps-backup.sh` includes the manager's `data/` directory (settings, 2FA secret, session key, VAPID keys) as a separate tarball; previously a disk failure meant a 2FA lockout and losing all push subscriptions
- **TOTP replay protection** - Each 2FA time step is accepted at most once, so an observed/intercepted code cannot be reused within its validity window
- **Session fixation protection** - The session is fully regenerated on every successful login
- **Fix: corrupt config silently wiped** - A corrupt `config.json` is now logged and preserved as `config.json.corrupt` instead of being silently replaced with defaults on the next save
- **Fix: NAS webhook broke on multi-line errors** - `json_escape` in `nas-pull-backup.sh` now escapes newlines/control characters, so failure reports with rsync output no longer produce invalid JSON
- **Fix: backup script could report success on partial failure** - `find | while` pipe subshells hid errors from `set -e`/the ERR trap; replaced with process substitution
- **Fix: file browser symlink handling** - All file routes resolve symlinks consistently (realpath) for both the permission check and the actual access; deleting a symlink now removes the link itself (deleting a directory symlink previously errored)
- **IPv6 support in firewall** - Whitelist and UFW rule validation now accept IPv6 addresses and CIDR (server and client side)
- **Faster website checks** - Per-site HTTP status checks (Nginx and Caddy) run in parallel instead of sequentially; with many sites this cuts page load from the sum of all checks to the slowest single check
- **Memory housekeeping** - Expired TTL/IP-geolocation cache entries are swept periodically instead of accumulating forever
- **Security headers** - Added `Strict-Transport-Security` (HSTS)
- **Generic defaults** - Removed environment-specific values (deploy paths, usernames, hostnames) from the backup scripts and file browser; everything is configurable via `.backup_env` and the file browser enumerates real system accounts
- **Dependency pinning & CI** - `requirements.txt` now uses bounded version ranges; new GitHub Actions workflow runs syntax checks, critical lint and shell checks on every push
- **Misc** - Login page uses the locally vendored Inter font (Google Fonts reference removed), logrotate config shipped in `deploy/`, UFW table refresh errors now show feedback instead of failing silently, shared HTML escaping helper deduplicated

### v1.8.0 - Security & Robustness Hardening
- **Web terminal locked down** - Removed interpreters that can spawn commands or files (awk, sed, find, xargs, php, git, tar, mysql) from the allowlist, rejected sudo flags (`sudo -u ...`), and blocked command substitution/process substitution/newlines. Previously a logged-in user could obtain a root shell via e.g. `sudo awk 'BEGIN{system("id")}'`
- **Root cronjobs require confirmation** - Adding or running a cronjob that runs as root now asks for explicit confirmation in the UI, and all cron actions are recorded in the audit log
- **Fix: DDoS detection never fired** - `ss` with a state filter omits the State column, so the per-IP connection count read the wrong column (`$5` instead of `$4`) and the "Possible DDoS" alert could never trigger
- **Fix: Caddy log block inserted reversed** - This made `caddy validate` fail, so in Caddy mode the app rewrote all configs on every cache expiry, failed validation, and rolled back — in a loop
- **Fix: monitor crash without alerts** - `cooldown` was only assigned inside `if alerts:` but used unconditionally in the cleanup; after a restart with stale entries every monitor cycle crashed silently
- **Concurrency races resolved** - Shared locks around read-modify-write of `subscriptions.json` / `notification_log.json` / `notification_history.json` and all config writers (password, 2FA, SMTP, notification preferences, dismiss alert), so the monitor thread and web requests no longer overwrite each other's changes
- **More robust self-update** - Now aborts before the restart if git reset, the file copy or pip install fails (no more half-applied updates), always runs `pip install`, and restarts via a delayed thread so the response is sent first
- **Push notifications** - Broader error handling so one broken subscription doesn't break the send loop, and cooldown state is persisted immediately after every successful push (no more duplicate notifications after a network error)
- **Faster IP geolocation** - Lookups are cached per IP (24h) and fetched in parallel with a hard time limit, instead of up to 100 sequential calls that could block the SSH logs page for minutes
- **CLI tool** - Deploy now stops on a failed `npm install`/`build` (no broken build going live), all SSH/local calls have timeouts, `rsync --delete` is preceded by a source check (prevents wiping the remote on an empty/unmounted source), and source paths are resolved per OS (Linux vs macOS)
- **Stored XSS fixed** - `escHtml()`/`escapeHtml()` now also escape quotes, so a malicious country name from the external geo API cannot break out of a `title="..."` attribute
- **Security headers** - Added Content-Security-Policy, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` and `Referrer-Policy`; ProxyFix so rate limiting and audit logs see the real client IP; server binds to loopback by default; timing-safe username comparison; logout via CSRF-protected POST; Caddy SSL expiry in UTC; auth.log parser now also understands Ubuntu 24.04's ISO8601 format

### v1.7.5 - Daily Update Notification Window
- **Fix: duplicate/nighttime update notifications** - System and app update notifications are now batched and sent at most once per day, after a configurable time (default 08:00). Previously you could be woken at night when a new apt package or GitHub release appeared, and every change in the update count (5 → 6 available) produced yet another notification
- **New "Updates notification time" setting** - Configurable in Settings → Monitor & Notifications; pending update notifications wait for this time before being pushed/emailed
- **Applies to push and email** - Both channels use the same daily gate (separate markers per channel); dashboard alerts remain visible in real time

### v1.7.4 - PWA Icon Update Loop Fix
- **Fix: Android repeatedly prompting to update the icon** - The maskable icon variant in the manifest pointed to the same 512px PNG as the "any" purpose, while the VPS logo sits too close to the edges for a valid maskable safe zone (central 80%). This kept Chrome on Android queueing WebAPK updates. The maskable purpose was removed so Android uses the standard icon without masking
- **Service worker pre-cache cleaned up** - Removed the stale `/static/manifest.json` reference from the pre-cache list (the manifest is served from `/manifest.json` since v1.7.3); SW cache bumped to v4 so existing installs pick it up
- **Note for users:** if the "icon update" prompt keeps appearing on Android after this update, remove the PWA and reinstall it — that resets Chrome's WebAPK identity

### v1.7.3 - Uptime False Positives & PWA Install Fixes
- **Fix: false "site is down" alerts after reboot** - The uptime alert now requires two consecutive failed checks before a site is marked offline, preventing critical emails for sites still starting up after a VPS reboot
- **Fix: PWA not installable on Android** - The service worker was registered with `scope: '/'` from `/static/sw.js`, but Flask's static handler doesn't send a `Service-Worker-Allowed` header, so Chrome silently rejected the registration and the install prompt never appeared. The SW and manifest are now served from the app root with the correct headers
- **Improved manifest** - Added `scope`, `id` and a maskable icon for a better Android install experience
- **Fix: duplicate notification emails within the same minute** - Extra dedup on `(category, message)` within a single monitor cycle, so two alerts with different `key` fields but identical text no longer both produce an email; the notification log is also persisted immediately after every successful email so a second app process (e.g. a duplicate PM2 instance) sees the send and doesn't mail again

### v1.7.2 - Email Notification Dedup Fixes
- **Fix: duplicate emails on flapping alerts** - Values oscillating around a threshold (RAM, disk, load) could trigger a new email every 5 minutes because the cooldown entry was cleared too early; resolved alerts now keep their cooldown
- **Fix: notification burst after restart** - The first monitor cycle after a (re)start seeds the notification log with existing alerts without sending, preventing all active alerts from being emailed at once

### v1.7.1 - Notification Fixes & 2FA Email Improvements
- **Code in subject line** - The verification code is now visible in the email subject for quick recognition on your phone
- **Smart copy support** - Adjusted the text pattern so Samsung/Android/iOS automatically detect the code and offer a "Copy" button in notification popups
- **Fix: notifications page hanging** - The page hung on "Checking notification support..." without an active PWA/service worker; email preferences now load immediately, independent of push status
- **Fix: Enable Push crash** - The button is now hidden when push is unavailable (it was clickable but crashed)
- **Fix: app_update missing from defaults** - Push subscribe and preference fallbacks now include all notification categories

### v1.7.0 - Email Notifications & SMTP Sender Name
- **Email notifications** - Per-category email alerts alongside push notifications (matrix UI with Push/Email columns)
- **SMTP sender name** - Configurable "From name" for outgoing emails (e.g. "VPS Manager")
- **Notification recipient** - Separate email address for alert notifications (defaults to from address)
- **Independent dedup** - Push and email notifications use separate cooldown tracking
- **Always-visible categories** - Notification categories card visible without active push subscription

### v1.6.1 - Banned IPs Pagination
- **Pagination** - Banned IPs list now paginated with 25/50/100 items per page selector
- **Search filter** - Search banned IPs by IP address, jail, country, or reason
- **Reason column** - Human-readable ban reasons (e.g. "SSH brute force", "Bot/scanner detected", "Repeat offender") based on jail type

### v1.6.0 - Email 2FA & SMTP Settings
- **Email 2FA** - Two-factor authentication via email as alternative to authenticator app (TOTP)
- **SMTP Settings** - Configure external SMTP server in Settings (host, port, encryption, credentials, from address)
- **2FA method choice** - Choose between Authenticator App or Email 2FA, switch between methods anytime
- **Email verification flow** - 6-digit codes with 10-minute expiry, resend button with 60s cooldown, brute-force protection (max 5 attempts)
- **Test email** - Send a test email directly from Settings to verify SMTP configuration
- **Security** - Timing-safe code comparison, SMTP connection leak protection, rate limiting on resend, no SMTP errors leaked to login page

### v1.5.8 - SSH Logs Layout & Persistent Settings
- **SSH Logs layout** - Compact SSH Overview panel, Top Attacking IPs takes full width, responsive grid
- **Persistent env settings** - Port, credentials auto-saved to `.env` before updates

### v1.5.7 - Persistent Environment Settings
- **Auto .env file** - Runtime settings (port, credentials) are automatically saved to `.env` before each update, preventing config loss
- **.env loader** - App loads `.env` file at startup (doesn't override existing env vars)
- **Configurable port** - `VPS_MANAGER_PORT` env var now persists across updates via `.env`

### v1.5.6 - Configurable Port & UX Improvements
- **Configurable port** - Set `VPS_MANAGER_PORT` environment variable to run on a custom port (default: 5050). Fixes port reset on update.
- **Dynamic sidebar** - PM2, PHP, Databases menu items auto-hidden when not installed
- **Services page** - Only shows actually installed services (no more phantom "inactive" entries)
- **Cronjobs UX** - Better schedule labels (Mon-Fri, 8-18:00), hidden raw cron expressions, no duplicate entries
- **Auto git init** - Update mechanism initializes git repo automatically on first use
- **Caddy parser fixes** - Fixed import path doubling, log directives leaking as domains, rollback on invalid config
- **Security** - Shell injection fixes, terminal bypass prevention, CSRF on SSE, XSS fixes

### v1.5.0 - Caddy Web Server Support
- **Caddy support** - Full Caddy web server support alongside Nginx (either/or model, configurable in Settings)
- **Caddyfile editor** - Config editor with Caddyfile syntax highlighting, validation (`caddy validate`), and site enable/disable
- **Caddy log viewer** - JSON log parsing with structured error/access log display, journalctl fallback
- **Caddy auto-HTTPS** - SSL certificate management via Caddy's built-in ACME (no certbot needed)
- **Auto-detection** - Detect installed web server automatically via Settings page
- **Dynamic UI** - Sidebar, command palette, SSL page, and websites page adapt based on active web server
- **Security hardening** - Path traversal protection on all Caddy config routes, log path validation, config path restrictions
- **CLI tool** - Auto-detection via SSH, Caddy sites/logs/SSL support, `--web-logs` alias

### v1.4.0 - Security Hardening
- Fixed 24 security audit findings across 5 priority levels
- Input validation, path traversal protection, CSRF hardening

### v1.3.0 - Uptime Monitoring & DNS
- Uptime monitoring with response time charts
- DNS record viewer per domain

### v1.2.0 - Push Notifications & PWA
- Web Push notifications with configurable categories
- PWA support with service worker

### v1.1.0 - File Browser & Cronjobs
- File browser with editor, upload, permissions
- Cronjob CRUD editor

### v1.0.0 - Initial Release
- Server dashboard with service monitoring
- Nginx config editor, SSL management
- Firewall, backup monitoring, audit log

## License

MIT License - feel free to use and modify.
