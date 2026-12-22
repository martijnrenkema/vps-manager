# v2.4.3 — Complete Backups and Missed Alerts

The backup script skipped files while reporting success, and some outages were never reported. Both are fixed, along with some thirty smaller bugs.

## Upgrading

Update in the app as usual. **Then reinstall the backup scripts if you use them** — the updater does not do this, and without it your backups stay incomplete:

- On the server, from the VPS Manager directory: `sudo install -m 750 web/vps-backup.sh /usr/local/bin/vps-backup.sh`
- Copy `web/nas-pull-backup.sh` to your NAS.

Your settings in `.backup_env` are kept. The first backup is somewhat larger, because it contains more. The Backup page now tells you when the installed script on the server is outdated.

Two things you may notice:

- **You may have to sign in again.** If other users on the server could read `data/.secret_key`, the app replaces it, because with that key anyone can make a valid session.
- **The app does not start when `config.json` cannot be read.** It used to start with default settings, which means without 2FA. The log says which file to fix.

## What's new

### Backups

**Files that were left out.** Among others: WordPress `mu-plugins` and `languages`, an app or second WordPress in a subdirectory of a WordPress site, stored procedures and events, the crontabs of root and other users, and in `/etc/nginx` everything except `sites-available` and `conf.d`. The changelog in the README has the full list.

**One problem no longer stops the rest.** A broken database view or one unreadable directory ended the run, and everything after it was skipped. The run now continues and is reported as incomplete, with the reason. Older dumps of a database that cannot be dumped are kept.

**No more hanging runs.** A locked SQLite database or a dashboard that did not answer could block all later backups.

**The NAS pull repairs damaged files** instead of failing every day.

### Alerts

**A second outage is reported.** A site or service that recovered and failed again within an hour stayed silent for as long as it was down.

**A failed measurement is not "all fine".** When `pm2`, `certbot`, MySQL or systemd did not answer, running alerts disappeared.

**Push notifications no longer replace each other**, and a dismissed alert comes back when the problem returns.

### Dashboard

**Config editor on phones:** a tap landed on another line than the one you saw. Check configs you recently edited on a phone.

**File editor:** saving on a full disk no longer empties the file, and unsaved changes survive an expired session. Uploads keep their name (`.htaccess` became `htaccess`).

**Restarting nginx or Caddy** only happens when the configuration is valid. A restart with a broken configuration took down every site, and the dashboard with it.

**Signing in again during the 2FA step** no longer counts as a wrong code.

Also: correct cron descriptions, a CPU list of all processes, a readable update history, and fixes in the terminal, Network page and notification settings.
