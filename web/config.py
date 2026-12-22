"""
VPS Manager - Configuration Module
Loads, saves and provides defaults for all configurable values.
"""

import json
import logging
import os
import tempfile
import threading
from pathlib import Path

DATA_DIR = Path(__file__).parent / 'data'
DATA_DIR.mkdir(exist_ok=True)

CONFIG_PATH = DATA_DIR / 'config.json'

_config_lock = threading.Lock()


def get_default_config():
    """Return all default configuration values"""
    return {
        "auth": {
            "username": "admin",
            "password_hash": None,
            "totp_secret": None,
            "tfa_method": None,
            "tfa_email": None,
            "session_lifetime_hours": 24,
            # Opgehoogd bij wachtwoord-/2FA-wijziging: maakt oude sessies ongeldig
            "session_epoch": 0,
            # Passkeys (WebAuthn): alleen publieke sleutels, per hostnaam
            "passkeys": [],
            "passkey_user_id": None,
        },
        "smtp": {
            "host": "",
            "port": 587,
            "username": "",
            "password": "",
            "encryption": "starttls",
            "verify_tls": True,
            "from_name": "",
            "from_address": "",
        },
        "services": ["nginx", "php8.3-fpm", "mariadb", "fail2ban"],
        "thresholds": {
            "disk_warning": 80,
            "disk_critical": 95,
            "memory_warning": 85,
            "swap_warning": 50,
            "ssl_warning_days": 14,
            "ssl_critical_days": 3,
        },
        "monitor_interval": 300,
        "notification_cooldown": 3600,
        "updates_notification_time": "08:00",
        "vapid_mailto": "mailto:admin@localhost",
        "file_browser": {
            "default_path": "/var/www",
            "allowed_paths": ["/var/www"],
        },
        "backup": {
            "log_path": "/var/log/vps-backup.log",
            "backup_dir": "/var/backups/vps/",
            "db_backup_dir": "/var/backups/vps/databases/",
            "webhook_secret": "",
        },
        "ddos_detection": {
            "enabled": True,
            "connection_threshold": 100,
            "syn_threshold": 50,
            "single_ip_threshold": 50,
        },
        "auto_heal": {
            "enabled": False,
            "max_restarts_per_day": 3,
        },
        "web_server": "nginx",
        "nginx": {
            "error_log": "/var/log/nginx/error.log",
            "access_log": "/var/log/nginx/access.log",
            "sites_available": "/etc/nginx/sites-available/",
            "sites_enabled": "/etc/nginx/sites-enabled/",
        },
        "caddy": {
            "config_file": "/etc/caddy/Caddyfile",
            "sites_dir": "/etc/caddy/sites/",
            "access_log": "/var/log/caddy/access.log",
            "error_log": "/var/log/caddy/error.log",
            "data_dir": "/var/lib/caddy/.local/share/caddy/",
        },
        "phpmyadmin_path": "/phpmyadmin/",
        "notification_email": "",
        "email_notifications": {
            "critical": False,
            "warnings": False,
            "updates": False,
            "security": False,
            "ddos": False,
            "backup": False,
            "app_update": False,
        },
        "dismissed_alerts": [],
    }


def _deep_merge(base, override):
    """Recursively merge override into base, returning merged dict"""
    result = base.copy()
    for key, value in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def load_config():
    """Load config from disk, merged with defaults for any missing keys"""
    defaults = get_default_config()
    if CONFIG_PATH.exists():
        try:
            with open(CONFIG_PATH, 'r') as f:
                user_config = json.load(f)
            if not isinstance(user_config, dict):
                raise json.JSONDecodeError('top level is not an object', '', 0)
            # Migratie (v2.0): certificaatcontrole voor SMTP is nieuw. Een
            # bestaande SMTP-config zonder deze key behoudt het oude gedrag
            # (niet verifiëren): anders kan een self-signed mailserver na de
            # update geen e-mail-2FA-codes meer versturen = buitengesloten.
            # De Security Audit raadt aan hem aan te zetten.
            smtp = user_config.get('smtp')
            if isinstance(smtp, dict) and smtp.get('host') and 'verify_tls' not in smtp:
                smtp['verify_tls'] = False
            merged = _deep_merge(defaults, user_config)
            # Geldige JSON met een verkeerde structuur ({"auth": null}) liet de
            # app anders bij het starten crashen op CONFIG['auth'].get(...).
            for key, default in defaults.items():
                if isinstance(default, dict) and not isinstance(merged.get(key), dict):
                    logging.getLogger('vps-manager').error(
                        "config.json: '%s' has an invalid type, using defaults for it", key)
                    merged[key] = default
            return merged
        except json.JSONDecodeError as e:
            # Stil terugvallen op defaults zou alle instellingen (incl. 2FA en
            # wachtwoord-hash) onaangekondigd "wissen". Bewaar het kapotte
            # bestand zodat het handmatig te herstellen is — de eerstvolgende
            # save_config() overschrijft config.json anders met defaults.
            corrupt_path = CONFIG_PATH.with_name(CONFIG_PATH.name + '.corrupt')
            try:
                os.replace(CONFIG_PATH, corrupt_path)
            except OSError:
                corrupt_path = CONFIG_PATH
            logging.getLogger('vps-manager').error(
                "config.json is corrupt (%s); falling back to defaults. "
                "The unreadable file is kept at %s", e, corrupt_path)
        except OSError as e:
            # Niet met defaults verder: dan staat 2FA uit, geldt het wachtwoord
            # uit .env, en overschrijft de eerste save_config() de echte config.
            raise SystemExit(f"Could not read {CONFIG_PATH} ({e}). Not starting without it: that would "
                             "turn off 2FA. Fix the owner/permissions of this file and restart.")
    return defaults


def save_config(config):
    """Save config to disk with thread safety (atomic write)"""
    with _config_lock:
        fd, tmp_path = tempfile.mkstemp(dir=str(CONFIG_PATH.parent), suffix='.tmp')
        try:
            with os.fdopen(fd, 'w') as f:
                json.dump(config, f, indent=2)
                # Zonder fsync kan na een crash/stroomuitval een leeg bestand
                # achterblijven: terugval op defaults = 2FA en wachtwoord kwijt.
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, str(CONFIG_PATH))
        except BaseException:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
