# v2.4.0 — Passkeys

Sign in with Touch ID, a fingerprint or a security key, in one step.

## Upgrading

Update in the app as usual. The update installs one new Python package, `webauthn`. On Python 3.8 it is skipped and the app runs without passkeys.

Nothing changes until you add a passkey: the login page only shows the passkey button once one is registered for the address you're on.

Optional: copy `web/nas-pull-backup.sh` to your NAS if you want the new `WEBHOOK_RESOLVE` setting (see below). Old copies keep working.

## What's new

**Passkeys.**
- Settings → Passkeys → **Add passkey** registers Touch ID, Windows Hello, an Android fingerprint or a security key. Your current password is asked first.
- The login page then shows **Sign in with passkey**. One fingerprint and you're in, without password or 2FA code.
- Safer than password + code: a passkey can't be phished (the browser only gives it to the address it was made for), every sign-in needs your fingerprint, face or device PIN, and the server only stores a public key.
- Password + 2FA keeps working as a fallback. Removing a passkey signs out your other sessions.
- Needs HTTPS and a domain name. A passkey belongs to one hostname; on another address you add a new one.

**Dashboard only inside your tailnet.** The README now explains how to take the dashboard off the internet and serve it only over Tailscale with `tailscale serve`, with nginx on a loopback port in between. Your public sites are not affected.

**NAS pull: `WEBHOOK_RESOLVE`.** For a dashboard that is only reachable over Tailscale while the NAS can't look up `*.ts.net` names: `WEBHOOK_RESOLVE=vps.example.ts.net:443:100.x.y.z` in the NAS `.backup_env` points the webhook at the tailnet IP.
