# v2.4.1 — Real Client IP and HTTPS Behind the Proxy

Passkeys can now be added, and the app sees who is really connecting.

## Upgrading

Update in the app as usual.

Your reverse proxy must send `X-Forwarded-For` and `X-Forwarded-Proto`. The nginx and Caddy examples in the README do. Is the proxy not on the same server (connecting from another address than `127.0.0.1`)? Set `VPS_MANAGER_TRUSTED_PROXY=<its IP>` in `.env`; otherwise the app keeps working as before, without real client IPs.

## What's new

**Fix: passkeys could not be added.** Settings said "Passkeys need HTTPS" on an HTTPS dashboard. The web server (waitress) removed the proxy's `X-Forwarded-Proto` header, so the app always thought it was served over plain HTTP.

**Fix: every visitor had IP 127.0.0.1 (since v1.9.0).** The same thing happened to `X-Forwarded-For`. As a result:
- the login rate limit was shared by all visitors: five wrong passwords from anywhere locked everyone out for five minutes, including you;
- the audit log showed 127.0.0.1 for everything;
- the warning before banning your own IP never triggered.

Waitress now trusts the reverse proxy on `127.0.0.1`. Direct connections from anywhere else still can't fake these headers.
