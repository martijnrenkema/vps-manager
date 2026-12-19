# v2.4.2 — Password Check for 2FA Changes and a Tailscale-Aware Audit

Turning on 2FA now asks for your password, and the security audit no longer counts Tailscale ports as public.

## Upgrading

Update in the app as usual. Nothing changes on the server.

## What's new

**2FA setup asks for your current password.** Adding a passkey, turning off 2FA and changing the password already asked for it; turning on 2FA did not. Someone with a taken-over session could switch 2FA to their own authenticator app or email address and lock you out at your next sign-in. Authenticator setup now asks for the password next to the 6-digit code, email setup before the code is sent.

**Password checks in Settings count towards the login rate limit.** The password asked for passkeys, 2FA and password changes could be guessed without limit from an open session. Five wrong attempts in five minutes now block further attempts from that address, sign-ins included, as on the login page.

**Email 2FA: setup code and sign-in code are kept apart.** Both used the same code slot. A code sent to a new, not yet verified address could complete a pending sign-in, a sign-in code could complete the setup of another address, and starting setup made a sign-in code that had just been sent invalid.

**Security audit: Tailscale ports are no longer "unexpected public ports".** Listeners on the Tailscale interface or on a tailnet address (tailscaled itself, `tailscale serve`) counted as public, so a dashboard served only over Tailscale always got this warning and a lower score. Only the tailnet can reach them.

**File browser: changing ownership no longer follows a swapped-in symlink.** `chown` now runs with `-h`. If a site user replaces the file with a symlink (to `/etc/sudoers`, say) right after the path check, only that link changes owner.
