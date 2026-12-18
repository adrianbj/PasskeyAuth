# PasskeyAuth

WebAuthn passkey login for the ProcessWire admin.

Sign in to ProcessWire with a passkey — Touch ID, Face ID, Windows Hello, an iPhone via QR/hybrid, or a hardware security key — instead of (or alongside) a password.

- **Phishing-resistant** by design (origin-bound credentials)
- **Passwordless** — uses discoverable credentials, no username typing
- **Per-user, per-device** — register multiple passkeys per account, label and revoke individually
- **Hardened** — anchored origin checks, CSRF, rate limiting, atomic per-user cap, signature-counter rollback rejection, structured failure logs

## Requirements

- ProcessWire ≥ 3.0.173
- PHP ≥ 8.1
- HTTPS in production (browsers refuse WebAuthn on insecure origins; `localhost` and `127.0.0.1` are exempt for development)
- A modern browser with WebAuthn support (Chrome 67+, Safari 14+, Firefox 60+, Edge 18+)

## Configure

**Modules → Configure → PasskeyAuth**

| Setting | Description |
|---|---|
| **Application name** | Friendly name shown in the OS biometric prompt. Defaults to your host. |
| **Relying Party ID** | Hostname WebAuthn binds credentials to. Must equal the admin host or a registrable suffix (e.g. RP ID `example.com` works for `admin.example.com`). **Do not change after passkeys are registered** — existing keys will stop working. |
| **Allowed roles** | Only users with at least one of these roles can register or use passkeys. Fail-closed: with no roles selected, no one can use passkeys. |
| **Show registration banner** | Auto-prompt logged-in admins (in allowed roles) without a passkey to register one. |
| **Ask for the password before adding a passkey** | Minutes since the last sign-in within which a passkey can be added straight away. After that the person is asked for their password first (or can sign out and in again). `0` (default) never asks. A signed-in session is not proof of who is at the keyboard: without this, someone at an unlocked computer or with a stolen session cookie can add a passkey of their own and keep access after the password changes. Wrong passwords are counted per account (5 in 15 minutes). Removing and renaming passkeys are never held up. |

## Use

### Register a passkey

After install, allowed-role admins see a yellow banner across the top of the admin chrome:

> 🔑 Add a passkey for faster, more secure sign-in. **[Set up]** [Don't show again]

Click **Set up**, complete the OS biometric / security-key prompt, and a passkey is registered to your account. You can also register from the user-edit page (`Profile` for self, `Access → Users → [user]` for superusers managing others).

### Sign in with a passkey

The login form gains a **Sign in with passkey** button. Click it, select your passkey from the OS prompt, and you're in — no username, no password.

Username autofill (`autocomplete="username webauthn"`) is also wired up, so browsers that support conditional UI will surface available passkeys when you focus the username field.

### Manage passkeys

The user-edit / profile screen shows a **Passkeys** fieldset listing all registered passkeys for that user, with their label, registration date, and last-used date. Click a name to rename, click **Delete** to remove one. Superusers can manage any user's passkeys; non-superusers can manage only their own.

### Frontend management endpoints

Off by default. Tick **Enable frontend management endpoints** (Modules → Configure → PasskeyAuth) to register these URL hooks on the neutral login-API path, so a non-admin page can offer passkey management without ever referencing the admin URL:

| URL | Purpose |
|---|---|
| `/passkey-auth/manage/register-options` | Start registering a new passkey for the logged-in user |
| `/passkey-auth/manage/register-finish` | Complete registration |
| `/passkey-auth/manage/rename` | Rename a stored passkey |
| `/passkey-auth/manage/delete` | Delete a stored passkey |

They run the same `Endpoints` logic as the admin surface (POST + login + CSRF + role allow-list + ownership already enforced there), so enabling the toggle does not by itself change who can act — it only changes where the endpoints are reachable from.

Three hooks let a site customize behavior, and two methods are there for it to call:

- **`___passkeyRegistered(User $user, int $passkeyId, User $by, string $name): void`** — called after a passkey is stored; does nothing by default. Hook it to tell the account's owner (an email, say): nothing else does, and a passkey somebody else added is access that outlasts a password change. `$by` is the signed-in user who added it.
- **`countForUser(User $user): int`** — how many passkeys an account has, for example to remind the owner to review them after a password reset.
- **`removeAllForUser(User $user, string $reason = ''): int`** — removes every passkey an account has and logs it. For deliberate use when an account is known to be in someone else's hands. It is not meant for every password reset: a reset is only as strong as the person's email, and this would let it destroy their stronger credentials.

- **`___loginRedirectUrl(User $user, string $returnUrl = ''): string`** — where a successful passkey login sends the user. By default that is the admin page they were asking for when the login form appeared (`$returnUrl`, already checked to be a same-site path inside the admin), or the admin root when there is none; hook it to route non-admin audiences (e.g. subscribers) elsewhere.
- **`___allowPasskeyRegistration(User $user): bool`** — gates who may enroll a new passkey, default `true`. Enforced inside `Endpoints::registerOptions/registerFinish`, so it applies on **every** registration surface — the frontend URL hooks and the admin dispatcher alike — not just non-admin pages. Hook it to restrict enrollment for specific accounts (e.g. deny users whose identity is federated upstream and can't be backed by a local passkey). Rename and delete are deliberately **not** gated: a user who later loses eligibility must still be able to revoke passkeys they already registered, so credentials never get stranded with no UI to remove them.

## Security

This module is designed for production deployment of an admin login surface. Code-level hardening is documented inline (search `SEC-D`, `SEC-E`, `SEC-F` markers).

### Threat model and trust boundaries

The login endpoints are guest-reachable; the management endpoints are admin-gated. Trust boundaries enforced inside the code:

1. **Page gate** (admin URL prefix) — keeps unauthenticated users out of management endpoints.
2. **Role allow-list** — only configured roles can register or use passkeys.
3. **Ownership check** — non-superusers can only manage their own passkeys.
4. **CSRF** — every mutation endpoint validates a per-session token.
5. **WebAuthn binding** — userHandle must match the credential row's user_id; counter rollback is rejected; challenge is bound per-ceremony per-session.

### Defenses

- **Anchored origin validation** — the module's own origin gate runs before the WebAuthn library's, so `evilexample.com` cannot match an RP ID of `example.com`, and the origin must also be one of the site's configured hosts. 33 unit tests cover the gate.
- **CSRF on every mutation** — register, rename, delete, banner-dismiss
- **Per-session rate limit** — 20 login attempts / 60s, applied to both `login/options` and `login/finish`
- **Per-user passkey cap** — 25, enforced atomically via `SELECT ... FOR UPDATE`
- **Signature-counter rollback rejection** — rejects clones, allows always-zero authenticators (e.g. iCloud Keychain)
- **Opaque random user handle** — each account gets a 16-byte `random_bytes()` user handle (WebAuthn `user.id`) instead of the PW `user_id` so the value stored on the authenticator isn't a database primary key. Spec-aligned hygiene (WebAuthn §5.4.3); not a meaningful confidentiality boundary on its own (`user.name` is stored alongside the handle anyway). Per §5.4.3, one handle is shared across all of an account's credentials. Existing passkeys registered before 0.2.0 keep their legacy 4-byte handle and continue to work; no rotation needed.
- **userHandle binding** — the credential's resident `userHandle` must equal the stored handle (constant-time compare)
- **Cross-origin ceremonies rejected** — `clientDataJSON.crossOrigin === true` is refused
- **Cascading deletes** — passkeys are removed when their owning user is trashed or deleted
- **Eligibility re-checked at login** — login is refused for trashed, unpublished (disabled), or no-longer-allow-listed users, and fails closed if PW core itself declines the forced login
- **Trust-boundary enforcement** — even superuser-on-behalf registration binds the *acting* session user separately from the *target* user
- **User verification required** — `userVerification` is hardcoded to `required`; present-but-unverified assertions are refused. This is the W3C / FIDO Alliance posture for passkey deployments.

### Required operator actions

#### 1. Configure roles before enabling

The module fail-closes when no roles are allow-listed (no one can register or use passkeys). Configure at least one role in the module config screen before enabling.

#### 2. Pair the per-session rate limit with a per-IP limit

The module enforces **20 login attempts per 60 seconds per session** (`Endpoints::LOGIN_RATE_LIMIT_COMBINED` / `LOGIN_RATE_WINDOW`). This is sufficient against naive browser-tab brute force, but a determined attacker can rotate sessions to defeat it.

For production, **add a per-IP limit at the web server / WAF** scoped to:

- `POST /passkey-auth/login/options`
- `POST /passkey-auth/login/finish`

Suggested tools:

- **fail2ban** — match `passkey-auth-login-failures` log entries (path: `site/assets/logs/passkey-auth-login-failures.txt`). Each entry has `category=<short_code>` you can filter on (`unknown_credential`, `signature_verification_failed`, `counter_rollback`, etc.).
- **nginx `limit_req`** — rate-limit by `$binary_remote_addr` on the login URLs, e.g. 30 req/min with a small burst.
- **Cloudflare / WAF rule** — same idea at the edge.

#### 3. RP ID configuration

`Relying Party ID` MUST equal the host the admin is served from (or a registrable suffix). If you serve admin at `admin.example.com`, an RP ID of `example.com` works (subdomain match); `evilexample.com` does NOT (anchored origin check rejects it).

**Origin allow-list.** Matching the RP ID is not enough on its own: an RP ID of `example.com` is valid for *every* subdomain, including one an attacker might control. The module therefore also requires the ceremony's origin host (and port) to exactly match an entry in `$config->httpHosts`. List every host users reach the site on there (include the port for non-standard ports, e.g. `localhost:8080`). A passkey ceremony from a host that isn't listed fails with `Origin not in allowed hosts` in the `passkey-auth` log. If `$config->httpHosts` is empty the module falls back to the current request host.

**Set the RP ID explicitly in production.** When the field is left blank the module uses `$config->httpHost`, and if `$config->httpHosts` is also empty ProcessWire derives that from the request's `Host` header. A wrong host cannot be used to bypass authentication (the authenticator signs the RP ID it was registered under, so verification simply fails), but it makes passkeys break in confusing ways.

**Do not change the RP ID after passkeys are registered** — the WebAuthn credential is bound to the RP ID, and existing passkeys will stop working.

#### 4. HTTPS in production

Origins are accepted only over HTTPS, with a hard-coded carve-out for `localhost` and `127.0.0.1` for development. Browsers also refuse to expose the WebAuthn API on insecure origins (other than localhost).

**Session cookie flags.** WebAuthn's phishing resistance and this module's post-login session-ID rotation only hold up if the session cookie itself can't be captured or injected over an insecure channel. ProcessWire's defaults are already correct — **do not disable them**:

- `$config->sessionCookieSecure = 1` (default) — cookie sent only over HTTPS
- `$config->sessionCookieSameSite = 'Lax'` (default) — `'Strict'` is also fine
- `HttpOnly`, `$config->sessionChallenge`, and `$config->sessionFingerprint` are on by default

Footgun: the `Secure` flag is only actually applied when ProcessWire recognises the request as HTTPS (`$secure = sessionCookieSecure ? (bool) $config->https : false`). **Behind a reverse proxy / load balancer that terminates TLS**, if PW doesn't see the request as HTTPS the session cookie ships *without* `Secure` even though `sessionCookieSecure = 1`. Ensure your proxy forwards the scheme and that `$config->https` resolves true (correct `$config->httpHosts`, trusted proxy headers) — otherwise the session-fixation rotation is rotating a cookie an on-path attacker can still read.

#### 5. Content-Security-Policy

Client config travels in `<script type="application/json" class="passkey-auth-config">…</script>` blocks, which are non-executable and pass strict `script-src 'self'` without needing `'unsafe-inline'` or a nonce. The external bootstrap (`/site/modules/PasskeyAuth/PasskeyAuth.js`) is `'self'`-allowed.

Caveat: the registration banner emits a small inline `<style>` block (critical CSS for FOUC). A strict `style-src 'self'` policy blocks it — the banner still works, but flashes unstyled briefly until the linked stylesheet loads. Either allow `'unsafe-inline'` for styles or accept the brief flash.

#### 6. Database

Schema is created on install. Tables:

- `passkey_auth` — current schema (this module).
- `loginpasskey` — legacy table from a prior name. Ignored at runtime; dropped on uninstall only if it has this module's columns, so a same-named table belonging to something else is left alone.

Per-user passkey cap: 25 (`Endpoints::MAX_CREDENTIALS_PER_USER`). Enforced atomically inside `Storage::addIfUnderCap` via `SELECT ... FOR UPDATE`.

#### 7. Passkeys outlive password changes

A passkey is an independent credential: changing or resetting a user's password does **not** revoke their passkeys, and adding one needs only a logged-in session (no password re-prompt). When responding to a suspected account compromise, review the user's passkey list — and the registration lines in `passkey-auth.txt` — and delete any you don't recognise, in addition to resetting the password.

### Logging

Two log channels:

- `passkey-auth.txt` — general module errors (verifyRegistration / verifyLogin throws, encode failures, trash cascade, etc.) plus an audit line for every passkey registered or deleted: `Passkey id N registered for user U by user A` (A differs from U when a superuser acts on someone else's account).
- `passkey-auth-login-failures.txt` — every failed login attempt, with `category=<code>` and integer-only context fields. Safe to ship to SOC pipelines (no user-controlled data).

Login failure categories:

| Category | Meaning |
|---|---|
| `missing_credential` | Body missing `credential` field |
| `no_challenge` | Session has no in-flight login challenge |
| `invalid_response_shape` | `credential.response` is not an object |
| `malformed_b64` | Base64url decode of `rawId` / `clientDataJSON` / `authenticatorData` / `signature` failed |
| `unknown_credential` | `rawId` not in DB (most common probe signal) |
| `missing_user_handle` | `response.userHandle` empty/non-string |
| `user_handle_mismatch` | userHandle decoded but doesn't match the credential row's stored handle |
| `orphaned_credential` | Credential row's user_id doesn't resolve to a user |
| `user_trashed` | User is in trash |
| `user_unpublished` | User is unpublished (disabled); login refused until re-published |
| `role_denied` | User's role is no longer in the allow-list |
| `signature_verification_failed` | WebAuthn library threw during processGet |
| `counter_rollback` | Authenticator's signCount went backwards (clone indicator) |
| `force_login_refused` | PW core declined the forced login (e.g. an eligibility gate not mirrored here); fails closed |
| `already_logged_in` | Session is already authenticated |
| `rate_limited` | Per-session limit exceeded |

## How it works (brief)

- **Login endpoints** — registered as URL hooks at `/passkey-auth/login/options` and `/passkey-auth/login/finish` so they're reachable by guests before page resolution.
- **Protected endpoints** — live under `/admin/passkey-auth/` as a hidden Process module page (`ProcessPasskeyAuth`). The admin URL gate keeps guests out; finer authorization (role allow-list, ownership, CSRF) is enforced inside `Endpoints`.
- **Banner injection** — the registration prompt is injected directly into the rendered HTML by a `Page::render` hook (not via `$this->warning(...)`, which would persist undisplayed across redirects).
- **Server-side WebAuthn** — wraps `report-uri/passkeys-php` (a maintained fork of `lbuchs/webauthn`) for attestation/assertion verification. Origin and crossOrigin checks run *before* delegating to the library.

## Development

```bash
git clone https://github.com/adrianbj/PasskeyAuth.git
cd PasskeyAuth
composer install
./vendor/bin/phpunit
```

77 unit tests cover storage CRUD, text-safe session storage of ceremony state, rate limiting, name sanitisation, WebAuthn server option generation, and the origin-check gate (33 cases including evil-prefix host, exact-origin allow-list, FQDN trailing dot, scheme allow-list, userinfo / IPv6 / cross-origin rejections).

End-to-end browser testing is manual — see [`docs/`](./docs/) for the test pass checklist.

## License

MIT — see `composer.json`.

## Author

Adrian Jones — [github.com/adrianbj](https://github.com/adrianbj)
