<?php namespace ProcessWire;

use PasskeyAuth\Endpoints;
use ProcessWire\HookEvent;

require_once __DIR__ . '/vendor/autoload.php';

/**
 * PasskeyAuth — WebAuthn passkey login for the ProcessWire admin.
 *
 * CSP: this module emits two kinds of page-level scripts, both compatible
 * with a strict `script-src 'self'` policy:
 *
 *   1. <script type="application/json" class="passkey-auth-config">…</script>
 *      — inline JSON config injected by addManageFieldset(), injectBanner(),
 *      and addLoginButton(). NOT executable; CSP `script-src` only governs
 *      executable scripts, so this is allowed without nonces or
 *      'unsafe-inline'. PasskeyAuth.js reads it via querySelector + JSON.parse.
 *      `JSON_HEX_TAG` escapes `<` and `>` so a `</script>` substring inside
 *      the payload can't terminate the element.
 *
 *   2. <script src="/site/modules/PasskeyAuth/PasskeyAuth.js" defer></script>
 *      — external module bootstrap. Allowed by `'self'`.
 *
 * Note: injectBanner() also emits a small inline `<style>` block for the
 * critical CSS (FOUC mitigation). A strict `style-src 'self'` policy will
 * block it; the banner still functions but flashes unstyled briefly until
 * the linked stylesheet loads. The external stylesheet is `'self'`-allowed.
 */
class PasskeyAuth extends WireData implements Module, ConfigurableModule
{
    const TABLE_NAME = 'passkey_auth';
    const LEGACY_TABLE_NAME = 'loginpasskey';

    public static function getModuleInfo(): array
    {
        return [
            'title'    => 'Passkey Auth',
            'summary'  => 'WebAuthn passkey login for ProcessWire admin',
            'author'   => 'Adrian Jones',
            'version'  => '0.4.3',
            'icon'     => 'key',
            // autoload=true is required: the login URL hooks must be registered
            // before page resolution so guest POSTs to /passkey-auth/login/*
            // reach our handlers (PW dispatches URL hooks before routing pages).
            // The protected endpoints (register/rename/delete/banner-dismiss)
            // live in ProcessPasskeyAuth at /admin/passkey-auth/. The PW admin
            // tree carve-out keeps guests out (they're redirected to login by
            // ProcessPageView), but the page-view permission used to gate the
            // page is held by every non-guest admin role — so the page gate
            // alone is NOT sufficient authorization. The real authorization is
            // the in-endpoint isAllowedByRole + CSRF + ownership checks.
            'autoload' => true,
            'singular' => true,
            'requires' => ['ProcessWire>=3.0.173', 'PHP>=8.1'],
            'installs' => ['ProcessPasskeyAuth'],
        ];
    }

    private ?Endpoints $endpoints = null;

    /** Fixed URL hook path for the guest-reachable login endpoints. */
    public const LOGIN_API_URL = '/passkey-auth/';

    public function __construct()
    {
        parent::__construct();
        $this->set('appName', '');
        $this->set('rpId', '');
        $this->set('allowedRoles', []);
        $this->set('enableFrontendEndpoints', 0);
        $this->set('reauthMinutes', 0);
        // userVerification is hardcoded to 'required' in Server.php — see the
        // comment there. It is intentionally not exposed as a config option:
        // this is a passkey module, and the W3C / FIDO Alliance guidance for
        // passkey deployments is UV=required. Lower settings are footguns
        // (`preferred` silently accepts unverified assertions) or contradict
        // the passkey model entirely (`discouraged`).
        // Resident keys (discoverable credentials) are always required: this is a
        // passkey module — the passwordless "Sign in with passkey" flow depends
        // on the authenticator returning a userHandle, which only resident keys
        // guarantee. Non-resident credentials would silently break login.
        $this->set('bannerEnabled', 1);
    }

    /**
     * URL the JS uses for the protected (admin-gated) endpoints. Lives under
     * the admin URL so PW's standard admin-permission gate applies before any
     * of our code runs. Resolved from $config->adminRootPageID so renamed
     * admin URLs (e.g. /cp/) are handled automatically.
     */
    public function manageApiUrl(): string
    {
        $config   = $this->wire('config');
        $adminUrl = $this->wire('pages')->get((int) $config->adminRootPageID)->url;
        return $adminUrl . 'passkey-auth/';
    }

    /**
     * Build a URL to one of this module's static assets with a filemtime-based
     * cache buster appended. Defeats stale-cached JS/CSS after edits without
     * needing manual version bumps. Falls back to the unversioned URL if the
     * file is unreadable.
     */
    private function assetUrl(string $file): string
    {
        $url = $this->wire('config')->urls($this) . $file;
        $path = __DIR__ . '/' . $file;
        $mtime = @filemtime($path);
        return $mtime ? $url . '?v=' . $mtime : $url;
    }

    /**
     * Where a successful passkey login sends the user. Hookable so a site can
     * route non-admin audiences elsewhere. Called after forceLogin, so hooks
     * may inspect the fully logged-in user and session.
     *
     * $returnUrl is the admin page the user was asking for when the login form
     * appeared (path + query string, already checked to be a same-site path
     * inside the admin), or '' when there is none. The default returns the
     * user there, and otherwise to the admin root.
     */
    public function ___loginRedirectUrl(\ProcessWire\User $user, string $returnUrl = ''): string
    {
        return $returnUrl !== '' ? $returnUrl : (string) $this->wire('config')->urls->admin;
    }

    /**
     * The manage-section markup shared by the admin fieldset and frontend
     * callers: stylesheet link, server-rendered rows, add button, status line.
     * Returns '' when the user has nothing to manage and no eligibility to
     * register — callers should render nothing. Config/script injection is the
     * caller's job: each surface has its own CSP story (the admin inlines
     * freely, the frontend must attach nonces).
     */
    public function renderManageMarkup(\ProcessWire\User $user): string
    {
        $storage = new \PasskeyAuth\Storage($this->wire('database')->pdo(), self::TABLE_NAME);
        $rows = $storage->listForUser($user->id);
        if (count($rows) === 0 && !$this->isUserInAllowedRoles($user)) return '';

        // Versioned, like the script: servers commonly tell browsers to keep a stylesheet
        // for weeks, and an unversioned link went on showing the previous one after an upgrade.
        $cssUrl = $this->assetUrl('PasskeyAuth.css');
        $rowsHtml = '';
        foreach ($rows as $row) {
            $rowsHtml .= $this->renderManageRow($row);
        }
        return '<link rel="stylesheet" href="' . htmlspecialchars($cssUrl) . '">'
            . '<div class="passkey-auth-manage" data-user-id="' . (int) $user->id . '">'
            . '<ul class="passkey-auth-list">' . $rowsHtml . '</ul>'
            . '<button type="button" data-passkey-auth-action="add" class="ui-button">Add a passkey</button>'
            . '<p class="passkey-auth-status" role="status" aria-live="polite"></p>'
            . '</div>';
    }

    /**
     * Site-overridable eligibility check for FRONTEND passkey registration.
     * Applies to the target user on every registration surface — the frontend
     * URL hooks and the admin dispatcher both run through
     * Endpoints::registerOptions/registerFinish, which consult this. Rename and
     * delete are deliberately not gated: a user who loses eligibility must
     * still be able to revoke stored credentials.
     */
    public function ___allowPasskeyRegistration(\ProcessWire\User $user): bool
    {
        return true;
    }

    /**
     * Called after a passkey has been stored. Does nothing by default: hook it to tell
     * the account's owner (an email, say). $by is the signed-in user who added it, which
     * is the owner unless a superuser added it for them; $name is the passkey's name.
     */
    public function ___passkeyRegistered(\ProcessWire\User $user, int $passkeyId, \ProcessWire\User $by, string $name = ''): void
    {
    }

    /**
     * Has this session proved who it is within the last reauthMinutes? Always true when
     * the setting is 0 (off).
     */
    public function recentlySignedIn(): bool
    {
        $minutes = (int) $this->reauthMinutes;
        if ($minutes <= 0) return true;
        $at = (int) $this->wire('session')->getFor(\PasskeyAuth\Endpoints::SESSION_NAMESPACE, \PasskeyAuth\Endpoints::SIGNED_IN_AT_KEY);
        return $at > 0 && time() - $at <= $minutes * 60;
    }

    /** Record that this session has just proved who it is. */
    public function markSignedIn(): void
    {
        $this->wire('session')->setFor(\PasskeyAuth\Endpoints::SESSION_NAMESPACE, \PasskeyAuth\Endpoints::SIGNED_IN_AT_KEY, time());
    }

    /** How many passkeys an account has. */
    public function countForUser(\ProcessWire\User $user): int
    {
        if (!$user->id) return 0;
        $storage = new \PasskeyAuth\Storage($this->wire('database')->pdo(), self::TABLE_NAME);
        return $storage->countForUser((int) $user->id);
    }

    /**
     * Remove every passkey an account has, for a site to call deliberately when the account
     * is known to be in someone else's hands. Returns how many were removed. Not something
     * to do on every password reset: a reset is only as strong as the person's email, and
     * this would let it destroy their stronger credentials.
     */
    public function removeAllForUser(\ProcessWire\User $user, string $reason = ''): int
    {
        if (!$user->id) return 0;
        $storage = new \PasskeyAuth\Storage($this->wire('database')->pdo(), self::TABLE_NAME);
        $removed = $storage->deleteAllForUser((int) $user->id);
        if ($removed) {
            $this->wire('log')->save('passkey-auth', sprintf('Removed all %d passkey(s) of user %d%s', $removed, (int) $user->id, $reason !== '' ? ' (' . preg_replace('/[^a-z0-9 _-]/i', '', $reason) . ')' : ''));
        }
        return $removed;
    }

    /**
     * M6: read the configured role allow-list with the guest role stripped.
     * The config UI excludes guest from the option list, but a direct config
     * POST (only superusers can do this) could include it; this filter ensures
     * a hostile or buggy save can never grant passkey access to guest visitors.
     *
     * @return int[]
     */
    private function getAllowedRoleIds(): array
    {
        $guestId = (int) $this->wire('config')->guestUserRolePageID;
        $ids = array_map('intval', (array) ($this->allowedRoles ?: []));
        return array_values(array_filter($ids, fn(int $id) => $id !== $guestId && $id > 0));
    }

    /**
     * Does this user have at least one role on the passkey allow-list?
     * Mirrors Endpoints::isAllowedByRole() so the user-edit UI can decide
     * whether to expose the Passkeys fieldset, without instantiating the
     * full Endpoints stack.
     */
    private function isUserInAllowedRoles(\ProcessWire\User $user): bool
    {
        $allowed = $this->getAllowedRoleIds();
        if (empty($allowed)) return false;
        foreach ($user->roles as $role) {
            if (in_array((int) $role->id, $allowed, true)) return true;
        }
        return false;
    }

    /**
     * Build (and cache) the inner Endpoints instance. Public so
     * ProcessPasskeyAuth can delegate to the same configured logic without
     * duplicating wiring.
     */
    public function buildEndpoints(): Endpoints
    {
        if ($this->endpoints) return $this->endpoints;

        $config = $this->wire('config');
        // SEC-E I-A3: $config->httpHost includes the port for non-standard
        // dev setups (e.g. "localhost:8080"). rpId must be a hostname only —
        // a value with `:8080` would (a) fail the regex check below and break
        // module init outright, or (b) if the regex were loosened, slip into
        // the WebAuthn library where it would never match the origin host
        // (origins use port-less hosts in WebAuthn equality). Strip the port
        // so the fallback works in dev without surfacing a misleading error.
        $hostFallback = (string) $config->httpHost;
        $hostFallback = preg_replace('/:\d+$/', '', $hostFallback);
        $rpName = $this->appName ?: $hostFallback;
        $rpId   = $this->rpId    ?: $hostFallback;

        // SEC-D I6: refuse to construct with an obviously bad rpId. WebAuthn
        // requires the RP ID to be a registrable-suffix of the origin host;
        // a misconfigured rpId either silently breaks login or, when paired
        // with a loose origin check (guarded against by Server::assertOrigin),
        // could weaken origin checks further. Allow only hostname characters.
        if (!preg_match('/^[a-z0-9.-]+$/i', $rpId) || str_starts_with($rpId, '.') || str_ends_with($rpId, '.')) {
            throw new \RuntimeException('Invalid rpId configuration');
        }

        $storage  = new \PasskeyAuth\Storage($this->wire('database')->pdo(), self::TABLE_NAME);
        // Exact-origin allow-list: the hosts this site is configured to serve
        // from. Without it the origin check accepts any subdomain of the rpId
        // (see Server::__construct). Falls back to the resolved request host
        // when $config->httpHosts is empty.
        $originHosts = array_values(array_filter((array) $config->httpHosts, 'is_string'));
        if ($originHosts === []) $originHosts = [(string) $config->httpHost];
        $server   = new \PasskeyAuth\Server($rpName, $rpId, $originHosts);
        $allowedRoleIds = $this->getAllowedRoleIds();

        $this->endpoints = new \PasskeyAuth\Endpoints(
            $storage,
            $server,
            $this,
            $allowedRoleIds,
            true,  // requireResidentKey — see __construct comment
        );
        return $this->endpoints;
    }

    public function init(): void
    {
        // Login endpoints are guest-reachable, so they must register as URL
        // hooks (which dispatch before page resolution and don't require a
        // Page object). The other endpoints live in ProcessPasskeyAuth where
        // PW's admin-permission gate guards them.
        $prefix = rtrim(self::LOGIN_API_URL, '/');
        $this->wire()->addHook("{$prefix}/login/options", function() {
            return $this->buildEndpoints()->loginOptions();
        });
        $this->wire()->addHook("{$prefix}/login/finish", function() {
            return $this->buildEndpoints()->loginFinish();
        });

        // Frontend management endpoints: the same Endpoints logic ProcessPasskeyAuth
        // dispatches, exposed on the neutral login-API path so non-admin pages can
        // offer passkey management without ever referencing the admin URL. Off by
        // default. Registration eligibility (the allowPasskeyRegistration hookable)
        // is enforced inside Endpoints, so it applies here and on the admin
        // dispatcher alike — a site enabling this should hook that method to
        // decide who may enroll.
        if ($this->enableFrontendEndpoints) {
            $this->wire()->addHook("{$prefix}/manage/register-options", function() {
                return $this->buildEndpoints()->registerOptions();
            });
            $this->wire()->addHook("{$prefix}/manage/register-finish", function() {
                return $this->buildEndpoints()->registerFinish();
            });
            $this->wire()->addHook("{$prefix}/manage/rename", function() {
                return $this->buildEndpoints()->rename();
            });
            $this->wire()->addHook("{$prefix}/manage/delete", function() {
                return $this->buildEndpoints()->delete();
            });
            $this->wire()->addHook("{$prefix}/manage/reauth", function() {
                return $this->buildEndpoints()->reauth();
            });
        }

        // Any sign-in (password, passkey, or another module's) counts as proof of who
        // this session is, for the reauthMinutes rule on adding a passkey.
        $this->addHookAfter('Session::loginSuccess', function() {
            $this->markSignedIn();
        });

        $this->addHookAfter('ProcessLogin::buildLoginForm', $this, 'addLoginButton');
        // Banner is injected directly into the rendered page (HTML + JS together)
        // via Page::render AFTER. We deliberately do NOT use PW's notice system
        // ($this->warning(...)) because PW persists undisplayed notices across
        // redirects via the session — meaning a banner added during a logged-in
        // request that ends in a redirect (e.g. logout) would surface on the
        // next page load (the login screen), where the user can't act on it.
        // Injecting at render time ties visibility strictly to the current
        // request's shouldShowBanner() result.
        $this->addHookAfter('Page::render', $this, 'injectBanner');
        // Mirrors the wire/core/Tfa.php pattern: hook InputfieldForm::render so we
        // catch both the user edit form (ProcessPageEdit) and the profile form
        // (ProcessProfile, whose buildForm is protected and not hookable directly).
        $this->addHookBefore('InputfieldForm::render', $this, 'addManageFieldset');
        $this->addHookAfter('Pages::deleted', $this, 'onUserDeleted');
        $this->addHookAfter('Pages::trashed', $this, 'onUserTrashed');
        // SEC-D M3 / SEC-E M-A6: clear all PasskeyAuth session state on logout
        // so a stale in-flight registration, banner-dismissal flag, or
        // rate-limit window can't follow the next user that authenticates on
        // this session id. Hook BEFORE Session::logout (not the Success post-
        // hook) because PW destroys the session as part of logout — by the
        // time logoutSuccess fires, our removeFor() calls operate on a
        // brand-new (or nonexistent) session.
        $this->addHookBefore('Session::logout', $this, 'onLogout');
    }

    public function onLogout(HookEvent $event): void
    {
        try {
            $this->buildEndpoints()->clearAllSessionState();
        } catch (\Throwable $e) {
            // Logout must never throw; log and move on.
            $this->wire('log')->save('passkey-auth', 'onLogout cleanup failed: ' . $e->getMessage());
        }
    }

    public function onUserDeleted(HookEvent $event): void
    {
        $page = $event->arguments(0);
        if (!$page || !$page->id) return;
        if (!$page->template || $page->template->name !== 'user') return;

        $storage = new \PasskeyAuth\Storage($this->wire('database')->pdo(), self::TABLE_NAME);
        $storage->deleteAllForUser((int) $page->id);
    }

    // H4: trashing a user (PW soft-delete) means they should no longer be able to
    // log in. Cascade-delete their passkeys here so the credentials are invalidated
    // even before any permanent delete. Mirrors onUserDeleted behaviorally.
    //
    // SEC-E L-A4: trash is reversible from PW's UI ("restore from trash"), but
    // our cascade is not — once we've dropped the credential rows, restoring
    // the user leaves them with no passkeys (and, if password login is also
    // disabled, no way back in). Log the count so an admin who later restores
    // the user can see why login no longer works and re-enrol the user.
    public function onUserTrashed(HookEvent $event): void
    {
        $page = $event->arguments(0);
        if (!$page || !$page->id) return;
        if (!$page->template || $page->template->name !== 'user') return;

        $storage = new \PasskeyAuth\Storage($this->wire('database')->pdo(), self::TABLE_NAME);
        // Count is purely informational for the log; if it fails we still
        // perform the deletion (the security-relevant action) below.
        $count = 0;
        try { $count = $storage->countForUser((int) $page->id); } catch (\Throwable) {}
        $storage->deleteAllForUser((int) $page->id);
        if ($count > 0) {
            $this->wire('log')->save(
                'passkey-auth',
                sprintf('Trashed user %d had %d passkey(s); credentials were removed and will not be restored if the user is un-trashed.', (int) $page->id, $count)
            );
        }
    }

    public function addManageFieldset(HookEvent $event): void
    {
        $form = $event->object;
        if (!$form instanceof \ProcessWire\InputfieldForm) return;

        // Identify the edited user via the current process — mirrors Tfa::getUser().
        // ProcessPageEdit / ProcessUser implement WirePageEditor; ProcessProfile does not.
        $process = $this->wire('process');
        $current = $this->wire('user');
        $editedUser = null;
        if ($process instanceof \ProcessWire\WirePageEditor) {
            $page = $process->getPage();
            if ($page instanceof \ProcessWire\User) $editedUser = $page;
        } elseif ($process instanceof \ProcessWire\ProcessProfile) {
            $editedUser = $current;
        }
        if (!$editedUser || !$editedUser->id) return;

        // Permission: superuser may edit anyone; otherwise only self
        if (!$current->isSuperuser() && $editedUser->id !== $current->id) return;

        // Idempotent — don't double-inject if the form re-renders
        if ($form->getChildByName('passkey_auth_manage')) return;

        // Anchor on the password field (present in both the user edit form and
        // the profile form). Fall back to email or tfa_type if pass isn't shown.
        $anchor = $form->getChildByName('pass')
            ?: $form->getChildByName('email')
            ?: $form->getChildByName('tfa_type');
        if (!$anchor) return;

        $modules = $this->wire('modules');
        $config  = $this->wire('config');
        $session = $this->wire('session');

        $storage = new \PasskeyAuth\Storage($this->wire('database')->pdo(), self::TABLE_NAME);
        $rows    = $storage->listForUser($editedUser->id);
        $count   = count($rows);

        $inner = $this->renderManageMarkup($editedUser);
        if ($inner === '') return;

        $fieldset = $modules->get('InputfieldFieldset');
        $fieldset->name = 'passkey_auth_manage';
        $fieldset->label = 'Passkeys';
        $fieldset->icon = 'key';
        $fieldset->collapsed = $count > 0
            ? \ProcessWire\Inputfield::collapsedNo
            : \ProcessWire\Inputfield::collapsedYes;

        $apiUrl = $this->manageApiUrl();
        $jsUrl  = $this->assetUrl('PasskeyAuth.js');
        $csrf   = $session->CSRF->getTokenValue('passkey-auth');

        $markup = $modules->get('InputfieldMarkup');
        $markup->name = 'passkey_auth_manage_markup';
        $markup->value = $inner;
        try {
            // SEC-E M-A4: do not include userName — JS doesn't read it. Inline
            // payloads should carry only what the client actually consumes to
            // limit passive info leak (browser extensions, CSP report-only
            // collectors).
            $payload = json_encode([
                'apiUrl' => $apiUrl,
                'mode'   => 'manage',
                'csrf'   => $csrf,
                'userId' => (int) $editedUser->id,
            ], JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
            // CSP: <script type="application/json"> is non-executable, so a
            // strict `script-src 'self'` policy permits it without nonces or
            // 'unsafe-inline'. The external module script is same-origin.
            // JSON_HEX_TAG escapes `<` / `>`, so a `</script>` substring inside
            // the payload cannot terminate the element early.
            $markup->value .= '<script type="application/json" class="passkey-auth-config">' . $payload . '</script>'
                . '<script src="' . htmlspecialchars($jsUrl) . '" defer></script>';
        } catch (\JsonException $e) {
            $this->wire('log')->save('passkey-auth', 'addManageFieldset: json_encode failed: ' . $e->getMessage());
            // Skip emitting the inline config + script tag; the rest of the
            // markup (link, container, buttons) still renders.
        }
        $fieldset->add($markup);

        // Insert after the anchor field instead of appending to the form, so the
        // section appears next to related user settings rather than at the bottom.
        $anchor->getParent()->insertAfter($fieldset, $anchor);
    }

    /**
     * Render one passkey list row. Output structure must stay aligned with the
     * JS-side renderRow() in PasskeyAuth.js, which builds the same markup for
     * rows appended after a successful add.
     */
    private function renderManageRow(array $row): string
    {
        $id       = (int) $row['id'];
        $name     = htmlspecialchars((string) ($row['name'] ?? ''), ENT_QUOTES, 'UTF-8');
        $created  = htmlspecialchars(explode(' ', (string) ($row['created'] ?? ''))[0], ENT_QUOTES, 'UTF-8');
        $lastUsed = !empty($row['last_used'])
            ? htmlspecialchars(explode(' ', (string) $row['last_used'])[0], ENT_QUOTES, 'UTF-8')
            : null;
        $meta = $lastUsed
            ? 'Added ' . $created . ', last used ' . $lastUsed
            : 'Added ' . $created . ', never used';

        return '<li data-id="' . $id . '">'
            . '<div class="passkey-auth-row-text">'
            . '<span class="passkey-auth-name" title="Click to rename">' . $name . '</span>'
            . '<span class="passkey-auth-meta">' . $meta . '</span>'
            . '</div>'
            . '<button type="button">Delete</button>'
            . '</li>';
    }

    /**
     * Conditions under which the "Add a passkey" prompt should appear on this
     * admin request. Called from injectBanner() to gate the banner per render.
     */
    private function shouldShowBanner($page): bool
    {
        if (!$page || !$page->template || $page->template->name !== 'admin') return false;
        if (!$this->bannerEnabled) return false;

        $user = $this->wire('user');
        if (!$user->isLoggedin()) return false;

        if (!$this->isUserInAllowedRoles($user)) return false;

        if ($this->wire('session')->getFor('PasskeyAuth', 'banner_dismissed')) return false;

        $storage = new \PasskeyAuth\Storage($this->wire('database')->pdo(), self::TABLE_NAME);
        if ($storage->countForUser($user->id) > 0) return false;

        return true;
    }

    public function injectBanner(HookEvent $event): void
    {
        $page = $event->object;
        if (!$this->shouldShowBanner($page)) return;

        // Bail on AJAX/non-HTML responses. Page::render also fires for the
        // admin's AJAX endpoints (e.g. ProcessPageList tree expansion, which
        // returns JSON). Injecting HTML into a JSON payload corrupts it and
        // surfaces as "Unknown error, please try again later" in the page list.
        $config = $this->wire('config');
        if ($config->ajax) return;
        $output = (string) $event->return;
        // SEC-D M2: only match a real <body…> element-open token (word boundary
        // after `body`) to avoid false-positive matches on attribute values
        // like data-x="<bodyfoo>" or stringified content. Combined with the
        // admin-template gate in shouldShowBanner(), this keeps the injection
        // off pages that don't begin with an HTML document.
        if (!preg_match('/<body\b[^>]*>/i', $output)) return;

        $session = $this->wire('session');
        $apiUrl  = $this->manageApiUrl();
        $jsUrl   = $this->assetUrl('PasskeyAuth.js');
        $cssUrl  = $this->assetUrl('PasskeyAuth.css');
        $csrf    = $session->CSRF->getTokenValue('passkey-auth');

        try {
            // SEC-E M-A4: strip unused userName from inline payload.
            $payload = json_encode([
                'apiUrl' => $apiUrl,
                'mode'   => 'banner',
                'csrf'   => $csrf,
            ], JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            $this->wire('log')->save('passkey-auth', 'injectBanner: json_encode failed: ' . $e->getMessage());
            return;
        }

        // Static markup — no user-controlled interpolation. We render our own
        // self-styled container instead of trying to slot into the admin
        // theme's notice list (which has theme-specific structure and risks
        // matching the wrong thing). data-passkey-auth-banner is the JS hook
        // initBanner() looks for; noticeContainer() walks up to .passkey-auth-banner.
        $bannerHtml = '<div class="passkey-auth-banner" data-passkey-auth-banner>'
                    . '<span class="passkey-auth-banner__icon" aria-hidden="true">🔑</span>'
                    . '<span class="passkey-auth-banner__text">Add a passkey for faster, more secure sign-in.</span>'
                    . '<button type="button" class="passkey-auth-banner__btn passkey-auth-banner__btn--primary" data-passkey-auth-action="register">Set up</button>'
                    . '<button type="button" class="passkey-auth-banner__btn" data-passkey-auth-action="dismiss">Don\'t show again</button>'
                    . '</div>';

        // FOUC fix: stylesheet must be parsed BEFORE the banner element is
        // encountered, otherwise the banner paints unstyled while the link
        // is still being fetched.
        //
        // SEC-E L-A1: also inline a minimal critical-CSS block alongside the
        // <link> so even if (a) the link is mis-placed by the regex below,
        // (b) the external CSS is slow to load, or (c) a future change strips
        // it, the banner still paints with sane styling on first frame.
        $criticalCss =
            '.passkey-auth-banner{display:flex;align-items:center;gap:.75em;flex-wrap:wrap;'
          . 'background:#fff8e1;border-bottom:1px solid #f0ad4e;color:#856404;'
          . 'padding:.65em 1.25em;font-size:14px;line-height:1.4}'
          . '.passkey-auth-banner__icon{flex-shrink:0;font-size:16px}'
          . '.passkey-auth-banner__text{flex:1 1 auto;min-width:0}'
          . '.passkey-auth-banner__btn{flex-shrink:0;padding:.35em .9em;font:inherit;font-size:13px;'
          . 'line-height:1.2;color:#57606a;background:#fff;border:1px solid #d0d7de;border-radius:6px;'
          . 'cursor:pointer}'
          . '.passkey-auth-banner__btn--primary{color:#fff;background:#1f883d;border-color:#1f883d}';
        $headInject = '<style>' . $criticalCss . '</style>'
                    . '<link rel="stylesheet" href="' . htmlspecialchars($cssUrl) . '">';
        // CSP: see addManageFieldset() for the rationale on JSON-typed script.
        $tail       = '<script type="application/json" class="passkey-auth-config">' . $payload . '</script>'
                    . '<script src="' . htmlspecialchars($jsUrl) . '" defer></script>';

        // 1) CSS link into <head>. SEC-E L-A1: only match a </head> that
        //    follows a real opening <head ...> token, to avoid false matches
        //    on </head> appearing inside script string literals or comments
        //    emitted by other Page::render hooks earlier in the chain.
        //    If we can't find a clean head element, fall back to placing
        //    the styles immediately before the banner (still earlier in
        //    the document than the previous tail position).
        $output = (string) $event->return;
        $headOpen = preg_match('/<head\b[^>]*>/i', $output, $m, PREG_OFFSET_CAPTURE);
        if ($headOpen) {
            $headStart = $m[0][1] + strlen($m[0][0]);
            $headClose = stripos($output, '</head>', $headStart);
            if ($headClose !== false) {
                $output = substr($output, 0, $headClose) . $headInject . substr($output, $headClose);
            } else {
                $bannerHtml = $headInject . $bannerHtml;
            }
        } else {
            $bannerHtml = $headInject . $bannerHtml;
        }

        // 2) Insert banner right after the opening <body> so it sits above
        //    page chrome regardless of theme. Bail (without partial output)
        //    if we somehow can't find <body> — better no banner than a
        //    broken page.
        $output = preg_replace('/(<body\b[^>]*>)/i', '$1' . $bannerHtml, $output, 1, $count);
        if ($count === 0) return;

        // 3) JS tail before </body>.
        $event->return = str_ireplace('</body>', $tail . '</body>', $output);
    }

    public function addLoginButton(HookEvent $event): void
    {
        // SEC-E L-A2: defensive type guard. The hook is already scoped to
        // ProcessLogin::buildLoginForm by PW's hook dispatcher, but an earlier
        // hook in the chain could in principle replace $event->return with a
        // non-form value, or a future PW change could alter the return type.
        // Bail rather than fatal-error inside the admin login renderer.
        $form = $event->return;
        if (!$form instanceof \ProcessWire\InputfieldForm) return;

        $modules = $this->wire('modules');
        $config  = $this->wire('config');

        // Tag the username input for autofill
        $userField = $form->getChildByName('login_name');
        if ($userField) {
            $userField->attr('autocomplete', 'username webauthn');
        }

        $markup = $modules->get('InputfieldMarkup');
        $markup->name = 'passkey_auth_login';
        $markup->value = '
        <div class="passkey-auth-login">
            <button type="button" id="passkey-auth-signin" class="ui-button">Sign in with passkey</button>
            <p class="passkey-auth-status" role="status" aria-live="polite"></p>
        </div>';
        $form->add($markup);

        $jsUrl  = $this->assetUrl('PasskeyAuth.js');
        $cssUrl = $this->assetUrl('PasskeyAuth.css');
        $apiUrl = self::LOGIN_API_URL;

        $config->styles->add($cssUrl);

        $scriptMarkup = $modules->get('InputfieldMarkup');
        $scriptMarkup->name = 'passkey_auth_login_js';
        try {
            $payload = json_encode([
                'apiUrl' => $apiUrl,
                'mode'   => 'login',
            ], JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
            // CSP: see addManageFieldset() for the rationale on JSON-typed script.
            $scriptMarkup->value = '
        <script type="application/json" class="passkey-auth-config">' . $payload . '</script>
        <script src="' . htmlspecialchars($jsUrl) . '" defer></script>';
        } catch (\JsonException $e) {
            $this->wire('log')->save('passkey-auth', 'addLoginButton: json_encode failed: ' . $e->getMessage());
            // Skip emitting the inline config + script tag; the rest of the
            // form (button + status placeholder) still renders.
            $scriptMarkup->value = '';
        }
        $form->add($scriptMarkup);
    }

    public function ___install(): void
    {
        $db = $this->wire('database');
        // user_handle is the opaque per-user identifier stored on the
        // authenticator (WebAuthn user.id). New installs use a random 16-byte
        // value generated at first registration; spec allows up to 64 bytes.
        // Pre-0.2.0 installs that upgrade get a backfill in ___upgrade().
        $db->exec("CREATE TABLE IF NOT EXISTS " . self::TABLE_NAME . " (
            id              INT UNSIGNED NOT NULL AUTO_INCREMENT,
            user_id         INT UNSIGNED NOT NULL,
            user_handle     VARBINARY(64) NOT NULL,
            credential_id   VARBINARY(255) NOT NULL,
            public_key      BLOB NOT NULL,
            sign_count      INT UNSIGNED NOT NULL DEFAULT 0,
            name            VARCHAR(120) NOT NULL,
            created         TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            last_used       TIMESTAMP NULL DEFAULT NULL,
            PRIMARY KEY (id),
            UNIQUE KEY credential_id_unique (credential_id),
            KEY user_id_idx (user_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");

        $this->message('PasskeyAuth installed. Configure module before use.');
    }

    /**
     * Upgrade hook. Currently handles only 0.1.x → 0.2.0:
     * adds the user_handle column and backfills existing rows with the
     * legacy 4-byte big-endian encoding of user_id so already-registered
     * authenticators keep working. New registrations get random 16-byte
     * handles; legacy rows rotate by user re-registration.
     */
    public function ___upgrade($fromVersion, $toVersion): void
    {
        $db = $this->wire('database');
        $table = self::TABLE_NAME;

        $stmt = $db->prepare("SHOW COLUMNS FROM `$table` LIKE 'user_handle'");
        $stmt->execute();
        if ($stmt->fetch()) return;

        $db->exec("ALTER TABLE `$table` ADD COLUMN user_handle VARBINARY(64) NOT NULL DEFAULT '' AFTER user_id");

        // Backfill: pack('N', user_id) preserves the handle the existing
        // authenticators have stored on-device. Without this, every previously
        // registered passkey would fail the userHandle binding check on next
        // login.
        $rows = $db->query("SELECT id, user_id FROM `$table`")->fetchAll(\PDO::FETCH_ASSOC);
        $update = $db->prepare("UPDATE `$table` SET user_handle = :uh WHERE id = :id");
        foreach ($rows as $row) {
            $update->execute([
                'uh' => pack('N', (int) $row['user_id']),
                'id' => (int) $row['id'],
            ]);
        }

        // Drop the placeholder default now that all rows have a real handle.
        $db->exec("ALTER TABLE `$table` ALTER COLUMN user_handle DROP DEFAULT");

        $this->message(sprintf('PasskeyAuth upgraded: backfilled %d existing passkey row(s) with legacy user handles.', count($rows)));
    }

    /**
     * True only if the legacy table exists AND has the columns this module's
     * predecessor created. Any error (missing table, no privileges) is
     * treated as "not ours" so uninstall never drops a foreign table.
     */
    private function isLegacyPasskeyTable(): bool
    {
        try {
            $stmt = $this->wire('database')->query('SHOW COLUMNS FROM `' . self::LEGACY_TABLE_NAME . '`');
            $columns = array_map('strtolower', $stmt->fetchAll(\PDO::FETCH_COLUMN, 0));
        } catch (\Throwable) {
            return false;
        }
        $required = ['user_id', 'credential_id', 'public_key', 'sign_count'];
        return array_diff($required, $columns) === [];
    }

    public function ___uninstall(): void
    {
        $db = $this->wire('database');
        $db->exec("DROP TABLE IF EXISTS " . self::TABLE_NAME);
        // `loginpasskey` is a generic name another module could own. Only
        // drop it when it carries this module's schema.
        if ($this->isLegacyPasskeyTable()) {
            $db->exec("DROP TABLE IF EXISTS " . self::LEGACY_TABLE_NAME);
        }
        $this->message('PasskeyAuth uninstalled.');
    }

    public function getModuleConfigInputfields(array $data)
    {
        $modules = $this->wire('modules');
        $config  = $this->wire('config');
        $roles   = $this->wire('roles');
        $fields  = new InputfieldWrapper();

        $f = $modules->get('InputfieldText');
        $f->name = 'appName';
        $f->label = 'Application name';
        $f->description = 'Friendly name shown in the OS biometric prompt. Defaults to host.';
        $f->value = $data['appName'] ?? '';
        $f->placeholder = $config->httpHost;
        $fields->add($f);

        $f = $modules->get('InputfieldInteger');
        $f->name = 'reauthMinutes';
        $f->label = 'Ask for the password before adding a passkey, unless signed in within (minutes)';
        $f->description = 'A signed-in session is not proof of who is at the keyboard. With this set, adding a passkey needs a sign-in within that many minutes; otherwise the person is asked for their password first (or can sign out and in again). 0 = never ask.';
        $f->min = 0; $f->max = 1440;
        $f->value = (int) ($data['reauthMinutes'] ?? 0);
        $fields->add($f);

        $f = $modules->get('InputfieldText');
        $f->name = 'rpId';
        $f->label = 'Relying Party ID';
        $f->description = 'Hostname WebAuthn binds credentials to. Must match origin host. **Do not change** after passkeys are registered.';
        $f->value = $data['rpId'] ?? '';
        $f->placeholder = $config->httpHost;
        $fields->add($f);

        $f = $modules->get('InputfieldCheckboxes');
        $f->name = 'allowedRoles';
        $f->label = 'Allowed roles';
        $f->description = 'Only users with at least one of these roles can register or use passkeys.';
        foreach ($roles->find('limit=200') as $role) {
            if ($role->id === $config->guestUserRolePageID) continue;
            $f->addOption($role->id, $role->name);
        }
        if (!empty($data['allowedRoles'])) $f->attr('value', $data['allowedRoles']);
        $fields->add($f);

        $f = $modules->get('InputfieldCheckbox');
        $f->name = 'bannerEnabled';
        $f->label = 'Show registration banner';
        $f->description = 'Auto-prompt logged-in admins without passkeys to register one.';
        if (!empty($data['bannerEnabled'])) $f->attr('checked', 'checked');
        $fields->add($f);

        $f = $modules->get('InputfieldCheckbox');
        $f->name = 'enableFrontendEndpoints';
        $f->label = 'Enable frontend management endpoints';
        $f->description = 'Registers /passkey-auth/manage/* URL hooks (register, rename, delete) for logged-in allow-listed users, so non-admin pages can offer passkey management without referencing the admin URL.';
        if (!empty($data['enableFrontendEndpoints'])) $f->attr('checked', 'checked');
        $fields->add($f);

        return $fields;
    }
}
