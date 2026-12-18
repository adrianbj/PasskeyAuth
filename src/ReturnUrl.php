<?php declare(strict_types=1);

namespace PasskeyAuth;

/**
 * Validates the page a passkey login should return the user to.
 *
 * ProcessWire renders the login form in place at whatever admin URL a guest
 * asked for, so the browser already knows where the user was headed and sends
 * it with login/finish. That value is client input, so it is only honoured
 * when it is a plain same-site path inside the admin — anything else yields ''
 * and the caller falls back to its default destination.
 */
final class ReturnUrl
{
    private const MAX_LENGTH = 2048;

    /**
     * @param mixed  $raw      the client-supplied path + query string
     * @param string $adminUrl the admin root, e.g. "/processwire/"
     * @return string the path to return to, or '' when it is not acceptable
     */
    public static function within(mixed $raw, string $adminUrl): string
    {
        if (!is_string($raw) || $raw === '' || strlen($raw) > self::MAX_LENGTH) return '';
        if ($adminUrl === '' || $adminUrl[0] !== '/') return '';

        // A local path only: one leading slash, nothing a browser could read
        // as another host ("//host", "/\host") or as a header break.
        if ($raw[0] !== '/' || str_starts_with($raw, '//')) return '';
        if (str_contains($raw, '\\') || preg_match('/[\x00-\x20\x7f]/', $raw)) return '';

        // No dot segments, encoded or not, so the prefix test below is a test
        // of where the URL really leads.
        $path = rawurldecode((string) strtok($raw, '?#'));
        if (preg_match('#(^|/)\.\.?(/|$)#', $path)) return '';

        $admin = rtrim($adminUrl, '/') . '/';
        if (!str_starts_with($raw, $admin)) return '';

        // The login page itself is not somewhere to return to, and its
        // logout URL would sign the user straight back out.
        $rest = substr($raw, strlen($admin));
        if (preg_match('#^login([/?]|$)#', $rest)) return '';

        return $raw;
    }
}
