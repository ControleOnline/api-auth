<?php

namespace App\Sso;

/**
 * The login of the central model is ALWAYS an e-mail (api-auth#5): lower case, no spaces, a plain
 * dotted domain. The same rule lives in Postgres (sso_email_is_valid, see SsoSchema) so the database
 * refuses anything else even if the application is bypassed.
 */
final class EmailRule
{
    /** Domain for technical e-mails: no mailbox exists there, so it never collides with a real address. */
    public const TECHNICAL_DOMAIN = 'usuarios.controleonline.com';

    /** POSIX ERE, valid both in PCRE (with delimiters) and in Postgres `~`. */
    public const REGEX = '^[a-z0-9]([a-z0-9._%+-]*[a-z0-9])?@[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$';

    public static function isValid(?string $email): bool
    {
        return $email !== null
            && strlen($email) <= 254
            && strpos($email, '..') === false
            && strpos($email, '@') <= 64
            && preg_match('/' . self::REGEX . '/', $email) === 1;
    }

    /** Lower-cases and trims; returns null when the result is not a valid e-mail. */
    public static function normalize(?string $value): ?string
    {
        $value = strtolower(trim((string) $value));

        return self::isValid($value) ? $value : null;
    }

    /**
     * Technical e-mail for a legacy login that is not an e-mail: `<login>.<tenantId>@usuarios.controleonline.com`.
     * The login is transliterated and reduced to [a-z0-9._-]; `$suffix` (e.g. the legacy user id) dedupes collisions.
     */
    public static function technical(string $login, string $tenantId, ?string $suffix = null): string
    {
        $slug = self::slug($login);
        if ($slug === '') {
            $slug = 'usuario';
        }
        $tenant = self::slug($tenantId) ?: 'tenant';
        $tail = '.' . $tenant;
        if ($suffix !== null && $suffix !== '') {
            $slug .= '-' . self::slug($suffix);
        }
        $slug = rtrim(substr($slug, 0, 64 - strlen($tail)), '.-_');

        return $slug . $tail . '@' . self::TECHNICAL_DOMAIN;
    }

    private static function slug(string $value): string
    {
        $value = strtolower(trim($value));
        $ascii = function_exists('iconv') ? @iconv('UTF-8', 'ASCII//TRANSLIT//IGNORE', $value) : false;
        $value = $ascii !== false && $ascii !== '' ? $ascii : $value;
        $value = preg_replace('/[^a-z0-9._-]+/', '-', $value) ?? '';
        $value = preg_replace('/([._-])[._-]+/', '$1', $value) ?? '';

        return trim($value, '.-_');
    }
}
