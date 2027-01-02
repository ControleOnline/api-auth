<?php

namespace App\Sso;

/**
 * Passwords the local identity provider can hash (api-auth#18). Since PHP 8.4 bcrypt (PASSWORD_DEFAULT)
 * throws ValueError on a NUL byte, so such a password must be refused as invalid input before hashing,
 * instead of surfacing as a 5xx.
 */
final class PasswordRule
{
    public static function hashable(string $password): bool
    {
        return !str_contains($password, "\0");
    }

    /** bcrypt hash of a user-supplied password; refuses a NUL byte with a client error. */
    public static function hash(string $password): string
    {
        if (!self::hashable($password)) {
            throw new \InvalidArgumentException('Password must not contain a NUL byte.');
        }

        return password_hash($password, PASSWORD_DEFAULT);
    }
}
