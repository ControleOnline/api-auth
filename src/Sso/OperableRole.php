<?php

namespace App\Sso;

/**
 * Roles that give access to COMPANIES of a tenant. Everybody with an active tenant link logs in to the
 * tenant (a user is always a natural person; the company is optional), but only these roles carry
 * `company_access` in the token. Customers, providers and people without a company link get `user`
 * and reach no company (fail-closed on companies, api-auth#5).
 */
final class OperableRole
{
    public const OPERABLE = ['owner', 'director', 'manager', 'admin', 'employee', 'salesman', 'franchisee', 'courier', 'professor'];
    public const PLAIN_USER = 'user';

    public static function isOperable(string $role): bool
    {
        return in_array(strtolower(trim($role)), self::OPERABLE, true);
    }

    /** Role stored in the link: the first operable one, else plain `user`. */
    public static function pick(array $roles): string
    {
        foreach ($roles as $role) {
            if (self::isOperable((string) $role)) {
                return strtolower(trim((string) $role));
            }
        }

        return self::PLAIN_USER;
    }
}
