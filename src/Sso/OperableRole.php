<?php

namespace App\Sso;

/**
 * Roles that give access to a tenant. Customers, providers and other commercial-chain
 * relations are NOT operable: they never become a tenant link (api-auth#5).
 */
final class OperableRole
{
    public const OPERABLE = ['owner', 'director', 'manager', 'admin', 'employee', 'salesman', 'franchisee', 'courier', 'professor'];

    public static function isOperable(string $role): bool
    {
        return in_array(strtolower(trim($role)), self::OPERABLE, true);
    }
}
