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

    /**
     * `companies: [{people_id, role}]` reported by a tenant, filtered to operable roles: a customer/provider of
     * the commercial chain never becomes an operable company (api-auth#5).
     * @return list<array{people_id:int,role:string}>
     */
    public static function companies(mixed $companies): array
    {
        $out = [];
        foreach (is_array($companies) ? $companies : [] as $company) {
            $id = is_array($company) ? filter_var($company['people_id'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]) : false;
            $role = is_array($company) ? strtolower(trim((string) ($company['role'] ?? ''))) : '';
            if ($id !== false && self::isOperable($role) && !isset($out[$id])) {
                $out[$id] = ['people_id' => $id, 'role' => $role];
            }
        }

        return array_values($out);
    }
}
