<?php

namespace App\Sso;

/**
 * Tenant selection after login (fail-closed).
 *  - 0 active links  -> denied
 *  - 1 active link   -> direct
 *  - N links         -> choose (default link wins only when the caller asks for it)
 * Revoked / under-review links never count. Every active link gives access to the TENANT; whether it also
 * gives access to companies is `company_access` (operable role), so a plain user logs in but reaches no company.
 */
final class TenantSelection
{
    public const DENIED = 'denied';
    public const DIRECT = 'direct';
    public const CHOOSE = 'choose';

    /**
     * @param list<array{tenant_host:string,role:string,status:string,is_default?:bool}> $links
     * @return list<array{tenant_host:string,role:string,status:string,is_default:bool,company_access:bool}>
     */
    public static function activeLinks(array $links): array
    {
        $active = [];
        foreach ($links as $link) {
            if (($link['status'] ?? '') !== 'active') {
                continue;
            }
            $host = strtolower(trim((string) ($link['tenant_host'] ?? '')));
            if ($host === '') {
                continue;
            }
            $role = strtolower(trim((string) ($link['role'] ?? ''))) ?: OperableRole::PLAIN_USER;
            $candidate = [
                'tenant_host' => $host,
                'role' => $role,
                'status' => 'active',
                'is_default' => (bool) ($link['is_default'] ?? false),
                'company_access' => OperableRole::isOperable($role),
            ];
            // several users of the same e-mail in one tenant: the one with company access wins the tenant entry
            if (!isset($active[$host]) || (!$active[$host]['company_access'] && $candidate['company_access'])) {
                $active[$host] = $candidate;
            }
        }

        return array_values($active);
    }

    /** @return array{mode:string,tenants:list<array>,selected:?string} */
    public static function resolve(array $links, ?string $requestedHost = null): array
    {
        $active = self::activeLinks($links);
        if ($active === []) {
            return ['mode' => self::DENIED, 'tenants' => [], 'selected' => null];
        }
        if ($requestedHost !== null && $requestedHost !== '') {
            $requestedHost = strtolower(trim($requestedHost));
            foreach ($active as $link) {
                if ($link['tenant_host'] === $requestedHost) {
                    return ['mode' => self::DIRECT, 'tenants' => $active, 'selected' => $requestedHost];
                }
            }

            return ['mode' => self::DENIED, 'tenants' => $active, 'selected' => null];
        }
        if (count($active) === 1) {
            return ['mode' => self::DIRECT, 'tenants' => $active, 'selected' => $active[0]['tenant_host']];
        }

        return ['mode' => self::CHOOSE, 'tenants' => $active, 'selected' => null];
    }
}
