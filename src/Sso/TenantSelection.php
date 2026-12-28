<?php

namespace App\Sso;

/**
 * Tenant selection after login (fail-closed).
 *  - 0 active operable links  -> denied
 *  - 1 active operable link   -> direct
 *  - N links                  -> choose (default link wins only when the caller asks for it)
 * Revoked/inactive links and non-operable roles never count.
 */
final class TenantSelection
{
    public const DENIED = 'denied';
    public const DIRECT = 'direct';
    public const CHOOSE = 'choose';

    /**
     * @param list<array{tenant_host:string,role:string,status:string,is_default?:bool}> $links
     * @return list<array{tenant_host:string,role:string,status:string,is_default:bool}>
     */
    public static function activeLinks(array $links): array
    {
        $active = [];
        foreach ($links as $link) {
            if (($link['status'] ?? '') !== 'active' || !OperableRole::isOperable((string) ($link['role'] ?? ''))) {
                continue;
            }
            $host = strtolower(trim((string) ($link['tenant_host'] ?? '')));
            if ($host === '') {
                continue;
            }
            $active[$host] = [
                'tenant_host' => $host,
                'role' => strtolower((string) $link['role']),
                'status' => 'active',
                'is_default' => (bool) ($link['is_default'] ?? false),
            ];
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
