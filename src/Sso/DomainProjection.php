<?php

namespace App\Sso;

/**
 * Validates what the Multitenancy control plane sends for the read-only people_domain projection
 * (POST /sso/domains). Any invalid row rejects the whole payload: a partial projection would hide domains.
 */
final class DomainProjection
{
    public const TYPES = ['API', 'APP', 'ERP', 'SHOP', 'WEBSITE'];
    private const HOST = '/^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/';
    public const MAX_DOMAINS = 500;

    /** @return list<array{domain:string,people_id:int,company_name:?string,domain_type:string,app_type:?string,api_domain:?string,theme:?array}>|null */
    public static function normalize(mixed $domains): ?array
    {
        if (!is_array($domains) || !array_is_list($domains) || count($domains) > self::MAX_DOMAINS) {
            return null;
        }
        $out = [];
        foreach ($domains as $d) {
            if (!is_array($d)) {
                return null;
            }
            $domain = self::host($d['domain'] ?? null);
            $type = strtoupper(trim((string) ($d['domain_type'] ?? '')));
            $peopleId = filter_var($d['people_id'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
            $api = isset($d['api_domain']) && $d['api_domain'] !== '' ? self::host($d['api_domain']) : null;
            $appType = isset($d['app_type']) ? trim((string) $d['app_type']) : null;
            $name = isset($d['company_name']) ? trim((string) $d['company_name']) : null;
            $theme = $d['theme'] ?? null;
            if ($domain === null || $peopleId === false || !in_array($type, self::TYPES, true)
                || (isset($d['api_domain']) && $d['api_domain'] !== '' && $api === null)
                || ($appType !== null && strlen($appType) > 64) || ($name !== null && strlen($name) > 255)
                || ($theme !== null && !is_array($theme)) || isset($out[$domain])) {
                return null;
            }
            $out[$domain] = [
                'domain' => $domain,
                'people_id' => $peopleId,
                'company_name' => $name === '' ? null : $name,
                'domain_type' => $type,
                'app_type' => $appType === '' ? null : $appType,
                'api_domain' => $api,
                'theme' => $theme,
            ];
        }

        return array_values($out);
    }

    public static function host(mixed $value): ?string
    {
        $host = is_string($value) ? strtolower(trim($value)) : '';

        return preg_match(self::HOST, $host) === 1 ? $host : null;
    }
}
