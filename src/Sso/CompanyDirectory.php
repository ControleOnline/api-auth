<?php

namespace App\Sso;

/**
 * Companies a natural person reaches across ALL tenants (Luiz 28/12, api-auth#5 homologation).
 * One entry per (tenant, company), with the domains of that company from the people_domain projection, so
 * the front can switch currentCompany to another tenant (tenant + token + API of the chosen domain).
 * mainCompany is NOT here: it is the company of the accessed domain and never changes with the selection.
 */
final class CompanyDirectory
{
    /**
     * @param list<array<string,mixed>> $rows SsoRepository::companiesFor()
     * @return list<array{tenant:string,company_id:int,name:?string,role:string,people:?int,uid:?int,domains:list<array{domain:string,type:string,app_type:?string,api_domain:?string}>}>
     */
    public static function group(array $rows): array
    {
        $entries = [];
        foreach ($rows as $row) {
            $role = strtolower(trim((string) ($row['role'] ?? '')));
            $tenant = strtolower(trim((string) ($row['tenant_host'] ?? '')));
            $companyId = (int) ($row['company_people_id'] ?? 0);
            if ($tenant === '' || $companyId <= 0 || !OperableRole::isOperable($role)) {
                continue; // fail-closed: only operable companies are listed
            }
            $key = $tenant . '#' . $companyId;
            $entries[$key] ??= [
                'tenant' => $tenant,
                'company_id' => $companyId,
                'name' => isset($row['company_name']) ? (string) $row['company_name'] : null,
                'role' => $role,
                'people' => isset($row['person_id']) ? (int) $row['person_id'] : null,
                'uid' => isset($row['legacy_user_id']) ? (int) $row['legacy_user_id'] : null,
                'domains' => [],
            ];
            if ($entries[$key]['name'] === null && isset($row['company_name'])) {
                $entries[$key]['name'] = (string) $row['company_name'];
            }
            $domain = isset($row['domain']) ? strtolower((string) $row['domain']) : '';
            if ($domain !== '' && !in_array($domain, array_column($entries[$key]['domains'], 'domain'), true)) {
                $entries[$key]['domains'][] = [
                    'domain' => $domain,
                    'type' => (string) ($row['domain_type'] ?? ''),
                    'app_type' => isset($row['app_type']) ? (string) $row['app_type'] : null,
                    'api_domain' => isset($row['api_domain']) ? (string) $row['api_domain'] : null,
                ];
            }
        }

        return array_values($entries);
    }

    /** The entry of (tenant, company) or null: the only way to validate a persisted/explicit selection. */
    public static function find(array $entries, string $tenant, int $companyId): ?array
    {
        $tenant = strtolower(trim($tenant));
        foreach ($entries as $entry) {
            if ($entry['tenant'] === $tenant && $entry['company_id'] === $companyId) {
                return $entry;
            }
        }

        return null;
    }
}
