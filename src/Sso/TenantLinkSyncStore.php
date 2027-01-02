<?php

namespace App\Sso;

/**
 * Tenant ↔ central sync (api-community#1064): status/profile of the links of one tenant user and the read
 * model used by the reconciliation. Mixed into SsoRepository (same Supabase connection).
 */
trait TenantLinkSyncStore
{
    /**
     * Links of one tenant (optionally of one legacy user), with the state of their identity.
     * @return list<array{identity_id:string,legacy_user_id:int,people_id:?int,legacy_login:?string,status:string,identity_status:string,technical_email:bool}>
     */
    public function tenantLinks(string $tenantHost, ?int $legacyUserId = null): array
    {
        $sql = 'SELECT l.identity_id, l.legacy_user_id, l.people_id, l.legacy_login, l.status, i.status AS identity_status, i.technical_email
                  FROM sso_tenant_link l JOIN sso_identity i ON i.id = l.identity_id
                 WHERE l.tenant_host = :h';
        $params = ['h' => strtolower($tenantHost)];
        if ($legacyUserId !== null) {
            $sql .= ' AND l.legacy_user_id = :u';
            $params['u'] = $legacyUserId;
        }
        $rows = $this->connection->fetchAllAssociative($sql . ' ORDER BY l.legacy_user_id, l.id', $params);
        foreach ($rows as &$row) {
            $row['identity_id'] = (string) $row['identity_id'];
            $row['legacy_user_id'] = (int) $row['legacy_user_id'];
            $row['people_id'] = $row['people_id'] === null ? null : (int) $row['people_id'];
            $row['technical_email'] = in_array($row['technical_email'], [true, 't', 'true', 1, '1'], true);
        }

        return $rows;
    }

    /**
     * Verified e-mails (lower case) of each identity. Server side only: the reconciliation compares them with
     * what the tenant reports and never returns them (a tenant must not learn the other addresses of a person).
     * @param list<string> $identityIds
     * @return array<string, list<string>>
     */
    public function verifiedEmailsOf(array $identityIds): array
    {
        if ($identityIds === []) {
            return [];
        }
        $rows = $this->connection->fetchAllAssociative(
            $this->sql('SELECT identity_id::text AS identity_id, lower(email) AS email FROM sso_identity_email
              WHERE verified_at IS NOT NULL AND identity_id::text IN (?)'),
            [array_values($identityIds)],
            [\Doctrine\DBAL\ArrayParameterType::STRING]
        );
        $out = [];
        foreach ($rows as $row) {
            $out[(string) $row['identity_id']][] = (string) $row['email'];
        }

        return $out;
    }

    /**
     * Revoke (`revoked`) or reactivate (`active`) every link of one tenant user. Reactivation restores the status
     * the link had before the revoke (`revoked_from`), never more: a `review` link stays `review`, and a link
     * revoked without that memory comes back as `review` (fail-closed). Returns the number of links changed.
     */
    public function setLegacyUserStatus(string $tenantHost, int $legacyUserId, string $status): int
    {
        $params = ['h' => strtolower($tenantHost), 'u' => $legacyUserId];
        if ($status === 'revoked') {
            return (int) $this->connection->executeStatement(
                $this->sql('UPDATE sso_tenant_link SET revoked_from = status, status = \'revoked\', is_default = false, updated_at = now()
                  WHERE tenant_host = :h AND legacy_user_id = :u AND status <> \'revoked\''),
                $params
            );
        }
        if ($status === 'active') {
            return (int) $this->connection->executeStatement(
                $this->sql('UPDATE sso_tenant_link SET status = COALESCE(revoked_from, \'review\'), revoked_from = NULL, updated_at = now()
                  WHERE tenant_host = :h AND legacy_user_id = :u AND status = \'revoked\''),
                $params
            );
        }

        throw new \InvalidArgumentException('Unknown link status.');
    }

    /** The person (natural person in the tenant) and/or the role of one tenant user changed in the tenant. */
    public function updateLegacyUserProfile(string $tenantHost, int $legacyUserId, ?int $peopleId, ?string $role): int
    {
        $sets = [];
        $params = ['h' => strtolower($tenantHost), 'u' => $legacyUserId];
        if ($peopleId !== null) {
            $sets[] = 'people_id = :p';
            $params['p'] = $peopleId;
        }
        if ($role !== null) {
            $sets[] = 'role = :r';
            $params['r'] = $role;
        }
        if ($sets === []) {
            return 0;
        }

        return (int) $this->connection->executeStatement(
            $this->sql('UPDATE sso_tenant_link SET ' . implode(', ', $sets) . ', updated_at = now() WHERE tenant_host = :h AND legacy_user_id = :u'),
            $params
        );
    }
}
