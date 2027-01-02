<?php

namespace App\Sso;

use Doctrine\DBAL\Connection;

/** Reads/writes the central model: Supabase Postgres in staging/production, Locaweb MySQL in dev (api-auth#18, SqlDialect). */
class SsoRepository
{
    use IdentityEmailStore;
    use TenantLinkSyncStore;
    use CentralSessionStore;

    private ?SqlDialect $dialect = null;

    public function __construct(private Connection $connection) {}

    /** Postgres statement, or its MySQL twin on the dev database (api-auth#18). See SqlDialect. */
    protected function sql(string $postgres, ?string $mysql = null): string
    {
        return $this->dialect()->pick($postgres, $mysql);
    }

    protected function dialect(): SqlDialect
    {
        return $this->dialect ??= new SqlDialect($this->connection);
    }

    /**
     * Identity of ANY verified e-mail of the person (api-auth#5: N e-mails, one ID). `credential_email` /
     * `credential_auth_user_id` = the Supabase account that checks the password typed with THIS address:
     * its own account when it has one (primary, or an account that came in by merge), else the identity's.
     * @return array{id:string,auth_user_id:?string,email:?string,phone:?string,status:string,credential_email:?string,credential_auth_user_id:?string}|null
     */
    public function findIdentity(string $type, string $value): ?array
    {
        if ($type !== 'email') {
            return null; // the login is always an e-mail
        }
        $row = $this->connection->fetchAssociative(
            'SELECT i.id, i.auth_user_id, i.email, i.phone, i.status,
                    COALESCE(CASE WHEN e.auth_user_id IS NOT NULL THEN e.email END,
                             (SELECT c.email FROM sso_identity_email c WHERE c.identity_id = i.id AND c.auth_user_id = i.auth_user_id LIMIT 1),
                             i.email) AS credential_email,
                    COALESCE(e.auth_user_id, i.auth_user_id) AS credential_auth_user_id
               FROM sso_identity_email e JOIN sso_identity i ON i.id = e.identity_id
              WHERE lower(e.email) = :v AND e.verified_at IS NOT NULL',
            ['v' => strtolower(trim($value))]
        );

        return $row ?: null;
    }

    /**
     * Identity whose legacy login (a non-e-mail username) in this tenant matches. Null when absent OR ambiguous.
     * @return array{id:string,auth_user_id:?string,email:?string,phone:?string,status:string}|null
     */
    public function findIdentityByLegacyLogin(string $tenantHost, string $legacyLogin): ?array
    {
        $rows = $this->connection->fetchAllAssociative(
            'SELECT DISTINCT i.id, i.auth_user_id, i.email, i.phone, i.status FROM sso_identity i
               JOIN sso_tenant_link l ON l.identity_id = i.id
              WHERE l.tenant_host = :h AND lower(l.legacy_login) = lower(:l) LIMIT 2',
            ['h' => strtolower($tenantHost), 'l' => $legacyLogin]
        );

        return count($rows) === 1 ? $rows[0] : null;
    }

    /** @return array{identity_id:string}|null */
    public function findLinkByLegacyUser(string $tenantHost, int $legacyUserId): ?array
    {
        $row = $this->connection->fetchAssociative(
            'SELECT identity_id FROM sso_tenant_link WHERE tenant_host = :h AND legacy_user_id = :u LIMIT 1',
            ['h' => strtolower($tenantHost), 'u' => $legacyUserId]
        );

        return $row ?: null;
    }

    public function tenantIdFor(string $tenantHost): ?string
    {
        $v = $this->connection->fetchOne(
            'SELECT tenant_id FROM sso_tenant_link WHERE tenant_host = :h AND tenant_id IS NOT NULL LIMIT 1',
            ['h' => strtolower($tenantHost)]
        );

        return $v === false ? null : (string) $v;
    }

    /** The address of a new identity is its primary, verified e-mail and holds its Supabase credential. */
    public function createIdentity(string $email, string $authUserId, bool $technical, ?string $batch = null): string
    {
        return (string) $this->connection->transactional(function () use ($email, $authUserId, $technical, $batch): string {
            if ($this->dialect()->isMysql()) {
                // MySQL: no RETURNING nor uuid default, the id is generated here.
                $id = SqlDialect::uuid();
                $this->connection->executeStatement(
                    'INSERT INTO sso_identity (id, email, auth_user_id, technical_email, migration_batch) VALUES (:id, :e, :a, :t, :b)',
                    ['id' => $id, 'e' => $email, 'a' => $authUserId, 't' => $technical ? 1 : 0, 'b' => $batch]
                );
            } else {
                $id = (string) $this->connection->fetchOne(
                    'INSERT INTO sso_identity (email, auth_user_id, technical_email, migration_batch) VALUES (:e, :a, :t, :b) RETURNING id',
                    ['e' => $email, 'a' => $authUserId, 't' => $technical ? 'true' : 'false', 'b' => $batch]
                );
            }
            $this->connection->executeStatement(
                $this->sql('INSERT INTO sso_identity_email (identity_id, email, auth_user_id, is_primary, verified_at, source) VALUES (:i, :e, :a, true, now(), :s)'),
                ['i' => $id, 'e' => $email, 'a' => $authUserId, 's' => $technical ? 'technical' : 'identity']
            );

            return $id;
        });
    }

    /** Idempotent by (identity, tenant, legacy user). Returns true when a row was created. */
    public function upsertLink(string $identityId, string $tenantHost, ?string $tenantId, int $legacyUserId, ?int $peopleId, ?string $legacyLogin, string $role, string $status = 'active', ?string $batch = null): bool
    {
        return 1 === $this->connection->executeStatement(
            $this->sql(
                'INSERT INTO sso_tenant_link (identity_id, tenant_host, tenant_id, legacy_user_id, people_id, legacy_login, role, status, migration_batch)
             VALUES (:i, :h, :t, :u, :p, :l, :r, :s, :b) ON CONFLICT (identity_id, tenant_host, legacy_user_id) DO NOTHING',
                // no-op update: 0 affected rows when the link exists, 1 when it was created
                'INSERT INTO sso_tenant_link (identity_id, tenant_host, tenant_id, legacy_user_id, people_id, legacy_login, role, status, migration_batch)
             VALUES (:i, :h, :t, :u, :p, :l, :r, :s, :b) ON DUPLICATE KEY UPDATE id = id'
            ),
            ['i' => $identityId, 'h' => strtolower($tenantHost), 't' => $tenantId, 'u' => $legacyUserId, 'p' => $peopleId, 'l' => $legacyLogin, 'r' => $role, 's' => $status, 'b' => $batch]
        );
    }

    /** @return list<array<string,mixed>> */
    public function links(string $identityId): array
    {
        $rows = $this->connection->fetchAllAssociative(
            'SELECT tenant_host, legacy_user_id, people_id, role, status, is_default FROM sso_tenant_link WHERE identity_id = :id ORDER BY tenant_host, legacy_user_id',
            ['id' => $identityId]
        );
        foreach ($rows as &$row) {
            $row['is_default'] = (bool) $row['is_default'];
        }

        return $rows;
    }

    public function setDefault(string $identityId, string $tenantHost): void
    {
        $this->connection->transactional(function () use ($identityId, $tenantHost): void {
            $this->connection->executeStatement('UPDATE sso_tenant_link SET is_default = false WHERE identity_id = :id', ['id' => $identityId]);
            $this->connection->executeStatement(
                $this->sql(
                    'UPDATE sso_tenant_link SET is_default = true, updated_at = now() WHERE id = (SELECT id FROM sso_tenant_link WHERE identity_id = :id AND tenant_host = :h AND status = \'active\' ORDER BY legacy_user_id LIMIT 1)',
                    // MySQL cannot select from the table it updates (error 1093); single-table UPDATE takes ORDER BY/LIMIT
                    'UPDATE sso_tenant_link SET is_default = true, updated_at = NOW(6) WHERE identity_id = :id AND tenant_host = :h AND status = \'active\' ORDER BY legacy_user_id LIMIT 1'
                ),
                ['id' => $identityId, 'h' => strtolower($tenantHost)]
            );
        });
    }

    /** Revoking cuts access to the tenant and keeps the central identity (api-auth#5). */
    public function revoke(string $identityId, string $tenantHost, string $actor): void
    {
        $this->connection->executeStatement(
            $this->sql('UPDATE sso_tenant_link SET revoked_from = status, status = \'revoked\', is_default = false, updated_at = now() WHERE identity_id = :id AND tenant_host = :h AND status <> \'revoked\''),
            ['id' => $identityId, 'h' => strtolower($tenantHost)]
        );
        $this->audit($actor, 'link.revoke', $identityId, $tenantHost);
    }

    /** @return array{id:string,auth_user_id:?string,email:?string,phone:?string,status:string}|null */
    public function findIdentityById(string $identityId): ?array
    {
        $row = $this->connection->fetchAssociative(
            $this->sql('SELECT id, auth_user_id, email, phone, status FROM sso_identity WHERE id::text = :id'),
            ['id' => $identityId]
        );

        return $row ?: null;
    }

    /**
     * Replaces the operable companies of one tenant user (every link of that legacy user in that tenant).
     * @param list<array{people_id:int,role:string}> $companies already filtered to operable roles
     */
    public function replaceCompanyLinks(string $tenantHost, int $legacyUserId, array $companies): void
    {
        $params = ['h' => strtolower($tenantHost), 'u' => $legacyUserId];
        $this->connection->transactional(function () use ($params, $companies): void {
            $this->connection->executeStatement(
                'DELETE FROM sso_company_link WHERE tenant_link_id IN (SELECT id FROM sso_tenant_link WHERE tenant_host = :h AND legacy_user_id = :u)',
                $params
            );
            foreach ($companies as $company) {
                $this->connection->executeStatement(
                    $this->sql(
                        'INSERT INTO sso_company_link (tenant_link_id, company_people_id, role)
                     SELECT id, :c, :r FROM sso_tenant_link WHERE tenant_host = :h AND legacy_user_id = :u
                     ON CONFLICT (tenant_link_id, company_people_id) DO NOTHING',
                        'INSERT IGNORE INTO sso_company_link (tenant_link_id, company_people_id, role)
                     SELECT id, :c, :r FROM sso_tenant_link WHERE tenant_host = :h AND legacy_user_id = :u'
                    ),
                    $params + ['c' => $company['people_id'], 'r' => $company['role']]
                );
            }
        });
    }

    /**
     * Operable companies the identity reaches in EVERY tenant, with the domains of each company taken from the
     * people_domain projection. Only active tenant links and active company links count (fail-closed).
     * @return list<array<string,mixed>>
     */
    public function companiesFor(string $identityId): array
    {
        return $this->connection->fetchAllAssociative(
            'SELECT l.tenant_host, l.legacy_user_id, l.people_id AS person_id, c.company_people_id, c.role,
                    d.domain, d.domain_type, d.app_type, d.api_domain, d.company_name
               FROM sso_tenant_link l
               JOIN sso_company_link c ON c.tenant_link_id = l.id AND c.status = \'active\'
               LEFT JOIN sso_people_domain d ON d.tenant_host = l.tenant_host AND d.people_id = c.company_people_id
              WHERE l.identity_id = :id AND l.status = \'active\'
              ORDER BY l.tenant_host, c.company_people_id, l.legacy_user_id, d.domain',
            ['id' => $identityId]
        );
    }

    /** @return array<string,mixed>|null the projection row of an accessed domain */
    public function findDomain(string $domain): ?array
    {
        $row = $this->connection->fetchAssociative(
            'SELECT domain, tenant_host, people_id, company_name, domain_type, app_type, api_domain, theme FROM sso_people_domain WHERE domain = :d',
            ['d' => strtolower(trim($domain))]
        );
        if (!$row) {
            return null;
        }
        $row['people_id'] = (int) $row['people_id'];
        $row['theme'] = is_string($row['theme']) ? json_decode($row['theme'], true) : null;

        return $row;
    }

    /**
     * Replaces the projection of one tenant with what the control plane sent. A domain that the control plane
     * moved from another tenant is moved here too (the control plane guarantees global uniqueness).
     * @param list<array{domain:string,people_id:int,company_name:?string,domain_type:string,app_type:?string,api_domain:?string,theme:?array}> $domains
     */
    public function replaceDomains(string $tenantHost, array $domains): void
    {
        $host = strtolower($tenantHost);
        $this->connection->transactional(function () use ($host, $domains): void {
            $this->connection->executeStatement('DELETE FROM sso_people_domain WHERE tenant_host = :h', ['h' => $host]);
            foreach ($domains as $d) {
                $this->connection->executeStatement(
                    $this->sql(
                        'INSERT INTO sso_people_domain (domain, tenant_host, people_id, company_name, domain_type, app_type, api_domain, theme, synced_at)
                     VALUES (:d, :h, :p, :n, :t, :a, :api, CAST(:th AS jsonb), now())
                     ON CONFLICT (domain) DO UPDATE SET tenant_host = EXCLUDED.tenant_host, people_id = EXCLUDED.people_id,
                        company_name = EXCLUDED.company_name, domain_type = EXCLUDED.domain_type, app_type = EXCLUDED.app_type,
                        api_domain = EXCLUDED.api_domain, theme = EXCLUDED.theme, synced_at = now()',
                        'INSERT INTO sso_people_domain (domain, tenant_host, people_id, company_name, domain_type, app_type, api_domain, theme, synced_at)
                     VALUES (:d, :h, :p, :n, :t, :a, :api, :th, NOW(6))
                     ON DUPLICATE KEY UPDATE tenant_host = VALUES(tenant_host), people_id = VALUES(people_id),
                        company_name = VALUES(company_name), domain_type = VALUES(domain_type), app_type = VALUES(app_type),
                        api_domain = VALUES(api_domain), theme = VALUES(theme), synced_at = NOW(6)'
                    ),
                    ['d' => $d['domain'], 'h' => $host, 'p' => $d['people_id'], 'n' => $d['company_name'], 't' => $d['domain_type'],
                        'a' => $d['app_type'], 'api' => $d['api_domain'], 'th' => $d['theme'] === null ? null : json_encode($d['theme'], JSON_THROW_ON_ERROR)]
                );
            }
        });
    }

    /** Counts one hit in a fixed window and returns the hits of the current window. */
    public function hit(string $bucket, int $windowSeconds): int
    {
        if ($this->dialect()->isMysql()) {
            // MySQL: no RETURNING. SET runs left to right, so `hits` still sees the old window_start.
            return (int) $this->connection->transactional(function () use ($bucket, $windowSeconds): int {
                $this->connection->executeStatement(
                    'INSERT INTO sso_rate_limit (bucket, window_start, hits) VALUES (:b, NOW(6), 1)
                     ON DUPLICATE KEY UPDATE
                        hits = IF(window_start < NOW(6) - INTERVAL :w SECOND, 1, hits + 1),
                        window_start = IF(window_start < NOW(6) - INTERVAL :w SECOND, NOW(6), window_start)',
                    ['b' => $bucket, 'w' => $windowSeconds]
                );

                return (int) $this->connection->fetchOne('SELECT hits FROM sso_rate_limit WHERE bucket = :b', ['b' => $bucket]);
            });
        }

        return (int) $this->connection->fetchOne(
            'INSERT INTO sso_rate_limit (bucket, window_start, hits) VALUES (:b, now(), 1)
             ON CONFLICT (bucket) DO UPDATE SET
                hits = CASE WHEN sso_rate_limit.window_start < now() - make_interval(secs => CAST(:w AS double precision)) THEN 1 ELSE sso_rate_limit.hits + 1 END,
                window_start = CASE WHEN sso_rate_limit.window_start < now() - make_interval(secs => CAST(:w AS double precision)) THEN now() ELSE sso_rate_limit.window_start END
             RETURNING hits',
            ['b' => $bucket, 'w' => $windowSeconds]
        );
    }

    public function purgeRateLimits(int $olderThanSeconds): void
    {
        $this->connection->executeStatement(
            $this->sql(
                'DELETE FROM sso_rate_limit WHERE window_start < now() - make_interval(secs => CAST(:w AS double precision))',
                'DELETE FROM sso_rate_limit WHERE window_start < NOW(6) - INTERVAL :w SECOND'
            ),
            ['w' => $olderThanSeconds]
        );
    }

    public function audit(string $actor, string $action, ?string $identityId, ?string $tenantHost, array $detail = []): void
    {
        $this->connection->executeStatement(
            'INSERT INTO sso_audit (actor, action, identity_id, tenant_host, detail) VALUES (:a, :ac, :i, :t, :d)',
            ['a' => $actor, 'ac' => $action, 'i' => $identityId, 't' => $tenantHost, 'd' => json_encode($detail, JSON_THROW_ON_ERROR)]
        );
    }
}
