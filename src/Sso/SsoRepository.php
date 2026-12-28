<?php

namespace App\Sso;

use Doctrine\DBAL\Connection;

/** Reads/writes the central model on the Supabase Postgres connection. */
class SsoRepository
{
    public function __construct(private Connection $connection) {}

    /** @return array{id:string,auth_user_id:?string,email:?string,phone:?string,status:string}|null */
    public function findIdentity(string $type, string $value): ?array
    {
        $sql = $type === 'email'
            ? 'SELECT id, auth_user_id, email, phone, status FROM sso_identity WHERE lower(email) = :v'
            : 'SELECT id, auth_user_id, email, phone, status FROM sso_identity WHERE phone = :v';
        $row = $this->connection->fetchAssociative($sql, ['v' => $value]);

        return $row ?: null;
    }

    /** @return list<array<string,mixed>> */
    public function links(string $identityId): array
    {
        $rows = $this->connection->fetchAllAssociative(
            'SELECT tenant_host, legacy_user_id, role, status, is_default FROM sso_tenant_link WHERE identity_id = :id ORDER BY tenant_host',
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
                'UPDATE sso_tenant_link SET is_default = true, updated_at = now() WHERE identity_id = :id AND tenant_host = :h AND status = \'active\'',
                ['id' => $identityId, 'h' => strtolower($tenantHost)]
            );
        });
    }

    /** Revoking cuts access to the tenant and keeps the central identity (api-auth#5). */
    public function revoke(string $identityId, string $tenantHost, string $actor): void
    {
        $this->connection->executeStatement(
            'UPDATE sso_tenant_link SET status = \'revoked\', is_default = false, updated_at = now() WHERE identity_id = :id AND tenant_host = :h',
            ['id' => $identityId, 'h' => strtolower($tenantHost)]
        );
        $this->audit($actor, 'link.revoke', $identityId, $tenantHost);
    }

    public function audit(string $actor, string $action, ?string $identityId, ?string $tenantHost, array $detail = []): void
    {
        $this->connection->executeStatement(
            'INSERT INTO sso_audit (actor, action, identity_id, tenant_host, detail) VALUES (:a, :ac, :i, :t, :d)',
            ['a' => $actor, 'ac' => $action, 'i' => $identityId, 't' => $tenantHost, 'd' => json_encode($detail, JSON_THROW_ON_ERROR)]
        );
    }
}
