<?php

namespace App\Sso;

/**
 * Persistence of the central session (app-community#2331): refresh-token rows (`sso_session`) and the
 * one-time handoff codes (`sso_handoff`). Only sha256 hashes of tokens/codes are stored.
 * Used by SsoRepository (needs `$this->connection` and `sql()`). On the dev MySQL (api-auth#18) the times go in
 * and out as UTC (the service speaks ISO-8601 `Z` strings; MySQL DATETIME has no zone).
 */
trait CentralSessionStore
{
    /** @param array{identity_id:string,family:string,token_hash:string,tenant_host:?string,company_id:?int,client:string,expires_at:string,family_expires_at:string} $row */
    public function createSession(array $row): void
    {
        $this->connection->executeStatement(
            'INSERT INTO sso_session (identity_id, family, token_hash, tenant_host, company_id, client, expires_at, family_expires_at)
             VALUES (:identity_id, :family, :token_hash, :tenant_host, :company_id, :client, :expires_at, :family_expires_at)',
            $this->dialect()->isMysql()
                ? ['expires_at' => self::mysqlTime($row['expires_at']), 'family_expires_at' => self::mysqlTime($row['family_expires_at'])] + $row
                : $row
        );
    }

    /** @return array<string,mixed>|null */
    public function findSession(string $tokenHash): ?array
    {
        $row = $this->connection->fetchAssociative(
            $this->sql('SELECT id, identity_id, family, tenant_host, company_id, client, used_at, revoked_at,
                    expires_at <= now() AS expired, family_expires_at
               FROM sso_session WHERE token_hash = :h'),
            ['h' => $tokenHash]
        );
        if (!$row) {
            return null;
        }
        $row['expired'] = (bool) $row['expired'];
        if ($this->dialect()->isMysql()) {
            $row['family_expires_at'] = gmdate('Y-m-d\\TH:i:s\\Z', (int) strtotime($row['family_expires_at'] . ' UTC'));
        }
        $row['company_id'] = $row['company_id'] === null ? null : (int) $row['company_id'];

        return $row;
    }

    /** Atomic: true only for the first caller (a concurrent second use is a reuse). */
    public function markSessionUsed(int $id): bool
    {
        return 1 === $this->connection->executeStatement(
            $this->sql('UPDATE sso_session SET used_at = now() WHERE id = :id AND used_at IS NULL AND revoked_at IS NULL'),
            ['id' => $id]
        );
    }

    public function revokeSessionFamily(string $family): void
    {
        $this->connection->executeStatement($this->sql('UPDATE sso_session SET revoked_at = now() WHERE family = :f AND revoked_at IS NULL'), ['f' => $family]);
    }

    public function revokeIdentitySessions(string $identityId): void
    {
        $this->connection->executeStatement($this->sql('UPDATE sso_session SET revoked_at = now() WHERE identity_id = :i AND revoked_at IS NULL'), ['i' => $identityId]);
    }

    /** @param array{code_hash:string,identity_id:string,redirect_uri:string,tenant_host:string,company_id:?int,expires_at:string} $row */
    public function createHandoff(array $row): void
    {
        $this->connection->executeStatement(
            'INSERT INTO sso_handoff (code_hash, identity_id, redirect_uri, tenant_host, company_id, expires_at)
             VALUES (:code_hash, :identity_id, :redirect_uri, :tenant_host, :company_id, :expires_at)',
            $this->dialect()->isMysql() ? ['expires_at' => self::mysqlTime($row['expires_at'])] + $row : $row
        );
    }

    /** Atomic single use: the row of a valid, unused, unexpired code, or null. */
    public function consumeHandoff(string $codeHash): ?array
    {
        $row = $this->dialect()->isMysql() ? $this->consumeHandoffMysql($codeHash) : $this->connection->fetchAssociative(
            'UPDATE sso_handoff SET used_at = now()
              WHERE code_hash = :h AND used_at IS NULL AND expires_at > now()
          RETURNING identity_id, redirect_uri, tenant_host, company_id',
            ['h' => $codeHash]
        );
        if (!$row) {
            return null;
        }
        $row['company_id'] = $row['company_id'] === null ? null : (int) $row['company_id'];

        return $row;
    }

    /** MySQL twin of consumeHandoff (no RETURNING): row lock, then mark used, in one transaction. */
    private function consumeHandoffMysql(string $codeHash): array|false
    {
        return $this->connection->transactional(function () use ($codeHash): array|false {
            $row = $this->connection->fetchAssociative(
                'SELECT identity_id, redirect_uri, tenant_host, company_id FROM sso_handoff
                  WHERE code_hash = :h AND used_at IS NULL AND expires_at > NOW(6) FOR UPDATE',
                ['h' => $codeHash]
            );
            if ($row) {
                $this->connection->executeStatement('UPDATE sso_handoff SET used_at = NOW(6) WHERE code_hash = :h', ['h' => $codeHash]);
            }

            return $row;
        });
    }

    /** ISO-8601 time from the service (e.g. `2027-01-02T10:00:00Z`) → MySQL DATETIME in UTC. */
    private static function mysqlTime(string $iso): string
    {
        return gmdate('Y-m-d H:i:s', (int) strtotime($iso));
    }

    /** Return host allowlist: a domain of the people_domain projection (apps of every tenant). */
    public function isProjectedDomain(string $host): bool
    {
        return false !== $this->connection->fetchOne('SELECT 1 FROM sso_people_domain WHERE domain = :d', ['d' => strtolower($host)]);
    }
}
