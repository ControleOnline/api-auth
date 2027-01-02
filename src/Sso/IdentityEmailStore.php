<?php

namespace App\Sso;

/**
 * Queries of the N verified e-mails of a person and of identity merges (api-auth#5, Luiz 28/12).
 * Used by SsoRepository (needs its `$connection`).
 */
trait IdentityEmailStore
{
    /** @return list<array{email:string,is_primary:bool,verified:bool,has_credential:bool,source:string}> */
    public function emails(string $identityId): array
    {
        $rows = $this->connection->fetchAllAssociative(
            'SELECT email, is_primary, verified_at IS NOT NULL AS verified, auth_user_id IS NOT NULL AS has_credential, source
               FROM sso_identity_email WHERE identity_id = :i ORDER BY is_primary DESC, created_at, email',
            ['i' => $identityId]
        );

        return array_map(static fn (array $r): array => [
            'email' => (string) $r['email'],
            'is_primary' => (bool) $r['is_primary'],
            'verified' => (bool) $r['verified'],
            'has_credential' => (bool) $r['has_credential'],
            'source' => (string) $r['source'],
        ], $rows);
    }

    /** Whoever owns the address (verified or not). @return array{identity_id:string,is_primary:bool,has_credential:bool}|null */
    public function emailOwner(string $email): ?array
    {
        $row = $this->connection->fetchAssociative(
            'SELECT identity_id, is_primary, auth_user_id IS NOT NULL AS has_credential FROM sso_identity_email WHERE lower(email) = :e',
            ['e' => strtolower(trim($email))]
        );

        return $row ? ['identity_id' => (string) $row['identity_id'], 'is_primary' => (bool) $row['is_primary'], 'has_credential' => (bool) $row['has_credential']] : null;
    }

    /** Adds an address whose possession was just proven. False when it already belongs to someone (global unique). */
    public function addVerifiedEmail(string $identityId, string $email, string $source): bool
    {
        return 1 === $this->connection->executeStatement(
            $this->sql(
                'INSERT INTO sso_identity_email (identity_id, email, is_primary, verified_at, source) VALUES (:i, :e, false, now(), :s) ON CONFLICT DO NOTHING',
                'INSERT IGNORE INTO sso_identity_email (identity_id, email, is_primary, verified_at, source) VALUES (:i, :e, false, NOW(6), :s)'
            ),
            ['i' => $identityId, 'e' => $email, 's' => $source]
        );
    }

    /** Moves the primary flag to another verified address of the same identity and mirrors it on sso_identity. */
    public function setPrimaryEmail(string $identityId, string $email): bool
    {
        return (bool) $this->connection->transactional(function () use ($identityId, $email): bool {
            $exists = $this->connection->fetchOne(
                'SELECT 1 FROM sso_identity_email WHERE identity_id = :i AND lower(email) = :e AND verified_at IS NOT NULL',
                ['i' => $identityId, 'e' => $email]
            );
            if ($exists === false) {
                return false;
            }
            $this->connection->executeStatement('UPDATE sso_identity_email SET is_primary = false WHERE identity_id = :i', ['i' => $identityId]);
            $this->connection->executeStatement('UPDATE sso_identity_email SET is_primary = true WHERE identity_id = :i AND lower(email) = :e', ['i' => $identityId, 'e' => $email]);
            $this->connection->executeStatement($this->sql('UPDATE sso_identity SET email = :e, updated_at = now() WHERE id = :i'), ['i' => $identityId, 'e' => $email]);

            return true;
        });
    }

    /** Removes a secondary address. The primary one and one that holds a password (credential) are never removed. */
    public function removeEmail(string $identityId, string $email): bool
    {
        return 1 === $this->connection->executeStatement(
            'DELETE FROM sso_identity_email WHERE identity_id = :i AND lower(email) = :e AND NOT is_primary AND auth_user_id IS NULL',
            ['i' => $identityId, 'e' => $email]
        );
    }

    /** Opens (or returns the already pending) merge request between two identities. */
    public function requestMerge(string $targetId, string $sourceId, ?string $email, string $reason, array $evidence = []): int
    {
        if ($this->dialect()->isMysql()) {
            return $this->requestMergeMysql($targetId, $sourceId, $email, $reason, $evidence);
        }
        $id = $this->connection->fetchOne(
            'INSERT INTO sso_identity_merge (target_identity_id, source_identity_id, email, reason, evidence) VALUES (:t, :s, :e, :r, CAST(:ev AS jsonb))
             ON CONFLICT DO NOTHING RETURNING id',
            ['t' => $targetId, 's' => $sourceId, 'e' => $email, 'r' => $reason, 'ev' => json_encode($evidence, JSON_THROW_ON_ERROR)]
        );
        if ($id === false) {
            $id = $this->connection->fetchOne(
                'SELECT id FROM sso_identity_merge WHERE status = \'pending\' AND least(target_identity_id, source_identity_id) = least(CAST(:t AS uuid), CAST(:s AS uuid))
                    AND greatest(target_identity_id, source_identity_id) = greatest(CAST(:t AS uuid), CAST(:s AS uuid))',
                ['t' => $targetId, 's' => $sourceId]
            );
        }

        return (int) $id;
    }

    /** MySQL twin of requestMerge (api-auth#18): the pending pair is unique through the generated `pending_pair` column. */
    private function requestMergeMysql(string $targetId, string $sourceId, ?string $email, string $reason, array $evidence): int
    {
        $created = $this->connection->executeStatement(
            'INSERT IGNORE INTO sso_identity_merge (target_identity_id, source_identity_id, email, reason, evidence) VALUES (:t, :s, :e, :r, :ev)',
            ['t' => $targetId, 's' => $sourceId, 'e' => $email, 'r' => $reason, 'ev' => json_encode($evidence, JSON_THROW_ON_ERROR)]
        );
        if ($created === 1) {
            return (int) $this->connection->lastInsertId();
        }

        return (int) $this->connection->fetchOne(
            'SELECT id FROM sso_identity_merge WHERE status = \'pending\' AND pending_pair = CONCAT(LEAST(:t, :s), \'|\', GREATEST(:t, :s))',
            ['t' => $targetId, 's' => $sourceId]
        );
    }

    /** @return list<array<string,mixed>> */
    public function mergeRequests(string $status = 'pending'): array
    {
        return $this->connection->fetchAllAssociative(
            'SELECT id, target_identity_id, source_identity_id, email, reason, status, evidence, decided_by, decided_at, created_at
               FROM sso_identity_merge WHERE status = :s ORDER BY id',
            ['s' => $status]
        );
    }

    /** @return array{id:int,target_identity_id:string,source_identity_id:string,status:string}|null */
    public function findMergeRequest(int $id): ?array
    {
        $row = $this->connection->fetchAssociative(
            'SELECT id, target_identity_id, source_identity_id, status FROM sso_identity_merge WHERE id = :id',
            ['id' => $id]
        );

        return $row ? ['id' => (int) $row['id'], 'target_identity_id' => (string) $row['target_identity_id'], 'source_identity_id' => (string) $row['source_identity_id'], 'status' => (string) $row['status']] : null;
    }

    public function closeMergeRequest(int $id, string $status, string $actor): void
    {
        $this->connection->executeStatement(
            $this->sql('UPDATE sso_identity_merge SET status = :s, decided_by = :a, decided_at = now() WHERE id = :id AND status = \'pending\''),
            ['id' => $id, 's' => $status, 'a' => $actor]
        );
    }

    /**
     * Merges `$sourceId` into `$targetId`: e-mails (each keeps its own Supabase credential, so no password breaks),
     * tenant links (and their company links) move to the target; the source is disabled and points to the target.
     */
    public function mergeIdentities(string $sourceId, string $targetId): void
    {
        $p = ['s' => $sourceId, 't' => $targetId];
        $this->connection->transactional(function () use ($p): void {
            $this->connection->executeStatement('UPDATE sso_identity_email SET identity_id = :t, is_primary = false WHERE identity_id = :s', $p);
            // the same legacy user already linked to the target: keep the target's row
            $this->connection->executeStatement(
                $this->sql(
                    'DELETE FROM sso_tenant_link s USING sso_tenant_link t
                  WHERE s.identity_id = :s AND t.identity_id = :t AND t.tenant_host = s.tenant_host AND t.legacy_user_id = s.legacy_user_id',
                    'DELETE s FROM sso_tenant_link s JOIN sso_tenant_link t ON t.tenant_host = s.tenant_host AND t.legacy_user_id = s.legacy_user_id
                  WHERE s.identity_id = :s AND t.identity_id = :t'
                ),
                $p
            );
            $this->connection->executeStatement($this->sql('UPDATE sso_tenant_link SET identity_id = :t, is_default = false, updated_at = now() WHERE identity_id = :s'), $p);
            $this->connection->executeStatement($this->sql('UPDATE sso_identity SET status = \'disabled\', merged_into = :t, updated_at = now() WHERE id = :s'), $p);
        });
    }

    /**
     * Tenant links that name a natural person, for the duplicate planner (active identities only).
     * @return list<array{identity_id:string,tenant_host:string,people_id:int,status:string,technical:bool,created_at:string}>
     */
    public function personLinks(): array
    {
        $rows = $this->connection->fetchAllAssociative(
            'SELECT l.identity_id, l.tenant_host, l.people_id, l.status, i.technical_email AS technical, i.created_at
               FROM sso_tenant_link l JOIN sso_identity i ON i.id = l.identity_id
              WHERE l.people_id IS NOT NULL AND i.status = \'active\' AND l.status <> \'revoked\'
              ORDER BY i.created_at, l.identity_id'
        );

        return array_map(static fn (array $r): array => [
            'identity_id' => (string) $r['identity_id'],
            'tenant_host' => (string) $r['tenant_host'],
            'people_id' => (int) $r['people_id'],
            'status' => (string) $r['status'],
            'technical' => (bool) $r['technical'],
            'created_at' => (string) $r['created_at'],
        ], $rows);
    }
}
