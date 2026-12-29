<?php

namespace App\Tests\Sso;

/** In-memory twin of App\Sso\IdentityEmailStore (used by InMemorySsoRepository). */
trait InMemoryIdentityEmails
{
    /** @var list<array{identity_id:string,email:string,auth_user_id:?string,is_primary:bool,verified:bool,source:string}> */
    private array $emails = [];
    /** @var array<int,array> */
    public array $merges = [];

    public function findIdentity(string $type, string $value): ?array
    {
        $row = $this->emailRow($value);
        if ($row === null || !$row['verified']) {
            return null;
        }
        $identity = $this->findIdentityById($row['identity_id']);
        $credential = $row;
        if ($row['auth_user_id'] === null) {
            $credential = null;
            foreach ($this->emails as $e) {
                if ($e['identity_id'] === $identity['id'] && $e['auth_user_id'] === $identity['auth_user_id']) {
                    $credential = $e;
                }
            }
        }

        return $identity + [
            'credential_email' => $credential['email'] ?? $identity['email'],
            'credential_auth_user_id' => $row['auth_user_id'] ?? $identity['auth_user_id'],
        ];
    }

    public function emails(string $identityId): array
    {
        $out = [];
        foreach ($this->emails as $e) {
            if ($e['identity_id'] === $identityId) {
                $out[] = ['email' => $e['email'], 'is_primary' => $e['is_primary'], 'verified' => $e['verified'], 'has_credential' => $e['auth_user_id'] !== null, 'source' => $e['source']];
            }
        }
        usort($out, static fn (array $a, array $b): int => [$b['is_primary'], $a['email']] <=> [$a['is_primary'], $b['email']]);

        return $out;
    }

    public function emailOwner(string $email): ?array
    {
        $row = $this->emailRow($email);

        return $row === null ? null : ['identity_id' => $row['identity_id'], 'is_primary' => $row['is_primary'], 'has_credential' => $row['auth_user_id'] !== null];
    }

    public function addVerifiedEmail(string $identityId, string $email, string $source): bool
    {
        if ($this->emailRow($email) !== null) {
            return false;
        }
        $this->emails[] = ['identity_id' => $identityId, 'email' => $email, 'auth_user_id' => null, 'is_primary' => false, 'verified' => true, 'source' => $source];

        return true;
    }

    public function setPrimaryEmail(string $identityId, string $email): bool
    {
        $row = $this->emailRow($email);
        if ($row === null || $row['identity_id'] !== $identityId || !$row['verified']) {
            return false;
        }
        foreach ($this->emails as &$e) {
            if ($e['identity_id'] === $identityId) {
                $e['is_primary'] = $e['email'] === $email;
            }
        }
        unset($e);
        foreach ($this->identities as &$i) {
            if ($i['id'] === $identityId) {
                $i['email'] = $email;
            }
        }

        return true;
    }

    public function removeEmail(string $identityId, string $email): bool
    {
        foreach ($this->emails as $k => $e) {
            if ($e['identity_id'] === $identityId && $e['email'] === $email && !$e['is_primary'] && $e['auth_user_id'] === null) {
                unset($this->emails[$k]);
                $this->emails = array_values($this->emails);

                return true;
            }
        }

        return false;
    }

    public function requestMerge(string $targetId, string $sourceId, ?string $email, string $reason, array $evidence = []): int
    {
        foreach ($this->merges as $id => $m) {
            if ($m['status'] === 'pending' && [$m['target_identity_id'], $m['source_identity_id']] == [$targetId, $sourceId] || $m['status'] === 'pending' && [$m['source_identity_id'], $m['target_identity_id']] == [$targetId, $sourceId]) {
                return $id;
            }
        }
        $id = count($this->merges) + 1;
        $this->merges[$id] = ['id' => $id, 'target_identity_id' => $targetId, 'source_identity_id' => $sourceId, 'email' => $email, 'reason' => $reason, 'status' => 'pending', 'evidence' => $evidence];

        return $id;
    }

    public function mergeRequests(string $status = 'pending'): array
    {
        return array_values(array_filter($this->merges, static fn (array $m): bool => $m['status'] === $status));
    }

    public function findMergeRequest(int $id): ?array
    {
        return $this->merges[$id] ?? null;
    }

    public function closeMergeRequest(int $id, string $status, string $actor): void
    {
        if (($this->merges[$id]['status'] ?? null) === 'pending') {
            $this->merges[$id]['status'] = $status;
            $this->merges[$id]['decided_by'] = $actor;
        }
    }

    public function mergeIdentities(string $sourceId, string $targetId): void
    {
        foreach ($this->emails as &$e) {
            if ($e['identity_id'] === $sourceId) {
                $e['identity_id'] = $targetId;
                $e['is_primary'] = false;
            }
        }
        unset($e);
        foreach ($this->links as &$l) {
            if ($l['identity_id'] === $sourceId) {
                $l['identity_id'] = $targetId;
                $l['is_default'] = false;
            }
        }
        unset($l);
        $this->disableIdentity($sourceId);
    }

    public function personLinks(): array
    {
        $out = [];
        foreach ($this->identities as $n => $i) {
            foreach ($this->links($i['id']) as $l) {
                if ($i['status'] === 'active' && $l['people_id'] !== null && $l['status'] !== 'revoked') {
                    $out[] = ['identity_id' => $i['id'], 'tenant_host' => $l['tenant_host'], 'people_id' => $l['people_id'], 'status' => $l['status'], 'technical' => $i['technical'] ?? false, 'created_at' => sprintf('2026-01-01 00:00:%02d', $n)];
                }
            }
        }

        return $out;
    }

    private function emailRow(string $email): ?array
    {
        $email = strtolower(trim($email));
        foreach ($this->emails as $e) {
            if ($e['email'] === $email) {
                return $e;
            }
        }

        return null;
    }
}
