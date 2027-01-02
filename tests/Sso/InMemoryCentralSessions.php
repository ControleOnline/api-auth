<?php

namespace App\Tests\Sso;

/** In-memory counterpart of App\Sso\CentralSessionStore (app-community#2331). */
trait InMemoryCentralSessions
{
    /** @var array<int,array<string,mixed>> */
    public array $sessions = [];
    /** @var array<string,array<string,mixed>> code_hash => row */
    public array $handoffs = [];

    public function createSession(array $row): void
    {
        $id = count($this->sessions) + 1;
        $this->sessions[$id] = $row + ['id' => $id, 'used_at' => null, 'revoked_at' => null];
    }

    public function findSession(string $tokenHash): ?array
    {
        foreach ($this->sessions as $row) {
            if ($row['token_hash'] === $tokenHash) {
                return $row + ['expired' => strtotime($row['expires_at']) <= time()];
            }
        }

        return null;
    }

    public function markSessionUsed(int $id): bool
    {
        if (!isset($this->sessions[$id]) || $this->sessions[$id]['used_at'] !== null || $this->sessions[$id]['revoked_at'] !== null) {
            return false;
        }
        $this->sessions[$id]['used_at'] = 'now';

        return true;
    }

    public function revokeSessionFamily(string $family): void
    {
        foreach ($this->sessions as &$row) {
            if ($row['family'] === $family) {
                $row['revoked_at'] ??= 'now';
            }
        }
    }

    public function revokeIdentitySessions(string $identityId): void
    {
        foreach ($this->sessions as &$row) {
            if ($row['identity_id'] === $identityId) {
                $row['revoked_at'] ??= 'now';
            }
        }
    }

    public function createHandoff(array $row): void
    {
        $this->handoffs[$row['code_hash']] = $row + ['used_at' => null];
    }

    public function consumeHandoff(string $codeHash): ?array
    {
        $row = $this->handoffs[$codeHash] ?? null;
        if ($row === null || $row['used_at'] !== null || strtotime($row['expires_at']) <= time()) {
            return null;
        }
        $this->handoffs[$codeHash]['used_at'] = 'now';

        return $row;
    }

    public function isProjectedDomain(string $host): bool
    {
        return $this->findDomain($host) !== null;
    }
}
