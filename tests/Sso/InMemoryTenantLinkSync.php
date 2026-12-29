<?php

namespace App\Tests\Sso;

/** In-memory counterpart of App\Sso\TenantLinkSyncStore (api-community#1064). */
trait InMemoryTenantLinkSync
{
    /** @var array<string,string|null> "host#legacyUser#identity" => status before the revoke */
    private array $revokedFrom = [];
    /** @var list<array{actor:string,action:string}> */
    public array $audits = [];

    public function tenantLinks(string $tenantHost, ?int $legacyUserId = null): array
    {
        $rows = [];
        foreach ($this->links as $link) {
            if ($link['tenant_host'] !== $tenantHost || ($legacyUserId !== null && $link['legacy_user_id'] !== $legacyUserId)) {
                continue;
            }
            $identity = $this->findIdentityById($link['identity_id']);
            $rows[] = [
                'identity_id' => $link['identity_id'],
                'legacy_user_id' => $link['legacy_user_id'],
                'people_id' => $link['people_id'],
                'legacy_login' => $link['legacy_login'] ?? null,
                'status' => $link['status'],
                'identity_status' => $identity['status'] ?? 'active',
                'technical_email' => (bool) ($identity['technical'] ?? false),
            ];
        }

        return $rows;
    }

    public function verifiedEmailsOf(array $identityIds): array
    {
        $out = [];
        foreach ($this->emails as $e) {
            if ($e['verified'] && in_array($e['identity_id'], $identityIds, true)) {
                $out[$e['identity_id']][] = strtolower($e['email']);
            }
        }

        return $out;
    }

    public function setLegacyUserStatus(string $tenantHost, int $legacyUserId, string $status): int
    {
        $changed = 0;
        foreach ($this->links as &$link) {
            if ($link['tenant_host'] !== $tenantHost || $link['legacy_user_id'] !== $legacyUserId) {
                continue;
            }
            $key = $tenantHost . '#' . $legacyUserId . '#' . $link['identity_id'];
            if ($status === 'revoked' && $link['status'] !== 'revoked') {
                $this->revokedFrom[$key] = $link['status'];
                $link['status'] = 'revoked';
                ++$changed;
            } elseif ($status === 'active' && $link['status'] === 'revoked') {
                $link['status'] = $this->revokedFrom[$key] ?? 'review';
                unset($this->revokedFrom[$key]);
                ++$changed;
            }
        }

        return $changed;
    }

    public function updateLegacyUserProfile(string $tenantHost, int $legacyUserId, ?int $peopleId, ?string $role): int
    {
        $changed = 0;
        foreach ($this->links as &$link) {
            if ($link['tenant_host'] === $tenantHost && $link['legacy_user_id'] === $legacyUserId && ($peopleId !== null || $role !== null)) {
                $link['people_id'] = $peopleId ?? $link['people_id'];
                $link['role'] = $role ?? $link['role'];
                ++$changed;
            }
        }

        return $changed;
    }

    public function companiesOf(string $tenantHost, int $legacyUserId): array
    {
        return $this->companies[$tenantHost . '#' . $legacyUserId] ?? [];
    }
}
