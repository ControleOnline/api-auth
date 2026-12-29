<?php

namespace App\Tests\Sso;

use App\Sso\SsoRepository;

/** Minimal in-memory central model, enough to replay the takeover attack end to end. */
final class InMemorySsoRepository extends SsoRepository
{
    private array $identities = [];
    private array $links = [];

    public function __construct() {}

    public function findIdentity(string $type, string $value): ?array
    {
        foreach ($this->identities as $identity) {
            if ($identity['email'] === $value) {
                return $identity;
            }
        }

        return null;
    }

    public function findLinkByLegacyUser(string $tenantHost, int $legacyUserId): ?array
    {
        foreach ($this->links as $link) {
            if ($link['tenant_host'] === $tenantHost && $link['legacy_user_id'] === $legacyUserId) {
                return ['identity_id' => $link['identity_id']];
            }
        }

        return null;
    }

    public function tenantIdFor(string $tenantHost): ?string
    {
        return null;
    }

    public function createIdentity(string $email, string $authUserId, bool $technical, ?string $batch = null): string
    {
        $id = 'identity-' . (count($this->identities) + 1);
        $this->identities[] = ['id' => $id, 'auth_user_id' => $authUserId, 'email' => $email, 'phone' => null, 'status' => 'active'];

        return $id;
    }

    public function upsertLink(string $identityId, string $tenantHost, ?string $tenantId, int $legacyUserId, ?int $peopleId, ?string $legacyLogin, string $role, string $status = 'active', ?string $batch = null): bool
    {
        $this->links[] = ['identity_id' => $identityId, 'tenant_host' => $tenantHost, 'legacy_user_id' => $legacyUserId, 'people_id' => $peopleId, 'role' => $role, 'status' => $status, 'is_default' => false];

        return true;
    }

    public function links(string $identityId): array
    {
        return array_values(array_filter($this->links, static fn (array $l): bool => $l['identity_id'] === $identityId));
    }

    public function audit(string $actor, string $action, ?string $identityId, ?string $tenantHost, array $detail = []): void {}
}
