<?php

namespace App\Tests\Sso;

use App\Sso\SsoRepository;

/** Minimal in-memory central model, enough to replay the takeover attack and the 3 e-mails proof end to end. */
final class InMemorySsoRepository extends SsoRepository
{
    use InMemoryIdentityEmails;
    use InMemoryTenantLinkSync;
    use InMemoryCentralSessions;

    private array $identities = [];
    private array $links = [];

    public function __construct() {}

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
        $this->identities[] = ['id' => $id, 'auth_user_id' => $authUserId, 'email' => $email, 'phone' => null, 'status' => 'active', 'technical' => $technical];
        $this->emails[] = ['identity_id' => $id, 'email' => $email, 'auth_user_id' => $authUserId, 'is_primary' => true, 'verified' => true, 'source' => 'identity'];

        return $id;
    }

    public function upsertLink(string $identityId, string $tenantHost, ?string $tenantId, int $legacyUserId, ?int $peopleId, ?string $legacyLogin, string $role, string $status = 'active', ?string $batch = null): bool
    {
        $this->links[] = ['identity_id' => $identityId, 'tenant_host' => $tenantHost, 'legacy_user_id' => $legacyUserId, 'people_id' => $peopleId, 'legacy_login' => $legacyLogin, 'role' => $role, 'status' => $status, 'is_default' => false];

        return true;
    }

    public function links(string $identityId): array
    {
        return array_values(array_filter($this->links, static fn (array $l): bool => $l['identity_id'] === $identityId));
    }

    public function findIdentityById(string $identityId): ?array
    {
        foreach ($this->identities as $identity) {
            if ($identity['id'] === $identityId) {
                return $identity;
            }
        }

        return null;
    }

    public function disableIdentity(string $identityId): void
    {
        foreach ($this->identities as &$identity) {
            if ($identity['id'] === $identityId) {
                $identity['status'] = 'disabled';
            }
        }
    }

    public function setLinkStatus(string $tenantHost, int $legacyUserId, string $status): void
    {
        foreach ($this->links as &$link) {
            if ($link['tenant_host'] === $tenantHost && $link['legacy_user_id'] === $legacyUserId) {
                $link['status'] = $status;
            }
        }
    }

    /** @var array<string,list<array{people_id:int,role:string}>> "host#legacyUser" => companies */
    private array $companies = [];
    /** @var array<string,array> domain => projection row */
    private array $domains = [];
    /** @var array<string,int> */
    public array $hits = [];

    public function replaceCompanyLinks(string $tenantHost, int $legacyUserId, array $companies): void
    {
        $this->companies[$tenantHost . '#' . $legacyUserId] = $companies;
    }

    public function companiesFor(string $identityId): array
    {
        $rows = [];
        foreach ($this->links($identityId) as $link) {
            if ($link['status'] !== 'active') {
                continue;
            }
            foreach ($this->companies[$link['tenant_host'] . '#' . $link['legacy_user_id']] ?? [] as $company) {
                $base = ['tenant_host' => $link['tenant_host'], 'legacy_user_id' => $link['legacy_user_id'], 'person_id' => $link['people_id'],
                    'company_people_id' => $company['people_id'], 'role' => $company['role'],
                    'domain' => null, 'domain_type' => null, 'app_type' => null, 'api_domain' => null, 'company_name' => null];
                $matched = false;
                foreach ($this->domains as $d) {
                    if ($d['tenant_host'] === $link['tenant_host'] && $d['people_id'] === $company['people_id']) {
                        $rows[] = array_merge($base, array_intersect_key($d, array_flip(['domain', 'domain_type', 'app_type', 'api_domain', 'company_name'])));
                        $matched = true;
                    }
                }
                if (!$matched) {
                    $rows[] = $base;
                }
            }
        }

        return $rows;
    }

    public function findDomain(string $domain): ?array
    {
        return $this->domains[strtolower(trim($domain))] ?? null;
    }

    public function replaceDomains(string $tenantHost, array $domains): void
    {
        $this->domains = array_filter($this->domains, static fn (array $d): bool => $d['tenant_host'] !== $tenantHost);
        foreach ($domains as $d) {
            $this->domains[$d['domain']] = $d + ['tenant_host' => $tenantHost];
        }
    }

    public function hit(string $bucket, int $windowSeconds): int
    {
        return $this->hits[$bucket] = ($this->hits[$bucket] ?? 0) + 1;
    }

    public function purgeRateLimits(int $olderThanSeconds): void {}

    public function audit(string $actor, string $action, ?string $identityId, ?string $tenantHost, array $detail = []): void
    {
        $this->audits[] = ['actor' => $actor, 'action' => $action, 'identity_id' => $identityId, 'tenant_host' => $tenantHost, 'detail' => $detail];
    }
}
