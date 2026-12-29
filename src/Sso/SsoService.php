<?php

namespace App\Sso;

/** Login and tenant selection use cases (api-auth#5). Fail-closed on every doubt. */
class SsoService
{
    private const TICKET_TENANT = '_select';

    public function __construct(
        private SsoRepository $repository,
        private SupabasePasswordClient $passwords,
        private CentralToken $tokens,
        private CentralToken $tickets,
        private ?SupabaseAdminClient $admin = null,
    ) {}

    /**
     * @return array{status:string,tenants?:list<array>,token?:string,ticket?:string,tenant?:string}
     */
    public function login(string $loginKey, string $password, ?string $tenantHost = null): array
    {
        $key = LoginKey::normalize($loginKey);
        if ($password === '') {
            return ['status' => 'denied'];
        }
        if ($key === null) {
            // A legacy login that is not an e-mail (its identity holds a technical e-mail) resolves only inside a tenant.
            $identity = $tenantHost ? $this->repository->findIdentityByLegacyLogin($tenantHost, trim($loginKey)) : null;
            if ($identity === null || $identity['email'] === null) {
                return ['status' => 'denied'];
            }
            $key = ['type' => 'email', 'value' => strtolower((string) $identity['email'])];
        } else {
            $identity = $this->repository->findIdentity($key['type'], $key['value']);
        }
        if ($identity === null || $identity['status'] !== 'active') {
            return ['status' => 'denied']; // same answer as wrong password: no account enumeration
        }
        $authId = $this->passwords->verify($key['type'], $key['value'], $password);
        if ($authId === null || ($identity['auth_user_id'] !== null && $identity['auth_user_id'] !== $authId)) {
            return ['status' => 'denied'];
        }
        $selection = TenantSelection::resolve($this->repository->links($identity['id']));
        if ($selection['mode'] === TenantSelection::DENIED) {
            return ['status' => 'denied'];
        }
        if ($selection['mode'] === TenantSelection::DIRECT) {
            return $this->issue($identity['id'], $selection['selected'], $selection['tenants']);
        }

        return [
            'status' => 'choose',
            'tenants' => $selection['tenants'],
            'ticket' => $this->tickets->issue($identity['id'], self::TICKET_TENANT, 'ticket'),
        ];
    }

    /** @return array{status:string,token?:string,tenant?:string,tenants?:list<array>} */
    public function select(string $ticket, string $tenantHost): array
    {
        try {
            $claims = $this->tickets->verify($ticket, self::TICKET_TENANT);
        } catch (\DomainException) {
            return ['status' => 'denied'];
        }
        $identityId = (string) $claims['sub'];
        $selection = TenantSelection::resolve($this->repository->links($identityId), $tenantHost);
        if ($selection['mode'] !== TenantSelection::DIRECT) {
            return ['status' => 'denied'];
        }

        return $this->issue($identityId, $selection['selected'], $selection['tenants']);
    }

    private function issue(string $identityId, string $tenantHost, array $tenants): array
    {
        $role = OperableRole::PLAIN_USER;
        $companyAccess = false;
        foreach ($tenants as $tenant) {
            if ($tenant['tenant_host'] === $tenantHost) {
                $role = $tenant['role'];
                $companyAccess = (bool) ($tenant['company_access'] ?? false);
            }
        }
        // Several users of the same e-mail in one tenant: the active one with the selected role, then the lowest id.
        $legacy = null;
        $people = null;
        foreach ($this->repository->links($identityId) as $link) {
            if ($link['tenant_host'] !== $tenantHost || $link['legacy_user_id'] === null || ($link['status'] ?? '') !== 'active') {
                continue;
            }
            if ($legacy === null || (($link['role'] ?? '') === $role && $legacy['role'] !== $role)) {
                $legacy = ['id' => (int) $link['legacy_user_id'], 'role' => (string) ($link['role'] ?? '')];
                $people = isset($link['people_id']) ? (int) $link['people_id'] : null;
            }
        }

        return [
            'status' => 'ok',
            'tenant' => $tenantHost,
            'tenants' => $tenants,
            'token' => $this->tokens->issue($identityId, $tenantHost, $role, $legacy['id'] ?? null, null, $people, $companyAccess),
        ];
    }

    /**
     * Registration from a tenant API (server to server): a user is created for a natural person of a tenant.
     * One e-mail = one central identity: when the e-mail already exists the identity is LINKED to the new
     * tenant/person, never duplicated. A login that is not an e-mail gets a technical e-mail.
     *
     * The tenant never proved it owns the e-mail it reports, so (api-auth#5, Security rejection):
     *  - a NEW real e-mail is created by invite: no tenant password, not confirmed until the mailbox owner
     *    accepts the invite and defines the password;
     *  - a link to an EXISTING identity enters as `review` (never selected) unless the identity is a
     *    technical e-mail already linked to this same tenant. Otherwise a tenant user with the victim's
     *    e-mail would join the victim's identity (or the victim would get links she never asked for).
     *
     * @param array{tenant_host?:mixed,tenant_id?:mixed,login?:mixed,email?:mixed,legacy_user_id?:mixed,people_id?:mixed,roles?:mixed,password?:mixed} $in
     * @return array{status:string,identity_id?:string,technical_email?:bool,link_status?:string,invited?:bool}
     */
    public function register(array $in): array
    {
        $host = strtolower(trim((string) ($in['tenant_host'] ?? '')));
        $legacyUserId = (int) ($in['legacy_user_id'] ?? 0);
        $login = trim((string) ($in['login'] ?? ''));
        if ($host === '' || $legacyUserId <= 0 || ($login === '' && empty($in['email']))) {
            return ['status' => 'invalid'];
        }
        $existing = $this->repository->findLinkByLegacyUser($host, $legacyUserId);
        if ($existing !== null) {
            return ['status' => 'exists', 'identity_id' => $existing['identity_id']]; // idempotent
        }
        // The tenant id already stored for this host wins over the body, so a tenant cannot forge another
        // tenant's technical e-mail (`<login>.<tenantId>@...`) by sending its tenant_id.
        $tenantId = $this->repository->tenantIdFor($host) ?? ((string) ($in['tenant_id'] ?? '') ?: str_replace('.', '-', $host));
        $email = EmailRule::normalize($login) ?? EmailRule::normalize((string) ($in['email'] ?? ''));
        $technical = $email === null;
        if ($technical) {
            $email = EmailRule::technical($login !== '' ? $login : (string) $in['email'], $tenantId);
        }
        $identity = $this->repository->findIdentity('email', $email);
        $created = false;
        if ($identity === null) {
            if ($this->admin === null) {
                throw new \RuntimeException('Supabase admin client is not configured.');
            }
            $metadata = ['tenant' => $host];
            if ($technical) {
                $password = isset($in['password']) && is_string($in['password']) ? $in['password'] : null;
                $authId = $this->admin->createTechnicalUser($email, $password, $metadata);
            } else {
                $authId = $this->admin->inviteUser($email, $metadata); // a tenant password is ignored on purpose
            }
            $identityId = $this->repository->createIdentity($email, $authId, $technical);
            $created = true;
            $linkStatus = 'active';
        } else {
            $identityId = $identity['id'];
            $linkStatus = $technical && $this->linkedToHost($identityId, $host) ? 'active' : 'review';
        }
        $roles = is_array($in['roles'] ?? null) ? $in['roles'] : [];
        $this->repository->upsertLink(
            $identityId,
            $host,
            $tenantId,
            $legacyUserId,
            isset($in['people_id']) ? (int) $in['people_id'] : null,
            $technical ? $login : null,
            OperableRole::pick($roles),
            $linkStatus
        );
        $this->repository->audit('sso:register', $created ? 'identity.create' : 'identity.link', $identityId, $host, ['legacy_user_id' => $legacyUserId, 'technical_email' => $technical, 'link_status' => $linkStatus]);

        return [
            'status' => $created ? 'created' : 'linked',
            'identity_id' => $identityId,
            'technical_email' => $technical,
            'link_status' => $linkStatus,
            'invited' => $created && !$technical,
        ];
    }

    private function linkedToHost(string $identityId, string $host): bool
    {
        foreach ($this->repository->links($identityId) as $link) {
            if (($link['tenant_host'] ?? '') === $host && ($link['status'] ?? '') === 'active') {
                return true;
            }
        }

        return false;
    }
}
