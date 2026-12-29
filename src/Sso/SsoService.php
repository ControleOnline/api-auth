<?php

namespace App\Sso;

/** Login and tenant selection use cases (api-auth#5). Fail-closed on every doubt. */
class SsoService
{
    private const TICKET_TENANT = '_select';
    /** Address that never exists: keeps the Supabase round trip when the identity is unknown (same timing). */
    private const TIMING_DECOY = 'decoy@usuarios.controleonline.com';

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
            $key = ['type' => 'email', 'value' => $identity['email'] ?? null ? strtolower((string) $identity['email']) : self::TIMING_DECOY];
        } else {
            $identity = $this->repository->findIdentity($key['type'], $key['value']);
        }
        // The password is checked even when the identity is unknown or disabled, so the response time does not
        // tell whether an account exists (Security, api-auth#5). The answer is the same as a wrong password.
        $authId = $this->passwords->verify($key['type'], $key['value'], $password);
        if ($identity === null || $identity['status'] !== 'active' || $identity['email'] === null) {
            return ['status' => 'denied'];
        }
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

    private function issue(string $identityId, string $tenantHost, array $tenants, ?array $company = null): array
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

        if ($company !== null) {
            // currentCompany switch: the token carries the user/person/role of the link that reaches that company
            $role = $company['role'];
            $legacy = $company['uid'] !== null ? ['id' => $company['uid'], 'role' => $role] : $legacy;
            $people = $company['people'] ?? $people;
            $companyAccess = true;
        }

        return [
            'status' => 'ok',
            'tenant' => $tenantHost,
            'tenants' => $tenants,
            'token' => $this->tokens->issue($identityId, $tenantHost, $role, $legacy['id'] ?? null, null, $people, $companyAccess, $company['company_id'] ?? null),
        ];
    }

    /**
     * Companies of the person in EVERY tenant + the main company of the accessed domain (api-auth#5 homologation).
     * `main` comes only from the people_domain projection of `$accessedDomain` (branding/theme/config): it is
     * public resolution, gives no access and never changes with the selected company.
     * @return array{status:string,current?:array,main?:?array,companies?:list<array>}
     */
    public function companies(string $bearer, ?string $accessedDomain = null): array
    {
        $identityId = $this->identityFromToken($bearer, $claims);
        if ($identityId === null) {
            return ['status' => 'denied'];
        }
        $main = $accessedDomain !== null && DomainProjection::host($accessedDomain) !== null ? $this->repository->findDomain($accessedDomain) : null;

        return [
            'status' => 'ok',
            'current' => ['tenant' => $claims['tenant'], 'company' => isset($claims['company']) ? (int) $claims['company'] : null],
            'main' => $main === null ? null : [
                'domain' => $main['domain'],
                'tenant' => $main['tenant_host'],
                'company_id' => $main['people_id'],
                'name' => $main['company_name'],
                'domain_type' => $main['domain_type'],
                'app_type' => $main['app_type'],
                'api_domain' => $main['api_domain'],
                'theme' => $main['theme'],
            ],
            'companies' => CompanyDirectory::group($this->repository->companiesFor($identityId)),
        ];
    }

    /**
     * Switches currentCompany, possibly to ANOTHER tenant: the company must be in the live list of the person
     * (active tenant link + active operable company link), otherwise denied. Returns a token of the company's
     * tenant plus its domains/API, so the front changes tenant, token and API together, not only a local id.
     * Also the way to validate a persisted `session.mycompany`: a stale or foreign id is denied.
     * @return array{status:string,token?:string,tenant?:string,company?:array}
     */
    public function switchCompany(string $bearer, string $tenantHost, int $companyId): array
    {
        $identityId = $this->identityFromToken($bearer, $claims);
        if ($identityId === null || $companyId <= 0) {
            return ['status' => 'denied'];
        }
        $company = CompanyDirectory::find(CompanyDirectory::group($this->repository->companiesFor($identityId)), $tenantHost, $companyId);
        if ($company === null) {
            return ['status' => 'denied'];
        }
        $selection = TenantSelection::resolve($this->repository->links($identityId), $company['tenant']);
        if ($selection['mode'] !== TenantSelection::DIRECT) {
            return ['status' => 'denied'];
        }
        $this->repository->audit('sso:switch', 'company.switch', $identityId, $company['tenant'], ['company' => $companyId, 'from' => $claims['tenant']]);
        $issued = $this->issue($identityId, $company['tenant'], $selection['tenants'], $company);
        unset($issued['tenants']);
        $issued['company'] = $company;

        return $issued;
    }

    /**
     * Control plane (Multitenancy) pushes the people_domain of one tenant; Auth only stores the copy.
     * @return array{status:string,domains?:int}
     */
    public function syncDomains(array $in): array
    {
        $host = DomainProjection::host($in['tenant_host'] ?? null);
        $domains = DomainProjection::normalize($in['domains'] ?? null);
        if ($host === null || $domains === null) {
            return ['status' => 'invalid'];
        }
        $this->repository->replaceDomains($host, $domains);
        $this->repository->audit('sso:domains', 'domains.sync', null, $host, ['domains' => count($domains)]);

        return ['status' => 'ok', 'domains' => count($domains)];
    }

    /** Central identity of a valid session token whose identity is still active; null = denied. */
    private function identityFromToken(string $bearer, ?array &$claims = null): ?string
    {
        try {
            $claims = $this->tokens->verifyAnyTenant($bearer);
        } catch (\DomainException) {
            return null;
        }
        if ($claims['tenant'] === self::TICKET_TENANT) {
            return null;
        }
        $identity = $this->repository->findIdentityById((string) $claims['sub']);

        return $identity !== null && $identity['status'] === 'active' ? $identity['id'] : null;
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
        $companies = array_key_exists('companies', $in) ? self::operableCompanies($in['companies']) : null;
        $existing = $this->repository->findLinkByLegacyUser($host, $legacyUserId);
        if ($existing !== null) {
            $result = ['status' => 'exists', 'identity_id' => $existing['identity_id']]; // idempotent
            if ($companies !== null) {
                // the tenant re-reports the companies of its user when people links change
                $this->repository->replaceCompanyLinks($host, $legacyUserId, $companies);
                $result['companies'] = count($companies);
            }

            return $result;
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
        if ($companies !== null) {
            $this->repository->replaceCompanyLinks($host, $legacyUserId, $companies);
        }
        $this->repository->audit('sso:register', $created ? 'identity.create' : 'identity.link', $identityId, $host, ['legacy_user_id' => $legacyUserId, 'technical_email' => $technical, 'link_status' => $linkStatus]);

        $result = [
            'status' => $created ? 'created' : 'linked',
            'identity_id' => $identityId,
            'technical_email' => $technical,
            'link_status' => $linkStatus,
            'invited' => $created && !$technical,
        ];
        if ($companies !== null) {
            $result['companies'] = count($companies);
        }

        return $result;
    }

    /**
     * `companies: [{people_id, role}]` reported by the tenant. Only operable roles become a company link:
     * a customer/provider of the commercial chain is never an operable company (api-auth#5).
     * @return list<array{people_id:int,role:string}>
     */
    private static function operableCompanies(mixed $companies): array
    {
        $out = [];
        foreach (is_array($companies) ? $companies : [] as $company) {
            $id = is_array($company) ? filter_var($company['people_id'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]) : false;
            $role = is_array($company) ? strtolower(trim((string) ($company['role'] ?? ''))) : '';
            if ($id !== false && OperableRole::isOperable($role) && !isset($out[$id])) {
                $out[$id] = ['people_id' => $id, 'role' => $role];
            }
        }

        return array_values($out);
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
