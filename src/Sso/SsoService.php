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
    ) {}

    /**
     * @return array{status:string,tenants?:list<array>,token?:string,ticket?:string,tenant?:string}
     */
    public function login(string $loginKey, string $password): array
    {
        $key = LoginKey::normalize($loginKey);
        if ($key === null || $password === '') {
            return ['status' => 'denied'];
        }
        $identity = $this->repository->findIdentity($key['type'], $key['value']);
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
        $role = 'employee';
        foreach ($tenants as $tenant) {
            if ($tenant['tenant_host'] === $tenantHost) {
                $role = $tenant['role'];
            }
        }
        $legacy = null;
        foreach ($this->repository->links($identityId) as $link) {
            if ($link['tenant_host'] === $tenantHost && $link['legacy_user_id'] !== null) {
                $legacy = (int) $link['legacy_user_id'];
            }
        }

        return [
            'status' => 'ok',
            'tenant' => $tenantHost,
            'tenants' => $tenants,
            'token' => $this->tokens->issue($identityId, $tenantHost, $role, $legacy),
        ];
    }
}
