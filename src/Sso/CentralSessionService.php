<?php

namespace App\Sso;

/**
 * Central session of the single login (app-community#2331, SSO 3/5).
 *
 * - A successful login/select also starts a session: an opaque refresh token (30 days absolute, 14 days idle),
 *   rotated on every use. Reusing an already rotated token revokes the whole family (stolen-token signal).
 * - sso.controleonline.com hands the session to an app with a one-time code bound to the return URL
 *   (`handoff` → app `exchange`). The session token never travels in a URL.
 * - Return URLs are allowlisted: https host present in the people_domain projection, or listed in
 *   SSO_RETURN_HOSTS (local/dev hosts). Anything else is refused (fail-closed).
 * - Logout: `local` ends only this family (this app); `all` ends every session of the person.
 * Every refresh/exchange re-reads the live links through SsoService::grant, so a revoked link stops the session.
 */
class CentralSessionService
{
    public const IDLE_SECONDS = 1209600;      // 14 days
    public const ABSOLUTE_SECONDS = 2592000;  // 30 days
    public const HANDOFF_SECONDS = 60;
    public const SSO_CLIENT = 'sso';

    /** @var list<string> */
    private array $extraReturnHosts;

    /** @param string $returnHosts comma-separated extra return hosts (SSO_RETURN_HOSTS), e.g. "localhost,dev.controleonline.com" */
    public function __construct(
        private SsoRepository $repository,
        private SsoService $sso,
        private CentralToken $tokens,
        string $returnHosts = '',
    ) {
        $this->extraReturnHosts = array_values(array_filter(array_map(
            static fn (string $h): string => strtolower(trim($h)),
            explode(',', $returnHosts)
        )));
    }

    /** Starts a family for the session token just issued by login/select. Null when the token is not valid. */
    public function startForToken(string $sessionToken, string $client = self::SSO_CLIENT): ?string
    {
        try {
            $claims = $this->tokens->verifyAnyTenant($sessionToken);
        } catch (\DomainException) {
            return null;
        }

        return $this->start((string) $claims['sub'], (string) $claims['tenant'], isset($claims['company']) ? (int) $claims['company'] : null, $client);
    }

    /** @return array{status:string,token?:string,refresh_token?:string,tenant?:string,company?:array} */
    public function refresh(string $refreshToken, ?string $tenantHost = null, ?int $companyId = null): array
    {
        $session = $this->liveSession($refreshToken);
        if ($session === null) {
            return ['status' => 'denied'];
        }
        // Grant first (a denied tenant/company does not burn the session), then consume atomically.
        $target = $this->target($session, $tenantHost, $companyId);
        $issued = $target === null ? ['status' => 'denied'] : $this->sso->grant((string) $session['identity_id'], $target['tenant'], $target['company']);
        if ($issued['status'] !== 'ok') {
            return ['status' => 'denied'];
        }
        if (!$this->repository->markSessionUsed((int) $session['id'])) {
            $this->repository->revokeSessionFamily((string) $session['family']); // concurrent reuse

            return ['status' => 'denied'];
        }
        $issued['refresh_token'] = $this->start(
            (string) $session['identity_id'],
            $issued['tenant'],
            $issued['company']['company_id'] ?? null,
            (string) $session['client'],
            (string) $session['family'],
            (string) $session['family_expires_at']
        );

        return $issued;
    }

    /** sso.controleonline.com asks for a one-time code to send the person back to an allowlisted app. */
    public function handoff(string $refreshToken, string $redirectUri, ?string $tenantHost = null, ?int $companyId = null): array
    {
        $session = $this->liveSession($refreshToken);
        if ($session === null || $session['client'] !== self::SSO_CLIENT || !$this->isAllowedReturn($redirectUri)) {
            return ['status' => 'denied'];
        }
        $target = $this->target($session, $tenantHost, $companyId);
        $issued = $target === null ? ['status' => 'denied'] : $this->sso->grant((string) $session['identity_id'], $target['tenant'], $target['company']);
        if ($issued['status'] !== 'ok') {
            return ['status' => 'denied'];
        }
        $code = self::randomToken();
        $this->repository->createHandoff([
            'code_hash' => self::hash($code),
            'identity_id' => (string) $session['identity_id'],
            'redirect_uri' => $redirectUri,
            'tenant_host' => $issued['tenant'],
            'company_id' => $issued['company']['company_id'] ?? null,
            'expires_at' => self::at(self::HANDOFF_SECONDS),
        ]);

        return ['status' => 'ok', 'code' => $code, 'expires_in' => self::HANDOFF_SECONDS];
    }

    /** The app trades the code (once, same redirect_uri) for its own session: token + refresh token. */
    public function exchange(string $code, string $redirectUri): array
    {
        $row = $code === '' ? null : $this->repository->consumeHandoff(self::hash($code));
        if ($row === null || !hash_equals((string) $row['redirect_uri'], $redirectUri)) {
            return ['status' => 'denied'];
        }
        $issued = $this->sso->grant((string) $row['identity_id'], (string) $row['tenant_host'], $row['company_id']);
        if ($issued['status'] !== 'ok') {
            return ['status' => 'denied'];
        }
        $issued['refresh_token'] = $this->start((string) $row['identity_id'], $issued['tenant'], $row['company_id'], (string) parse_url($redirectUri, PHP_URL_HOST));
        $this->repository->audit('sso:exchange', 'session.handoff', (string) $row['identity_id'], $issued['tenant'], ['client' => parse_url($redirectUri, PHP_URL_HOST)]);

        return $issued;
    }

    /** Always `ok` (no oracle). `all` = central logout of every app; otherwise only this session family. */
    public function logout(string $refreshToken, bool $everywhere): array
    {
        $session = $refreshToken === '' ? null : $this->repository->findSession(self::hash($refreshToken));
        if ($session !== null) {
            $everywhere
                ? $this->repository->revokeIdentitySessions((string) $session['identity_id'])
                : $this->repository->revokeSessionFamily((string) $session['family']);
            $this->repository->audit('sso:logout', $everywhere ? 'session.logout_all' : 'session.logout', (string) $session['identity_id'], $session['tenant_host'], ['client' => $session['client']]);
        }

        return ['status' => 'ok'];
    }

    /** Return URL check, also answered to the SSO front before the login ("Retorno bloqueado"). */
    public function isAllowedReturn(string $redirectUri): bool
    {
        $parts = parse_url($redirectUri);
        $host = strtolower((string) ($parts['host'] ?? ''));
        if ($host === '' || isset($parts['user']) || isset($parts['pass']) || isset($parts['fragment'])) {
            return false;
        }
        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        $local = in_array($host, ['localhost', '127.0.0.1'], true);
        if ($scheme !== 'https' && !($scheme === 'http' && $local)) {
            return false;
        }

        return in_array($host, $this->extraReturnHosts, true) || (!$local && $this->repository->isProjectedDomain($host));
    }

    /** Unused, unrevoked, unexpired session row; a reused (rotated) token revokes its family. */
    private function liveSession(string $refreshToken): ?array
    {
        $session = $refreshToken === '' ? null : $this->repository->findSession(self::hash($refreshToken));
        if ($session === null || $session['revoked_at'] !== null || $session['expired']) {
            return null;
        }
        if ($session['used_at'] !== null) {
            $this->repository->revokeSessionFamily((string) $session['family']);
            $this->repository->audit('sso:session', 'session.reuse', (string) $session['identity_id'], $session['tenant_host'], ['client' => $session['client']]);

            return null;
        }

        return $session;
    }

    /** @return array{tenant:string,company:?int}|null */
    private function target(array $session, ?string $tenantHost, ?int $companyId): ?array
    {
        $tenant = $tenantHost !== null && $tenantHost !== '' ? $tenantHost : (string) ($session['tenant_host'] ?? '');
        if ($tenant === '') {
            return null;
        }
        // keep the current company only while the tenant does not change
        $company = $companyId ?? ($tenantHost === null || strtolower($tenantHost) === $session['tenant_host'] ? $session['company_id'] : null);

        return ['tenant' => $tenant, 'company' => $company];
    }

    private function start(string $identityId, string $tenantHost, ?int $companyId, string $client, ?string $family = null, ?string $familyExpiresAt = null): string
    {
        $token = self::randomToken();
        $familyExpiresAt ??= self::at(self::ABSOLUTE_SECONDS);
        $idle = self::at(self::IDLE_SECONDS);
        $this->repository->createSession([
            'identity_id' => $identityId,
            'family' => $family ?? self::uuid(),
            'token_hash' => self::hash($token),
            'tenant_host' => strtolower($tenantHost),
            'company_id' => $companyId,
            'client' => $client,
            'expires_at' => strtotime($idle) < strtotime($familyExpiresAt) ? $idle : $familyExpiresAt,
            'family_expires_at' => $familyExpiresAt,
        ]);

        return $token;
    }

    public static function hash(string $token): string
    {
        return hash('sha256', $token);
    }

    private static function randomToken(): string
    {
        return rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
    }

    private static function at(int $seconds): string
    {
        return gmdate('Y-m-d\TH:i:s\Z', time() + $seconds);
    }

    private static function uuid(): string
    {
        $b = random_bytes(16);
        $b[6] = chr((ord($b[6]) & 0x0f) | 0x40);
        $b[8] = chr((ord($b[8]) & 0x3f) | 0x80);

        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($b), 4));
    }
}
