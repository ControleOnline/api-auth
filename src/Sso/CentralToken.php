<?php

namespace App\Sso;

/**
 * Central session token (HS256 JWT) issued by auth.controleonline.com after tenant selection.
 * Claims: iss, sub (central identity id), tenant (app host), role, uid (legacy users.id in that
 * tenant, optional), iat, exp, jti. APIs validate signature + exp + tenant == the request tenant.
 * Contract: docs/technical/sso-model-and-token.md
 */
final class CentralToken
{
    public const ISSUER = 'auth.controleonline.com';

    public function __construct(private string $secret, private int $ttlSeconds = 900)
    {
        if (strlen($secret) < 32) {
            throw new \InvalidArgumentException('SSO token secret must have at least 32 bytes.');
        }
    }

    public function issue(string $identityId, string $tenantHost, string $role, ?int $legacyUserId = null, ?int $now = null, ?int $peopleId = null, bool $companyAccess = false, ?int $companyId = null): string
    {
        $now ??= time();
        $claims = [
            'iss' => self::ISSUER,
            'sub' => $identityId,
            'tenant' => strtolower($tenantHost),
            'role' => strtolower($role),
            'iat' => $now,
            'exp' => $now + $this->ttlSeconds,
            'jti' => bin2hex(random_bytes(8)),
        ];
        if ($legacyUserId !== null) {
            $claims['uid'] = $legacyUserId;
        }
        if ($peopleId !== null) {
            $claims['people'] = $peopleId; // the natural person of the user in that tenant
        }
        $claims['company_access'] = $companyAccess; // false: logs in to the tenant, reaches no company
        if ($companyId !== null) {
            $claims['company'] = $companyId; // currentCompany chosen through /sso/switch (validated against the links)
        }
        $head = self::b64(json_encode(['alg' => 'HS256', 'typ' => 'JWT'], JSON_THROW_ON_ERROR));
        $body = self::b64(json_encode($claims, JSON_THROW_ON_ERROR));

        return $head . '.' . $body . '.' . self::b64(hash_hmac('sha256', $head . '.' . $body, $this->secret, true));
    }

    /**
     * @return array<string,mixed> claims
     * @throws \DomainException on bad signature, expiry, issuer or tenant mismatch (fail-closed)
     */
    public function verify(string $token, string $expectedTenantHost, ?int $now = null): array
    {
        $claims = $this->verifyAnyTenant($token, $now);
        if (($claims['tenant'] ?? '') !== strtolower($expectedTenantHost)) {
            throw new \DomainException('token is not valid for this tenant');
        }

        return $claims;
    }

    /**
     * Signature + issuer + expiry, for ANY tenant. Only auth.controleonline.com itself uses this (listing the
     * companies of every tenant and switching tenant); tenant APIs must use verify() with their own host.
     * @return array<string,mixed> claims
     * @throws \DomainException
     */
    public function verifyAnyTenant(string $token, ?int $now = null): array
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            throw new \DomainException('malformed token');
        }
        [$head, $body, $sig] = $parts;
        $header = json_decode((string) self::unb64($head), true);
        if (!is_array($header) || ($header['alg'] ?? '') !== 'HS256') {
            throw new \DomainException('unsupported algorithm');
        }
        $expected = self::b64(hash_hmac('sha256', $head . '.' . $body, $this->secret, true));
        if (!hash_equals($expected, $sig)) {
            throw new \DomainException('bad signature');
        }
        $claims = json_decode((string) self::unb64($body), true);
        if (!is_array($claims) || ($claims['iss'] ?? '') !== self::ISSUER) {
            throw new \DomainException('bad issuer');
        }
        if (($claims['exp'] ?? 0) <= ($now ?? time())) {
            throw new \DomainException('token expired');
        }
        if (!is_string($claims['sub'] ?? null) || $claims['sub'] === '' || !is_string($claims['tenant'] ?? null)) {
            throw new \DomainException('missing subject');
        }

        return $claims;
    }

    private static function b64(string $raw): string
    {
        return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    }

    private static function unb64(string $text): string|false
    {
        return base64_decode(strtr($text, '-_', '+/'), true);
    }
}
