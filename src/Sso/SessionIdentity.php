<?php

namespace App\Sso;

/** Central identity behind a session token (never a selection ticket), only while the identity is active. */
final class SessionIdentity
{
    public const TICKET_TENANT = '_select';

    /** @return ?string identity id; null = denied */
    public static function resolve(CentralToken $tokens, SsoRepository $repository, string $bearer, ?array &$claims = null): ?string
    {
        try {
            $claims = $tokens->verifyAnyTenant($bearer);
        } catch (\DomainException) {
            return null;
        }
        if ($claims['tenant'] === self::TICKET_TENANT) {
            return null;
        }
        $identity = $repository->findIdentityById((string) $claims['sub']);

        return $identity !== null && $identity['status'] === 'active' ? $identity['id'] : null;
    }

    /**
     * Checks a password typed with `$email` (any verified address of the person) against the Supabase account
     * that holds the credential of that address. Returns the identity on success, null otherwise.
     * The Supabase round trip happens even for unknown addresses, so timing does not reveal accounts.
     */
    public static function checkPassword(SsoRepository $repository, SupabasePasswordClient $passwords, string $email, string $password, string $decoy): ?array
    {
        $identity = $repository->findIdentity('email', $email);
        $credentialEmail = $identity === null ? $decoy : (string) ($identity['credential_email'] ?? $identity['email'] ?? $decoy);
        $authId = $password === '' ? null : $passwords->verify('email', strtolower($credentialEmail), $password);
        if ($identity === null || $identity['status'] !== 'active' || $identity['email'] === null || $authId === null) {
            return null;
        }
        $expected = $identity['credential_auth_user_id'] ?? $identity['auth_user_id'];

        return $expected === null || $expected === $authId ? $identity : null;
    }
}
