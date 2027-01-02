<?php

namespace App\Sso;

/**
 * Password check of the LOCAL identity provider (api-auth#18, dev only; selected by IdentityProviderFactory).
 * Same contract as SupabasePasswordClient: the auth user id when the password matches, null otherwise.
 * It extends the Supabase client only to keep the type every consumer already depends on; the parent
 * constructor (HTTP client, keys) is intentionally not called, no Supabase call ever happens here.
 */
class LocalPasswordClient extends SupabasePasswordClient
{
    /**
     * Precomputed bcrypt (cost 12, the PASSWORD_DEFAULT cost since PHP 8.4) of a fixed non-secret string.
     * It is never an account's hash; it only spends the same verify time as a real account. It must stay a
     * constant: hashing random_bytes() at runtime threw ValueError on a NUL byte (~6% of unknown-account
     * logins returned 500, which also revealed that the address does not exist).
     */
    public const DECOY_HASH = '$2y$12$sYrKU8iHVrbjTxqo1FQzFO8IFm38Rxq/KCtMfcz2WKvMlobCc/zd.';

    public function __construct(private LocalIdentityStore $store) {}

    public function verify(string $type, string $value, string $password): ?string
    {
        $credential = $type === 'email' ? $this->store->credentialByEmail($value) : null;
        $hash = $credential['password_hash'] ?? null;
        if ($hash === null) {
            // same hashing cost for unknown accounts, so timing does not reveal which addresses exist
            password_verify($password, self::DECOY_HASH);

            return null;
        }

        return password_verify($password, $hash) ? $credential['auth_user_id'] : null;
    }
}
