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
    private static ?string $decoyHash = null;

    public function __construct(private LocalIdentityStore $store) {}

    public function verify(string $type, string $value, string $password): ?string
    {
        $credential = $type === 'email' ? $this->store->credentialByEmail($value) : null;
        $hash = $credential['password_hash'] ?? null;
        if ($hash === null) {
            // same hashing cost for unknown accounts, so timing does not reveal which addresses exist
            password_verify($password, self::$decoyHash ??= password_hash(random_bytes(16), PASSWORD_DEFAULT));

            return null;
        }

        return password_verify($password, $hash) ? $credential['auth_user_id'] : null;
    }
}
