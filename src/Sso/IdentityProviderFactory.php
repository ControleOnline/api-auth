<?php

namespace App\Sso;

use Psr\Log\LoggerInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * Chooses who holds the passwords (api-auth#18): `supabase` (Supabase Auth, staging and production, the default)
 * or `local` (hashed credentials in api-auth's own database; ONLY for dev, which has no Supabase by the owner's
 * order of 2027-01-02). The consumers keep depending on the Supabase* types; this factory builds those services.
 *
 * Fail-closed: `local` is refused unless the host opted in with SSO_ALLOW_LOCAL_IDENTITY=1 AND no Supabase
 * credential is configured. A production or staging .env.local always carries Supabase keys, so copying
 * SSO_IDENTITY_PROVIDER=local there stops the kernel instead of silently moving the logins off Supabase.
 */
final class IdentityProviderFactory
{
    public const SUPABASE = 'supabase';
    public const LOCAL = 'local';

    public function __construct(
        private HttpClientInterface $http,
        private LocalIdentityStore $localStore,
        private LoggerInterface $logger,
        private string $provider,
        private string $allowLocal,
        private string $supabaseUrl,
        private string $anonKey,
        private string $serviceKey,
    ) {
        self::assertAllowed($provider, $allowLocal, $supabaseUrl, $anonKey, $serviceKey);
    }

    /** Throws when the configured provider is unknown, or `local` outside an opted-in dev host. */
    public static function assertAllowed(string $provider, string $allowLocal, string $supabaseUrl, string $anonKey, string $serviceKey): void
    {
        $provider = $provider === '' ? self::SUPABASE : $provider;
        if (!in_array($provider, [self::SUPABASE, self::LOCAL], true)) {
            throw new \LogicException('SSO_IDENTITY_PROVIDER must be "supabase" or "local".');
        }
        if ($provider !== self::LOCAL) {
            return;
        }
        if ($allowLocal !== '1') {
            throw new \LogicException('SSO_IDENTITY_PROVIDER=local is only allowed on a dev host with SSO_ALLOW_LOCAL_IDENTITY=1.');
        }
        if ($supabaseUrl !== '' || $anonKey !== '' || $serviceKey !== '') {
            throw new \LogicException('SSO_IDENTITY_PROVIDER=local refuses to run next to Supabase credentials (not a dev host).');
        }
    }

    public function isLocal(): bool
    {
        return $this->provider === self::LOCAL;
    }

    public function passwords(): SupabasePasswordClient
    {
        return $this->isLocal()
            ? new LocalPasswordClient($this->localStore)
            : new SupabasePasswordClient($this->http, $this->supabaseUrl, $this->anonKey);
    }

    public function otp(): SupabaseEmailOtpClient
    {
        return $this->isLocal()
            ? new LocalEmailOtpClient($this->localStore, $this->logger)
            : new SupabaseEmailOtpClient($this->http, $this->supabaseUrl, $this->anonKey);
    }

    public function admin(): SupabaseAdminClient
    {
        return $this->isLocal()
            ? new LocalAdminClient($this->localStore, $this->logger)
            : new SupabaseAdminClient($this->http, $this->supabaseUrl, $this->serviceKey);
    }
}
