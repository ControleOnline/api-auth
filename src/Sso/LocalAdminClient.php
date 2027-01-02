<?php

namespace App\Sso;

use Psr\Log\LoggerInterface;

/**
 * User admin of the LOCAL identity provider (api-auth#18, dev only; selected by IdentityProviderFactory).
 * Mirrors SupabaseAdminClient: an invited real e-mail gets an account WITHOUT password (it is defined later by
 * the recovery flow, which proves possession of the address through the local OTP); only technical e-mails
 * can be created with the tenant password. Extends the Supabase client only to keep the consumers' type.
 */
class LocalAdminClient extends SupabaseAdminClient
{
    public function __construct(private LocalIdentityStore $store, private LoggerInterface $logger) {}

    public function inviteUser(string $email, array $metadata = []): string
    {
        $existing = $this->store->credentialByEmail($email);
        if ($existing !== null) {
            return $existing['auth_user_id'];
        }
        $id = $this->store->createCredential($email, null);
        $this->logger->notice('[sso local identity, dev only] invited {email} without password; define it with /sso/recover', ['email' => strtolower(trim($email))]);

        return $id;
    }

    public function createTechnicalUser(string $email, ?string $password, array $metadata = []): string
    {
        if (!str_ends_with($email, '@' . EmailRule::TECHNICAL_DOMAIN)) {
            throw new \InvalidArgumentException('Only technical e-mails can be created with a tenant password.');
        }
        if ($this->store->credentialByEmail($email) !== null) {
            throw new \RuntimeException('The local identity provider already has this user.');
        }

        return $this->store->createCredential($email, $password !== null && $password !== '' ? password_hash($password, PASSWORD_DEFAULT) : null);
    }

    public function updatePassword(string $authUserId, string $password): void
    {
        if (!preg_match('/^[0-9a-f-]{36}$/i', $authUserId)) {
            throw new \InvalidArgumentException('Invalid auth user id.');
        }
        if (!$this->store->setPasswordHash(strtolower($authUserId), password_hash($password, PASSWORD_DEFAULT))) {
            throw new \RuntimeException('Unknown local auth user.');
        }
    }
}
