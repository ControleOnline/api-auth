<?php

namespace App\Tests\Sso;

use App\Sso\LocalIdentityStore;
use App\Sso\SqlDialect;

/** sso_local_credential + sso_local_otp in memory (api-auth#18). */
final class InMemoryLocalIdentityStore extends LocalIdentityStore
{
    /** @var array<string,array{auth_user_id:string,email:string,password_hash:?string}> by auth user id */
    public array $credentials = [];
    /** @var array<string,array{code_hash:string,expires_at:int,attempts:int}> by e-mail */
    public array $otps = [];

    public function __construct() {}

    public function credentialByEmail(string $email): ?array
    {
        foreach ($this->credentials as $credential) {
            if ($credential['email'] === strtolower(trim($email))) {
                return $credential;
            }
        }

        return null;
    }

    public function credentialById(string $authUserId): ?array
    {
        return $this->credentials[$authUserId] ?? null;
    }

    public function createCredential(string $email, ?string $passwordHash): string
    {
        $id = SqlDialect::uuid();
        $this->credentials[$id] = ['auth_user_id' => $id, 'email' => strtolower(trim($email)), 'password_hash' => $passwordHash];

        return $id;
    }

    public function setPasswordHash(string $authUserId, string $passwordHash): bool
    {
        if (!isset($this->credentials[$authUserId])) {
            return false;
        }
        $this->credentials[$authUserId]['password_hash'] = $passwordHash;

        return true;
    }

    public function putOtp(string $email, string $codeHash, int $expiresAt): void
    {
        $this->otps[strtolower(trim($email))] = ['code_hash' => $codeHash, 'expires_at' => $expiresAt, 'attempts' => 0];
    }

    public function otp(string $email): ?array
    {
        return $this->otps[strtolower(trim($email))] ?? null;
    }

    public function countOtpAttempt(string $email): void
    {
        ++$this->otps[strtolower(trim($email))]['attempts'];
    }

    public function deleteOtp(string $email): void
    {
        unset($this->otps[strtolower(trim($email))]);
    }
}
