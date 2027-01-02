<?php

namespace App\Sso;

use Doctrine\DBAL\Connection;

/**
 * Tables of the local identity provider (api-auth#18, dev only): `sso_local_credential` and `sso_local_otp`
 * (SsoSchema::localIdentity). Portable SQL only (no now(), no upsert), so it runs on MySQL and Postgres alike.
 */
class LocalIdentityStore
{
    public function __construct(private Connection $connection) {}

    /** @return array{auth_user_id:string,email:string,password_hash:?string}|null */
    public function credentialByEmail(string $email): ?array
    {
        $row = $this->connection->fetchAssociative(
            'SELECT auth_user_id, email, password_hash FROM sso_local_credential WHERE email = :e',
            ['e' => strtolower(trim($email))]
        );

        return $row ? self::credential($row) : null;
    }

    /** @return array{auth_user_id:string,email:string,password_hash:?string}|null */
    public function credentialById(string $authUserId): ?array
    {
        $row = $this->connection->fetchAssociative(
            'SELECT auth_user_id, email, password_hash FROM sso_local_credential WHERE auth_user_id = :id',
            ['id' => $authUserId]
        );

        return $row ? self::credential($row) : null;
    }

    public function createCredential(string $email, ?string $passwordHash): string
    {
        $id = SqlDialect::uuid();
        $this->connection->executeStatement(
            'INSERT INTO sso_local_credential (auth_user_id, email, password_hash) VALUES (:id, :e, :p)',
            ['id' => $id, 'e' => strtolower(trim($email)), 'p' => $passwordHash]
        );

        return $id;
    }

    public function setPasswordHash(string $authUserId, string $passwordHash): bool
    {
        return 1 === $this->connection->executeStatement(
            'UPDATE sso_local_credential SET password_hash = :p, updated_at = CURRENT_TIMESTAMP WHERE auth_user_id = :id',
            ['id' => $authUserId, 'p' => $passwordHash]
        );
    }

    /** Replaces any previous code of the address. */
    public function putOtp(string $email, string $codeHash, int $expiresAt): void
    {
        $email = strtolower(trim($email));
        $this->connection->transactional(function () use ($email, $codeHash, $expiresAt): void {
            $this->connection->executeStatement('DELETE FROM sso_local_otp WHERE email = :e', ['e' => $email]);
            $this->connection->executeStatement(
                'INSERT INTO sso_local_otp (email, code_hash, expires_at, attempts) VALUES (:e, :h, :x, 0)',
                ['e' => $email, 'h' => $codeHash, 'x' => $expiresAt]
            );
        });
    }

    /** @return array{code_hash:string,expires_at:int,attempts:int}|null */
    public function otp(string $email): ?array
    {
        $row = $this->connection->fetchAssociative(
            'SELECT code_hash, expires_at, attempts FROM sso_local_otp WHERE email = :e',
            ['e' => strtolower(trim($email))]
        );

        return $row ? ['code_hash' => (string) $row['code_hash'], 'expires_at' => (int) $row['expires_at'], 'attempts' => (int) $row['attempts']] : null;
    }

    public function countOtpAttempt(string $email): void
    {
        $this->connection->executeStatement('UPDATE sso_local_otp SET attempts = attempts + 1 WHERE email = :e', ['e' => strtolower(trim($email))]);
    }

    public function deleteOtp(string $email): void
    {
        $this->connection->executeStatement('DELETE FROM sso_local_otp WHERE email = :e', ['e' => strtolower(trim($email))]);
    }

    /** @return array{auth_user_id:string,email:string,password_hash:?string} */
    private static function credential(array $row): array
    {
        return [
            'auth_user_id' => (string) $row['auth_user_id'],
            'email' => (string) $row['email'],
            'password_hash' => $row['password_hash'] === null ? null : (string) $row['password_hash'],
        ];
    }
}
