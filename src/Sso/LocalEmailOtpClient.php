<?php

namespace App\Sso;

use Psr\Log\LoggerInterface;

/**
 * E-mail OTP of the LOCAL identity provider (api-auth#18, dev only; selected by IdentityProviderFactory).
 * The code is stored hashed with a TTL and a try limit. api-auth has no mailer, so in dev the code is written
 * to the application log (never to the HTTP response); only the dev host's operators can read it.
 * Extends the Supabase client only to keep the consumers' type; the parent constructor is not called.
 */
class LocalEmailOtpClient extends SupabaseEmailOtpClient
{
    public const TTL_SECONDS = 600;
    public const MAX_ATTEMPTS = 5;

    public function __construct(private LocalIdentityStore $store, private LoggerInterface $logger) {}

    public function sendCode(string $email): bool
    {
        $email = strtolower(trim($email));
        $code = sprintf('%06d', random_int(0, 999999));
        $this->store->putOtp($email, password_hash($code, PASSWORD_DEFAULT), time() + self::TTL_SECONDS);
        $this->logger->notice('[sso local identity, dev only] e-mail OTP for {email}: {code}', ['email' => $email, 'code' => $code]);

        return true;
    }

    public function verifyCode(string $email, string $code): bool
    {
        if (!preg_match('/^\d{6,10}$/', $code)) {
            return false;
        }
        $email = strtolower(trim($email));
        $otp = $this->store->otp($email);
        if ($otp === null) {
            return false;
        }
        if ($otp['expires_at'] < time() || $otp['attempts'] >= self::MAX_ATTEMPTS) {
            $this->store->deleteOtp($email);

            return false;
        }
        if (!password_verify($code, $otp['code_hash'])) {
            $this->store->countOtpAttempt($email);

            return false;
        }
        $this->store->deleteOtp($email); // single use

        return true;
    }
}
