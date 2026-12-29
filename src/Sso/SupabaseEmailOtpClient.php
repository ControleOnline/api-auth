<?php

namespace App\Sso;

use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * Proof of possession of an e-mail through the Supabase e-mail OTP (api-auth#5): Supabase sends a one-time code to
 * the address with its own SMTP; only who reads that mailbox can return the code. The e-mail template of Supabase
 * must contain {{ .Token }}. Never logs addresses or codes.
 */
class SupabaseEmailOtpClient
{
    public function __construct(
        private HttpClientInterface $http,
        private string $supabaseUrl,
        private string $anonKey,
    ) {}

    /** Sends a one-time code. A Supabase helper account without password may be created for a new address. */
    public function sendCode(string $email): bool
    {
        $response = $this->http->request('POST', rtrim($this->supabaseUrl, '/') . '/auth/v1/otp', [
            'headers' => ['apikey' => $this->anonKey],
            'json' => ['email' => $email, 'create_user' => true],
        ]);

        return $response->getStatusCode(false) < 400;
    }

    /** True only when Supabase accepts the code for that exact address. */
    public function verifyCode(string $email, string $code): bool
    {
        if (!preg_match('/^\d{6,10}$/', $code)) {
            return false;
        }
        $response = $this->http->request('POST', rtrim($this->supabaseUrl, '/') . '/auth/v1/verify', [
            'headers' => ['apikey' => $this->anonKey],
            'json' => ['type' => 'email', 'email' => $email, 'token' => $code],
        ]);
        if ($response->getStatusCode(false) !== 200) {
            return false;
        }
        $data = $response->toArray(false);

        return strtolower((string) ($data['user']['email'] ?? '')) === strtolower($email);
    }
}
