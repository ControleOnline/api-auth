<?php

namespace App\Tests\Sso;

use App\Sso\SupabaseEmailOtpClient;

/** Supabase e-mail OTP: the code is always 123456, valid only for an address that received one. */
final class FakeOtp extends SupabaseEmailOtpClient
{
    public const CODE = '123456';
    /** @var list<string> */
    public array $sent = [];

    public function __construct() {}

    public function sendCode(string $email): bool
    {
        $this->sent[] = $email;

        return true;
    }

    public function verifyCode(string $email, string $code): bool
    {
        return $code === self::CODE && in_array($email, $this->sent, true);
    }
}
