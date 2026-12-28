<?php

namespace App\Tests\Sso;

use App\Sso\LoginKey;
use PHPUnit\Framework\TestCase;

final class LoginKeyTest extends TestCase
{
    public function testEmailIsLowercased(): void
    {
        self::assertSame(['type' => 'email', 'value' => 'a@b.com'], LoginKey::normalize(' A@B.com '));
    }

    public function testPhoneGetsCountryCode(): void
    {
        self::assertSame(['type' => 'phone', 'value' => '+5511987654321'], LoginKey::normalize('(11) 98765-4321'));
        self::assertSame(['type' => 'phone', 'value' => '+5511987654321'], LoginKey::normalize('+55 11 98765-4321'));
    }

    public function testGarbageIsNull(): void
    {
        self::assertNull(LoginKey::normalize('not a key'));
        self::assertNull(LoginKey::normalize(''));
        self::assertNull(LoginKey::normalize('123'));
    }
}
