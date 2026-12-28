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

    public function testPhoneAndGarbageAreNotLogins(): void
    {
        self::assertNull(LoginKey::normalize('(11) 98765-4321'));
        self::assertNull(LoginKey::normalize('not a key'));
        self::assertNull(LoginKey::normalize('joao'));
        self::assertNull(LoginKey::normalize(''));
    }
}
