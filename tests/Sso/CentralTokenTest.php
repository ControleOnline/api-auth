<?php

namespace App\Tests\Sso;

use App\Sso\CentralToken;
use PHPUnit\Framework\TestCase;

final class CentralTokenTest extends TestCase
{
    private const SECRET = 'unit-test-secret-unit-test-secret-0123';

    public function testRoundTrip(): void
    {
        $t = new CentralToken(self::SECRET, 60);
        $claims = $t->verify($t->issue('id-1', 'A.example', 'Manager', 7, 1000), 'a.example', 1010);
        self::assertSame('id-1', $claims['sub']);
        self::assertSame('a.example', $claims['tenant']);
        self::assertSame(7, $claims['uid']);
    }

    public function testTokenOfTenantAIsDeniedOnTenantB(): void
    {
        $t = new CentralToken(self::SECRET, 60);
        $this->expectException(\DomainException::class);
        $t->verify($t->issue('id-1', 'a.example', 'manager', null, 1000), 'b.example', 1010);
    }

    public function testExpiredTokenIsDenied(): void
    {
        $t = new CentralToken(self::SECRET, 60);
        $this->expectException(\DomainException::class);
        $t->verify($t->issue('id-1', 'a.example', 'manager', null, 1000), 'a.example', 1060);
    }

    public function testTamperedTokenIsDenied(): void
    {
        $t = new CentralToken(self::SECRET, 60);
        [$h, $b, $s] = explode('.', $t->issue('id-1', 'a.example', 'manager', null, 1000));
        $forged = rtrim(strtr(base64_encode(json_encode(['iss' => CentralToken::ISSUER, 'sub' => 'x', 'tenant' => 'a.example', 'exp' => 9999999999])), '+/', '-_'), '=');
        $this->expectException(\DomainException::class);
        $t->verify("$h.$forged.$s", 'a.example', 1010);
    }

    public function testOtherSecretIsDenied(): void
    {
        $a = new CentralToken(self::SECRET, 60);
        $b = new CentralToken('another-secret-another-secret-012345', 60);
        $this->expectException(\DomainException::class);
        $b->verify($a->issue('id-1', 'a.example', 'manager', null, 1000), 'a.example', 1010);
    }

    public function testAlgNoneIsDenied(): void
    {
        $t = new CentralToken(self::SECRET, 60);
        $e = static fn (array $a): string => rtrim(strtr(base64_encode(json_encode($a)), '+/', '-_'), '=');
        $this->expectException(\DomainException::class);
        $t->verify($e(['alg' => 'none']) . '.' . $e(['iss' => CentralToken::ISSUER, 'tenant' => 'a.example', 'exp' => 9999999999]) . '.', 'a.example', 1);
    }

    public function testShortSecretIsRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new CentralToken('short');
    }
}
