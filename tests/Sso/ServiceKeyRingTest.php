<?php

namespace App\Tests\Sso;

use App\Sso\ServiceKeyRing;
use PHPUnit\Framework\TestCase;

final class ServiceKeyRingTest extends TestCase
{
    public function testEachKeyIsBoundToItsTenant(): void
    {
        $a = str_repeat('a', 40);
        $b = str_repeat('b', 40);
        $ring = new ServiceKeyRing(json_encode(['ERP.A.example' => $a, 'b.example' => $b]));

        self::assertSame('erp.a.example', $ring->hostFor($a));
        self::assertSame('b.example', $ring->hostFor($b));
        self::assertNull($ring->hostFor('wrong'));
        self::assertNull($ring->hostFor(''));
    }

    public function testFailClosedOnMissingInvalidOrShortKeys(): void
    {
        self::assertNull((new ServiceKeyRing(''))->hostFor(str_repeat('a', 40)));
        self::assertNull((new ServiceKeyRing('not json'))->hostFor('x'));
        self::assertNull((new ServiceKeyRing(json_encode(['a.example' => 'short'])))->hostFor('short'));
        self::assertNull((new ServiceKeyRing(json_encode(['' => str_repeat('a', 40)])))->hostFor(str_repeat('a', 40)));
        // a single shared key (the old SSO_SERVICE_KEY format) is not a tenant map
        self::assertNull((new ServiceKeyRing(json_encode(str_repeat('a', 40))))->hostFor(str_repeat('a', 40)));
    }
}
