<?php

namespace App\Tests\Sso;

use App\Sso\TenantSelection;
use PHPUnit\Framework\TestCase;

final class TenantSelectionTest extends TestCase
{
    private function link(string $host, string $role = 'manager', string $status = 'active'): array
    {
        return ['tenant_host' => $host, 'role' => $role, 'status' => $status];
    }

    public function testOneTenantEntersDirectly(): void
    {
        $r = TenantSelection::resolve([$this->link('a.example')]);
        self::assertSame(TenantSelection::DIRECT, $r['mode']);
        self::assertSame('a.example', $r['selected']);
    }

    public function testSeveralTenantsMustChoose(): void
    {
        $r = TenantSelection::resolve([$this->link('a.example'), $this->link('b.example', 'owner')]);
        self::assertSame(TenantSelection::CHOOSE, $r['mode']);
        self::assertCount(2, $r['tenants']);
    }

    public function testNoTenantIsDenied(): void
    {
        self::assertSame(TenantSelection::DENIED, TenantSelection::resolve([])['mode']);
    }

    public function testRevokedLinkCutsAccess(): void
    {
        $r = TenantSelection::resolve([$this->link('a.example', 'manager', 'revoked')]);
        self::assertSame(TenantSelection::DENIED, $r['mode']);
    }

    public function testPlainUserEntersTheTenantButHasNoCompanyAccess(): void
    {
        $r = TenantSelection::resolve([$this->link('a.example', 'user')]);
        self::assertSame(TenantSelection::DIRECT, $r['mode']);
        self::assertFalse($r['tenants'][0]['company_access']);
        $r = TenantSelection::resolve([$this->link('a.example', 'manager')]);
        self::assertTrue($r['tenants'][0]['company_access']);
    }

    public function testReviewLinkNeverGivesAccess(): void
    {
        self::assertSame(TenantSelection::DENIED, TenantSelection::resolve([$this->link('a.example', 'manager', 'review')])['mode']);
    }

    public function testTwoUsersInTheSameTenantCountOnceAndCompanyAccessWins(): void
    {
        $r = TenantSelection::resolve([$this->link('a.example', 'user'), $this->link('a.example', 'manager')]);
        self::assertSame(TenantSelection::DIRECT, $r['mode']);
        self::assertCount(1, $r['tenants']);
        self::assertTrue($r['tenants'][0]['company_access']);
    }

    public function testRequestedTenantWithoutLinkIsDenied(): void
    {
        $r = TenantSelection::resolve([$this->link('a.example')], 'other.example');
        self::assertSame(TenantSelection::DENIED, $r['mode']);
    }

    public function testRequestedTenantWithLinkIsSelected(): void
    {
        $r = TenantSelection::resolve([$this->link('a.example'), $this->link('B.example')], 'b.example');
        self::assertSame(TenantSelection::DIRECT, $r['mode']);
        self::assertSame('b.example', $r['selected']);
    }
}
