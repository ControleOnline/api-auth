<?php

namespace App\Tests\Sso;

use App\Sso\CentralToken;
use App\Sso\SsoRepository;
use App\Sso\SsoService;
use App\Sso\SupabasePasswordClient;
use PHPUnit\Framework\TestCase;

final class SsoServiceTest extends TestCase
{
    private function service(?array $identity, array $links, ?string $authId): SsoService
    {
        $repo = $this->createStub(SsoRepository::class);
        $repo->method('findIdentity')->willReturn($identity);
        $repo->method('links')->willReturn($links);
        $pw = $this->createStub(SupabasePasswordClient::class);
        $pw->method('verify')->willReturn($authId);

        return new SsoService(
            $repo,
            $pw,
            new CentralToken('token-secret-token-secret-token-secret'),
            new CentralToken('ticket-secret-ticket-secret-ticket-s', 300)
        );
    }

    private function id(string $status = 'active', ?string $auth = 'u1'): array
    {
        return ['id' => 'i1', 'auth_user_id' => $auth, 'email' => 'a@b.com', 'phone' => null, 'status' => $status];
    }

    private function link(string $host, string $role = 'manager', string $status = 'active', ?int $uid = 5): array
    {
        return ['tenant_host' => $host, 'legacy_user_id' => $uid, 'role' => $role, 'status' => $status, 'is_default' => false];
    }

    public function testSingleTenantLoginIssuesToken(): void
    {
        $r = $this->service($this->id(), [$this->link('a.example')], 'u1')->login('a@b.com', 'x');
        self::assertSame('ok', $r['status']);
        self::assertSame('a.example', $r['tenant']);
        self::assertArrayHasKey('token', $r);
    }

    public function testManyTenantsReturnsTicketAndSelectIssuesToken(): void
    {
        $svc = $this->service($this->id(), [$this->link('a.example'), $this->link('b.example')], 'u1');
        $r = $svc->login('a@b.com', 'x');
        self::assertSame('choose', $r['status']);
        self::assertArrayNotHasKey('token', $r);
        $s = $svc->select($r['ticket'], 'b.example');
        self::assertSame('ok', $s['status']);
        self::assertSame('denied', $svc->select($r['ticket'], 'c.example')['status']);
        self::assertSame('denied', $svc->select('garbage', 'a.example')['status']);
    }

    public function testNoTenantAndRevokedAreDenied(): void
    {
        self::assertSame('denied', $this->service($this->id(), [], 'u1')->login('a@b.com', 'x')['status']);
        self::assertSame('denied', $this->service($this->id(), [$this->link('a.example', 'manager', 'revoked')], 'u1')->login('a@b.com', 'x')['status']);
    }

    public function testWrongPasswordUnknownUserAndDisabledAreDenied(): void
    {
        $links = [$this->link('a.example')];
        self::assertSame('denied', $this->service($this->id(), $links, null)->login('a@b.com', 'x')['status']);
        self::assertSame('denied', $this->service(null, $links, 'u1')->login('a@b.com', 'x')['status']);
        self::assertSame('denied', $this->service($this->id('disabled'), $links, 'u1')->login('a@b.com', 'x')['status']);
        self::assertSame('denied', $this->service($this->id(), $links, 'other')->login('a@b.com', 'x')['status']);
        self::assertSame('denied', $this->service($this->id(), $links, 'u1')->login('a@b.com', '')['status']);
    }

    public function testTicketCannotBeUsedAsApiToken(): void
    {
        $svc = $this->service($this->id(), [$this->link('a.example'), $this->link('b.example')], 'u1');
        $ticket = $svc->login('a@b.com', 'x')['ticket'];
        $this->expectException(\DomainException::class);
        (new CentralToken('token-secret-token-secret-token-secret'))->verify($ticket, 'a.example');
    }
}
