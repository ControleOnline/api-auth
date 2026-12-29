<?php

namespace App\Tests\Sso;

use App\Sso\CentralToken;
use App\Sso\SsoController;
use App\Sso\SsoRepository;
use App\Sso\SsoService;
use App\Sso\SupabaseAdminClient;
use App\Sso\SupabasePasswordClient;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;

final class SsoRegisterTest extends TestCase
{
    private function service(SsoRepository $repo, ?SupabaseAdminClient $admin, ?SupabasePasswordClient $passwords = null): SsoService
    {
        return new SsoService(
            $repo,
            $passwords ?? $this->createStub(SupabasePasswordClient::class),
            new CentralToken('token-secret-token-secret-token-secret'),
            new CentralToken('ticket-secret-ticket-secret-ticket-s', 300),
            $admin
        );
    }

    /** @return SsoRepository&MockObject */
    private function repo(?array $identity = null, ?array $existingLink = null, array $links = [], ?string $storedTenantId = null): SsoRepository
    {
        $repo = $this->createMock(SsoRepository::class);
        $repo->method('findIdentity')->willReturn($identity);
        $repo->method('findLinkByLegacyUser')->willReturn($existingLink);
        $repo->method('tenantIdFor')->willReturn($storedTenantId);
        $repo->method('links')->willReturn($links);

        return $repo;
    }

    public function testNewEmailIsInvitedNeverCreatedWithTheTenantPassword(): void
    {
        $repo = $this->repo();
        $admin = $this->createMock(SupabaseAdminClient::class);
        $admin->expects(self::once())->method('inviteUser')->with('ana@x.com', ['tenant' => 'erp.jaguncos.com.br'])->willReturn('auth-1');
        $admin->expects(self::never())->method('createTechnicalUser');
        $repo->expects(self::once())->method('createIdentity')->with('ana@x.com', 'auth-1', false)->willReturn('id-1');
        $repo->expects(self::once())->method('upsertLink')->with('id-1', 'erp.jaguncos.com.br', '7', 55, 900, null, 'user', 'active');
        $r = $this->service($repo, $admin)->register(['tenant_host' => 'ERP.jaguncos.com.br', 'tenant_id' => '7', 'login' => 'Ana@X.com', 'legacy_user_id' => 55, 'people_id' => 900, 'password' => 'S3cret!']);
        self::assertSame(['status' => 'created', 'identity_id' => 'id-1', 'technical_email' => false, 'link_status' => 'active', 'invited' => true], $r);
    }

    public function testExistingEmailIsLinkedForReviewNotActivated(): void
    {
        $repo = $this->repo(['id' => 'id-1', 'auth_user_id' => 'a', 'email' => 'ana@x.com', 'phone' => null, 'status' => 'active'], null, [
            ['tenant_host' => 'erp.jaguncos.com.br', 'legacy_user_id' => 55, 'people_id' => 900, 'role' => 'owner', 'status' => 'active', 'is_default' => false],
        ]);
        $admin = $this->createMock(SupabaseAdminClient::class);
        $admin->expects(self::never())->method('inviteUser');
        $admin->expects(self::never())->method('createTechnicalUser');
        $repo->expects(self::never())->method('createIdentity');
        $repo->expects(self::once())->method('upsertLink')->with('id-1', 'erp.controleonline.com', '1', 3, 44, null, 'manager', 'review');
        $r = $this->service($repo, $admin)->register(['tenant_host' => 'erp.controleonline.com', 'tenant_id' => '1', 'login' => 'ana@x.com', 'legacy_user_id' => 3, 'people_id' => 44, 'roles' => ['client', 'manager']]);
        self::assertSame('linked', $r['status']);
        self::assertSame('id-1', $r['identity_id']);
        self::assertSame('review', $r['link_status']);
    }

    public function testLoginThatIsNotAnEmailUsesThePeopleEmailThenATechnicalOne(): void
    {
        $repo = $this->repo();
        $admin = $this->createMock(SupabaseAdminClient::class);
        $admin->expects(self::once())->method('inviteUser')->with('p@x.com')->willReturn('auth-1');
        $admin->expects(self::once())->method('createTechnicalUser')->with('joao.7@usuarios.controleonline.com', 'pw')->willReturn('auth-2');
        $repo->expects(self::exactly(2))->method('createIdentity')->willReturnCallback(function (string $email, string $auth, bool $technical): string {
            static $calls = 0;
            self::assertSame(++$calls === 1 ? ['p@x.com', false] : ['joao.7@usuarios.controleonline.com', true], [$email, $technical]);

            return 'id-' . $calls;
        });
        $svc = $this->service($repo, $admin);
        self::assertSame('created', $svc->register(['tenant_host' => 'a.example', 'tenant_id' => '7', 'login' => 'joao', 'email' => 'P@x.com', 'legacy_user_id' => 1, 'password' => 'pw'])['status']);
        $r = $svc->register(['tenant_host' => 'a.example', 'tenant_id' => '7', 'login' => 'joao', 'legacy_user_id' => 2, 'password' => 'pw']);
        self::assertTrue($r['technical_email']);
        self::assertFalse($r['invited']);
    }

    public function testTechnicalIdentityOfTheSameTenantLinksActive(): void
    {
        $repo = $this->repo(['id' => 'id-t', 'auth_user_id' => 'a', 'email' => 'joao.7@usuarios.controleonline.com', 'phone' => null, 'status' => 'active'], null, [
            ['tenant_host' => 'a.example', 'legacy_user_id' => 1, 'people_id' => null, 'role' => 'user', 'status' => 'active', 'is_default' => false],
        ], '7');
        $repo->expects(self::once())->method('upsertLink')->with('id-t', 'a.example', '7', 2, null, 'joao', 'user', 'active');
        self::assertSame('active', $this->service($repo, null)->register(['tenant_host' => 'a.example', 'login' => 'joao', 'legacy_user_id' => 2])['link_status']);
    }

    public function testForgedTenantIdCannotJoinAnotherTenantsTechnicalIdentity(): void
    {
        // b.example sends tenant_id=7 (a.example's id): same technical e-mail, but the identity has no link in b.example
        $repo = $this->repo(['id' => 'id-t', 'auth_user_id' => 'a', 'email' => 'joao.7@usuarios.controleonline.com', 'phone' => null, 'status' => 'active'], null, [
            ['tenant_host' => 'a.example', 'legacy_user_id' => 1, 'people_id' => null, 'role' => 'owner', 'status' => 'active', 'is_default' => false],
        ]);
        $repo->expects(self::once())->method('upsertLink')->with('id-t', 'b.example', '7', 9, null, 'joao', 'user', 'review');
        self::assertSame('review', $this->service($repo, null)->register(['tenant_host' => 'b.example', 'tenant_id' => '7', 'login' => 'joao', 'legacy_user_id' => 9])['link_status']);
    }

    public function testStoredTenantIdWinsOverTheBody(): void
    {
        $repo = $this->repo(null, null, [], '12');
        $admin = $this->createStub(SupabaseAdminClient::class);
        $admin->method('createTechnicalUser')->willReturn('auth-3');
        $repo->method('createIdentity')->willReturn('id-3');
        $repo->expects(self::once())->method('upsertLink')->with('id-3', 'c.example', '12');
        $this->service($repo, $admin)->register(['tenant_host' => 'c.example', 'tenant_id' => '7', 'login' => 'maria', 'legacy_user_id' => 4]);
    }

    /**
     * The attack from the Security review: an attacker signs up in tenant A with the victim's e-mail and his own
     * password; later the victim's owner user of tenant B is registered. The attacker must not get a token for B.
     */
    public function testCrossTenantTakeoverIsBlocked(): void
    {
        $repo = new InMemorySsoRepository();
        $admin = $this->createMock(SupabaseAdminClient::class);
        $admin->expects(self::once())->method('inviteUser')->with('vitima@x.com')->willReturn('auth-v');
        $admin->expects(self::never())->method('createTechnicalUser');
        $passwords = $this->createStub(SupabasePasswordClient::class);
        // even if the attacker somehow held a password for the identity, B must stay out of reach
        $passwords->method('verify')->willReturn('auth-v');
        $svc = $this->service($repo, $admin, $passwords);

        $a = $svc->register(['tenant_host' => 'loja-a.example', 'login' => 'vitima@x.com', 'legacy_user_id' => 1, 'password' => 'attacker-pw']);
        self::assertTrue($a['invited']); // the tenant password was discarded; only the mailbox owner defines one
        $b = $svc->register(['tenant_host' => 'erp-b.example', 'login' => 'vitima@x.com', 'legacy_user_id' => 77, 'roles' => ['owner']]);
        self::assertSame(['linked', 'review'], [$b['status'], $b['link_status']]);

        $login = $svc->login('vitima@x.com', 'attacker-pw');
        self::assertSame('ok', $login['status']); // only tenant A (the attacker's own user) is reachable
        self::assertSame('loja-a.example', $login['tenant']);
        self::assertSame(['loja-a.example'], array_column($login['tenants'], 'tenant_host'));
        $ticket = (new CentralToken('ticket-secret-ticket-secret-ticket-s', 300))->issue('identity-1', '_select', 'ticket');
        self::assertSame('denied', $svc->select($ticket, 'erp-b.example')['status']); // the review link is never selectable
    }

    public function testRegisterIsIdempotentPerTenantUser(): void
    {
        $repo = $this->repo(null, ['identity_id' => 'id-9']);
        $repo->expects(self::never())->method('upsertLink');
        $r = $this->service($repo, null)->register(['tenant_host' => 'a.example', 'login' => 'a@x.com', 'legacy_user_id' => 5]);
        self::assertSame(['status' => 'exists', 'identity_id' => 'id-9'], $r);
    }

    public function testInvalidPayload(): void
    {
        self::assertSame('invalid', $this->service($this->repo(), null)->register(['login' => 'a@x.com'])['status']);
        self::assertSame('invalid', $this->service($this->repo(), null)->register(['tenant_host' => 'a.example', 'legacy_user_id' => 1])['status']);
    }

    public function testLoginWithLegacyLoginNeedsTheTenant(): void
    {
        $repo = $this->createMock(SsoRepository::class);
        $repo->expects(self::once())->method('findIdentityByLegacyLogin')->with('a.example', 'joao')->willReturn(null);
        self::assertSame('denied', $this->service($repo, null)->login('joao', 'x', 'a.example')['status']);
        self::assertSame('denied', $this->service($repo, null)->login('joao', 'x')['status']);
    }

    public function testControllerKeyIsBoundToItsTenant(): void
    {
        $svc = $this->createMock(SsoService::class);
        $svc->expects(self::once())->method('register')->willReturn(['status' => 'created']);
        $keyA = str_repeat('a', 40);
        $keyB = str_repeat('b', 40);
        $ctl = new SsoController($svc, json_encode(['a.example' => $keyA, 'b.example' => $keyB]));
        $req = static fn (string $auth, string $host): Request => Request::create('/sso/register', 'POST', [], [], [], ['HTTP_AUTHORIZATION' => $auth], json_encode(['tenant_host' => $host]));
        self::assertSame(401, $ctl->register($req('', 'a.example'))->getStatusCode());
        self::assertSame(401, $ctl->register($req('Bearer wrong', 'a.example'))->getStatusCode());
        self::assertSame(401, (new SsoController($svc, ''))->register($req('Bearer ', 'a.example'))->getStatusCode());
        self::assertSame(403, $ctl->register($req('Bearer ' . $keyB, 'a.example'))->getStatusCode()); // B's key cannot register in A
        self::assertSame(403, $ctl->register($req('Bearer ' . $keyA, ''))->getStatusCode());
        self::assertSame(200, $ctl->register($req('Bearer ' . $keyA, 'A.example'))->getStatusCode());
    }
}
