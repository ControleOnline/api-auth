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
    private function service(SsoRepository $repo, ?SupabaseAdminClient $admin): SsoService
    {
        return new SsoService(
            $repo,
            $this->createStub(SupabasePasswordClient::class),
            new CentralToken('token-secret-token-secret-token-secret'),
            new CentralToken('ticket-secret-ticket-secret-ticket-s', 300),
            $admin
        );
    }

    /** @return SsoRepository&MockObject */
    private function repo(?array $identity = null, ?array $existingLink = null): SsoRepository
    {
        $repo = $this->createMock(SsoRepository::class);
        $repo->method('findIdentity')->willReturn($identity);
        $repo->method('findLinkByLegacyUser')->willReturn($existingLink);
        $repo->method('tenantIdFor')->willReturn(null);

        return $repo;
    }

    public function testNewEmailCreatesIdentityAndLinksTenantAndPerson(): void
    {
        $repo = $this->repo();
        $admin = $this->createMock(SupabaseAdminClient::class);
        $admin->expects(self::once())->method('createUser')->with('ana@x.com', 'S3cret!')->willReturn('auth-1');
        $repo->expects(self::once())->method('createIdentity')->with('ana@x.com', 'auth-1', false)->willReturn('id-1');
        $repo->expects(self::once())->method('upsertLink')->with('id-1', 'erp.jaguncos.com.br', '7', 55, 900, null, 'user');
        $r = $this->service($repo, $admin)->register(['tenant_host' => 'ERP.jaguncos.com.br', 'tenant_id' => '7', 'login' => 'Ana@X.com', 'legacy_user_id' => 55, 'people_id' => 900, 'password' => 'S3cret!']);
        self::assertSame(['status' => 'created', 'identity_id' => 'id-1', 'technical_email' => false], $r);
    }

    public function testExistingEmailInAnotherTenantIsLinkedNotDuplicated(): void
    {
        $repo = $this->repo(['id' => 'id-1', 'auth_user_id' => 'a', 'email' => 'ana@x.com', 'phone' => null, 'status' => 'active']);
        $admin = $this->createMock(SupabaseAdminClient::class);
        $admin->expects(self::never())->method('createUser');
        $repo->expects(self::never())->method('createIdentity');
        $repo->expects(self::once())->method('upsertLink')->with('id-1', 'erp.controleonline.com', '1', 3, 44, null, 'manager');
        $r = $this->service($repo, $admin)->register(['tenant_host' => 'erp.controleonline.com', 'tenant_id' => '1', 'login' => 'ana@x.com', 'legacy_user_id' => 3, 'people_id' => 44, 'roles' => ['client', 'manager']]);
        self::assertSame('linked', $r['status']);
        self::assertSame('id-1', $r['identity_id']);
    }

    public function testLoginThatIsNotAnEmailUsesThePeopleEmailThenATechnicalOne(): void
    {
        $repo = $this->repo();
        $admin = $this->createStub(SupabaseAdminClient::class);
        $admin->method('createUser')->willReturn('auth-2');
        $repo->expects(self::exactly(2))->method('createIdentity')->willReturnCallback(function (string $email, string $auth, bool $technical): string {
            static $calls = 0;
            self::assertSame(++$calls === 1 ? ['p@x.com', false] : ['joao.7@usuarios.controleonline.com', true], [$email, $technical]);

            return 'id-' . $calls;
        });
        $svc = $this->service($repo, $admin);
        self::assertSame('created', $svc->register(['tenant_host' => 'a.example', 'tenant_id' => '7', 'login' => 'joao', 'email' => 'P@x.com', 'legacy_user_id' => 1])['status']);
        $r = $svc->register(['tenant_host' => 'a.example', 'tenant_id' => '7', 'login' => 'joao', 'legacy_user_id' => 2]);
        self::assertTrue($r['technical_email']);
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

    public function testControllerRequiresTheServiceKey(): void
    {
        $svc = $this->createMock(SsoService::class);
        $svc->expects(self::once())->method('register')->willReturn(['status' => 'created']);
        $key = str_repeat('k', 40);
        $ctl = new SsoController($svc, $key);
        $req = static fn (string $auth): Request => Request::create('/sso/register', 'POST', [], [], [], ['HTTP_AUTHORIZATION' => $auth], '{}');
        self::assertSame(401, $ctl->register($req(''))->getStatusCode());
        self::assertSame(401, $ctl->register($req('Bearer wrong'))->getStatusCode());
        self::assertSame(401, (new SsoController($svc, ''))->register($req('Bearer '))->getStatusCode());
        self::assertSame(200, $ctl->register($req('Bearer ' . $key))->getStatusCode());
    }
}
