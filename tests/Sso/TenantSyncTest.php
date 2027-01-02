<?php

namespace App\Tests\Sso;

use App\Sso\CentralToken;
use App\Sso\SsoService;
use App\Sso\SsoTenantSyncController;
use App\Sso\SupabaseAdminClient;
use App\Sso\SupabasePasswordClient;
use App\Sso\TenantSyncService;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;

/**
 * api-community#1064 (SSO 4/5): a user created in a tenant is born in the central login; revoking cuts the
 * access and reactivating restores the right link; the reconciliation reports divergences until zero.
 */
final class TenantSyncTest extends TestCase
{
    private const HOST = 'erp.a.example';
    private const KEY = 'tenant-key-tenant-key-tenant-key-00001';

    private InMemorySsoRepository $repo;
    private SsoService $sso;
    private TenantSyncService $sync;

    protected function setUp(): void
    {
        $this->repo = new InMemorySsoRepository();
        $admin = $this->createStub(SupabaseAdminClient::class);
        $admin->method('inviteUser')->willReturnCallback(static fn (string $email): string => 'auth-' . $email);
        $admin->method('createTechnicalUser')->willReturnCallback(static fn (string $email): string => 'auth-' . $email);
        $this->sso = new SsoService($this->repo, $this->createStub(SupabasePasswordClient::class), new CentralToken('token-secret-token-secret-token-secret'), new CentralToken('ticket-secret-ticket-secret-ticket-s', 300), $admin);
        $this->sync = new TenantSyncService($this->repo);
    }

    private function register(int $uid, string $login, int $people): array
    {
        return $this->sso->register(['tenant_host' => self::HOST, 'tenant_id' => '1', 'login' => $login, 'legacy_user_id' => $uid, 'people_id' => $people, 'roles' => ['manager']]);
    }

    public function testRegisterRefusesATenantPasswordWithANulByteAsInvalid(): void
    {
        // bcrypt throws on NUL since PHP 8.4: refuse it as input (4xx) before any identity is created (api-auth#18)
        $r = $this->sso->register(['tenant_host' => self::HOST, 'tenant_id' => '1', 'login' => 'joao', 'legacy_user_id' => 20, 'password' => "a\0b"]);
        self::assertSame(['status' => 'invalid'], $r);
    }

    public function testRevokeCutsAndReactivateRestoresTheLinkItHad(): void
    {
        self::assertSame('created', $this->register(10, 'ana@x.com', 100)['status']);

        $r = $this->sync->sync(self::HOST, ['legacy_user_id' => 10, 'status' => 'revoked', 'actor' => 'user:7']);
        self::assertSame(['status' => 'ok', 'identity_id' => 'identity-1', 'link_status' => 'revoked', 'changed' => 1], $r);
        self::assertSame('tenant:erp.a.example:user:7', end($this->repo->audits)['actor']);
        self::assertSame('link.revoke', end($this->repo->audits)['action']);

        // idempotent: a retried revoke changes nothing
        self::assertSame(0, $this->sync->sync(self::HOST, ['legacy_user_id' => 10, 'status' => 'revoked'])['changed']);

        $r = $this->sync->sync(self::HOST, ['legacy_user_id' => 10, 'status' => 'active']);
        self::assertSame('active', $r['link_status']);
    }

    public function testReactivatingAReviewLinkNeverPromotesItToActive(): void
    {
        $this->register(10, 'ana@x.com', 100);
        // the same e-mail registered by another user of the tenant enters as review (ownership not proven)
        self::assertSame('review', $this->register(11, 'ana@x.com', 101)['link_status']);

        $this->sync->sync(self::HOST, ['legacy_user_id' => 11, 'status' => 'revoked']);
        self::assertSame('review', $this->sync->sync(self::HOST, ['legacy_user_id' => 11, 'status' => 'active'])['link_status']);
    }

    public function testProfileAndCompaniesFollowTheTenant(): void
    {
        $this->register(10, 'ana@x.com', 100);
        $this->sync->sync(self::HOST, ['legacy_user_id' => 10, 'people_id' => 150, 'roles' => ['client', 'owner'], 'companies' => [
            ['people_id' => 5, 'role' => 'owner'],
            ['people_id' => 6, 'role' => 'client'], // commercial chain: never an operable company
        ]]);

        $link = $this->repo->tenantLinks(self::HOST, 10)[0];
        self::assertSame(150, $link['people_id']);
        self::assertSame([['people_id' => 5, 'role' => 'owner']], $this->repo->companiesOf(self::HOST, 10));
    }

    public function testUnknownUserAndBadInput(): void
    {
        self::assertSame(['status' => 'not_found'], $this->sync->sync(self::HOST, ['legacy_user_id' => 99, 'status' => 'revoked']));
        self::assertSame(['status' => 'invalid'], $this->sync->sync(self::HOST, ['legacy_user_id' => 0]));
        self::assertSame(['status' => 'invalid'], $this->sync->sync(self::HOST, ['legacy_user_id' => 1, 'status' => 'deleted']));
        self::assertSame(['status' => 'invalid'], $this->sync->reconcile(self::HOST, ['users' => [['legacy_user_id' => 'x']]]));
        self::assertSame(['status' => 'invalid'], $this->sync->reconcile(self::HOST, ['users' => 'all']));
    }

    public function testReconcileReportsDivergencesThenZeroAfterTheFix(): void
    {
        $this->register(10, 'ana@x.com', 100);   // in step
        $this->register(11, 'bob@x.com', 101);   // will be deleted in the tenant (orphan)
        $this->register(12, 'carla@x.com', 102); // disabled in the tenant but still active centrally
        $this->register(13, 'dan@x.com', 103);   // e-mail changed in the tenant
        $users = [
            ['legacy_user_id' => 10, 'login' => 'ana@x.com', 'people_id' => 100, 'active' => true],
            ['legacy_user_id' => 12, 'login' => 'carla@x.com', 'people_id' => 102, 'active' => false],
            ['legacy_user_id' => 13, 'login' => 'dan@new.com', 'people_id' => 103, 'active' => true],
            ['legacy_user_id' => 14, 'login' => 'legacy@x.com', 'people_id' => 104, 'active' => true], // legacy, never registered
        ];

        $before = $this->sync->reconcile(self::HOST, ['users' => $users]);
        self::assertSame(3, $before['divergences']);
        self::assertSame([14], $before['report']['missing']);
        self::assertSame([11], $before['report']['orphan']);
        self::assertSame([['legacy_user_id' => 12, 'expected' => 'revoked']], $before['report']['status_mismatch']);
        self::assertSame([13], $before['report']['email_mismatch']); // pending review: the tenant cannot change a central e-mail
        self::assertSame(1, $before['pending_review']);
        self::assertStringNotContainsString('@', json_encode($before['report'], JSON_THROW_ON_ERROR)); // ids only

        // the tenant fixes what it owns
        $this->register(14, 'legacy@x.com', 104);
        $this->sync->sync(self::HOST, ['legacy_user_id' => 11, 'status' => 'revoked']);
        $this->sync->sync(self::HOST, ['legacy_user_id' => 12, 'status' => 'revoked']);

        $after = $this->sync->reconcile(self::HOST, ['users' => $users]);
        self::assertSame(0, $after['divergences']);
        self::assertSame([13], $after['report']['email_mismatch']);
        self::assertSame('tenant.reconcile', end($this->repo->audits)['action']);
    }

    public function testTechnicalEmailMatchesByLegacyLogin(): void
    {
        $this->register(20, 'joao', 200);
        $r = $this->sync->reconcile(self::HOST, ['users' => [['legacy_user_id' => 20, 'login' => 'joao', 'people_id' => 200]]]);
        self::assertSame(0, $r['divergences']);
        self::assertSame(0, $r['pending_review']);
    }

    public function testControllerIsBoundToTheTenantKey(): void
    {
        $controller = new SsoTenantSyncController($this->sync, json_encode([self::HOST => self::KEY], JSON_THROW_ON_ERROR));
        $call = static fn (string $path, string $key, array $body) => $controller->{$path}(Request::create('/sso/' . $path, 'POST', server: ['HTTP_AUTHORIZATION' => 'Bearer ' . $key], content: json_encode($body, JSON_THROW_ON_ERROR)));

        self::assertSame(401, $call('sync', 'wrong-key', ['tenant_host' => self::HOST, 'legacy_user_id' => 1])->getStatusCode());
        self::assertSame(403, $call('sync', self::KEY, ['tenant_host' => 'other.example', 'legacy_user_id' => 1])->getStatusCode());
        self::assertSame(404, $call('sync', self::KEY, ['tenant_host' => self::HOST, 'legacy_user_id' => 1, 'status' => 'revoked'])->getStatusCode());
        self::assertSame(422, $call('reconcile', self::KEY, ['tenant_host' => self::HOST, 'users' => 'x'])->getStatusCode());
        self::assertSame(200, $call('reconcile', self::KEY, ['tenant_host' => self::HOST, 'users' => []])->getStatusCode());
    }
}
