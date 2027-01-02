<?php

namespace App\Tests\Sso;

use App\Sso\CentralSessionService;
use App\Sso\CentralToken;
use App\Sso\SsoService;
use App\Sso\SsoSessionController;
use App\Sso\SupabasePasswordClient;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;

/**
 * app-community#2331 (SSO 3/5): central session behind the single login. Refresh rotation with reuse
 * detection, one-time handoff from sso.controleonline.com to an allowlisted app, local vs central logout,
 * and a revoked link stopping the session at its next refresh (fail-closed).
 */
final class CentralSessionTest extends TestCase
{
    private const TOKEN_SECRET = 'token-secret-token-secret-token-secret';

    private InMemorySsoRepository $repo;
    private CentralToken $tokens;
    private CentralSessionService $sessions;
    private string $ana;

    protected function setUp(): void
    {
        $this->repo = new InMemorySsoRepository();
        $this->tokens = new CentralToken(self::TOKEN_SECRET);
        $sso = new SsoService($this->repo, $this->createStub(SupabasePasswordClient::class), $this->tokens, new CentralToken('ticket-secret-ticket-secret-ticket-s', 300));
        $this->sessions = new CentralSessionService($this->repo, $sso, $this->tokens, 'localhost, dev.example');

        $this->ana = $this->repo->createIdentity('ana@x.com', 'auth-ana', false);
        $this->repo->upsertLink($this->ana, 'a.example', '1', 10, 100, null, 'manager');
        $this->repo->upsertLink($this->ana, 'b.example', '2', 20, 200, null, 'employee');
        $this->repo->replaceCompanyLinks('a.example', 10, [['people_id' => 1, 'role' => 'manager']]);
        $this->repo->replaceCompanyLinks('b.example', 20, [['people_id' => 2, 'role' => 'employee']]);
        $sso->syncDomains(['tenant_host' => 'a.example', 'domains' => [
            ['domain' => 'manager.a.example', 'people_id' => 1, 'domain_type' => 'APP', 'app_type' => 'MANAGER', 'api_domain' => 'api.a.example'],
        ]]);
    }

    private function login(string $tenant = 'a.example'): string
    {
        $token = $this->tokens->issue($this->ana, $tenant, 'manager', 10, null, 100, true);
        $refresh = $this->sessions->startForToken($token);
        self::assertIsString($refresh);

        return $refresh;
    }

    private function claims(string $token): array
    {
        return $this->tokens->verifyAnyTenant($token);
    }

    public function testRefreshRotatesAndReuseRevokesTheWholeFamily(): void
    {
        $first = $this->login();
        $r = $this->sessions->refresh($first);
        self::assertSame('ok', $r['status']);
        self::assertSame('a.example', $this->claims($r['token'])['tenant']);
        self::assertNotSame($first, $r['refresh_token']);

        // the rotated token is replayed (stolen copy): denied, and the legitimate new token dies with it
        self::assertSame('denied', $this->sessions->refresh($first)['status']);
        self::assertSame('denied', $this->sessions->refresh($r['refresh_token'])['status']);
        self::assertSame('session.reuse', end($this->repo->audits)['action']);
    }

    public function testRefreshCanMoveToAnotherLinkedTenantOrCompanyButNeverToAForeignOne(): void
    {
        $r = $this->sessions->refresh($this->login(), 'b.example', 2);
        self::assertSame('ok', $r['status']);
        self::assertSame('b.example', $this->claims($r['token'])['tenant']);
        self::assertSame(2, $this->claims($r['token'])['company']);

        $denied = $this->sessions->refresh($r['refresh_token'], 'c.example');
        self::assertSame('denied', $denied['status']);
        // a denied target does not burn the session
        self::assertSame('ok', $this->sessions->refresh($r['refresh_token'])['status']);
    }

    public function testRevokedLinkOrDisabledIdentityStopsTheSessionAtTheNextRefresh(): void
    {
        $refresh = $this->login();
        $this->repo->setLinkStatus('a.example', 10, 'revoked');
        self::assertSame('denied', $this->sessions->refresh($refresh)['status']);

        $this->repo->setLinkStatus('a.example', 10, 'active');
        $other = $this->login();
        $this->repo->disableIdentity($this->ana);
        self::assertSame('denied', $this->sessions->refresh($other)['status']);
    }

    public function testHandoffOnlyToAllowlistedReturnAndCodeWorksOnceWithTheSameRedirect(): void
    {
        $sso = $this->login();
        $back = 'https://manager.a.example/sso/callback';
        foreach (['https://evil.example/cb', 'http://manager.a.example/cb', 'https://manager.a.example@evil.example/', 'https://manager.a.example/cb#x', 'javascript:alert(1)'] as $bad) {
            self::assertSame('denied', $this->sessions->handoff($sso, $bad)['status'], $bad);
        }
        $h = $this->sessions->handoff($sso, $back);
        self::assertSame('ok', $h['status']);
        self::assertSame(60, $h['expires_in']);

        self::assertSame('denied', $this->sessions->exchange($h['code'], 'https://manager.a.example/other')['status']);
        // the wrong redirect consumed it: a code is single use whatever happens
        self::assertSame('denied', $this->sessions->exchange($h['code'], $back)['status']);

        $h2 = $this->sessions->handoff($sso, $back);
        $app = $this->sessions->exchange($h2['code'], $back);
        self::assertSame('ok', $app['status']);
        self::assertSame('a.example', $this->claims($app['token'])['tenant']);
        self::assertSame('denied', $this->sessions->exchange($h2['code'], $back)['status']);

        // the app family is its own: refreshing it works and it cannot mint handoff codes
        self::assertSame('denied', $this->sessions->handoff($app['refresh_token'], $back)['status']);
        self::assertSame('ok', $this->sessions->refresh($app['refresh_token'])['status']);
    }

    public function testLocalAndConfiguredReturnHosts(): void
    {
        self::assertTrue($this->sessions->isAllowedReturn('http://localhost:8081/sso/callback'));
        self::assertTrue($this->sessions->isAllowedReturn('https://dev.example/sso/callback'));
        self::assertFalse($this->sessions->isAllowedReturn('http://dev.example/sso/callback'));
        self::assertFalse($this->sessions->isAllowedReturn('https://unknown.example/'));
    }

    public function testLocalLogoutEndsOnlyThisAppAndCentralLogoutEndsEverySession(): void
    {
        $sso = $this->login();
        $back = 'https://manager.a.example/sso/callback';
        $app = $this->sessions->exchange($this->sessions->handoff($sso, $back)['code'], $back);

        self::assertSame(['status' => 'ok'], $this->sessions->logout($app['refresh_token'], false));
        self::assertSame('denied', $this->sessions->refresh($app['refresh_token'])['status']);
        $sso2 = $this->sessions->refresh($sso)['refresh_token'];

        $app2 = $this->sessions->exchange($this->sessions->handoff($sso2, $back)['code'], $back);
        $this->sessions->logout($app2['refresh_token'], true);
        self::assertSame('denied', $this->sessions->refresh($sso2)['status']);
        self::assertSame('denied', $this->sessions->refresh($app2['refresh_token'])['status']);
        self::assertSame(['status' => 'ok'], $this->sessions->logout('unknown', true)); // no oracle
    }

    public function testControllerStatusCodesAndNoStore(): void
    {
        $controller = new SsoSessionController($this->sessions);
        $json = static fn (array $b): Request => Request::create('/x', 'POST', [], [], [], ['CONTENT_TYPE' => 'application/json'], json_encode($b));

        $ok = $controller->refresh($json(['refresh_token' => $this->login()]));
        self::assertSame(200, $ok->getStatusCode());
        self::assertStringContainsString('no-store', (string) $ok->headers->get('Cache-Control'));
        self::assertSame(401, $controller->refresh($json(['refresh_token' => 'nope']))->getStatusCode());
        self::assertSame(403, $controller->handoff($json(['refresh_token' => $this->login(), 'redirect_uri' => 'https://evil.example/']))->getStatusCode());
        self::assertSame(403, $controller->exchange($json(['code' => 'nope', 'redirect_uri' => 'https://manager.a.example/']))->getStatusCode());
        self::assertSame(200, $controller->logout($json([]))->getStatusCode());

        $check = static fn (string $uri): string => json_decode((string) $controller->returnCheck(Request::create('/sso/return-check', 'GET', ['redirect_uri' => $uri]))->getContent(), true)['status'];
        self::assertSame('allowed', $check('https://manager.a.example/sso/callback'));
        self::assertSame('blocked', $check('https://evil.example/'));
    }
}
