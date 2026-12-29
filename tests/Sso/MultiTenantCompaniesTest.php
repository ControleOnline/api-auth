<?php

namespace App\Tests\Sso;

use App\Sso\CentralToken;
use App\Sso\LoginRateLimiter;
use App\Sso\SsoController;
use App\Sso\SsoService;
use App\Sso\SupabasePasswordClient;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;

/**
 * api-auth#5 homologation (Luiz 28/12): one natural person linked to 2 tenants lists the companies of both,
 * switches currentCompany to the other tenant (tenant + token + API) and never sees a company she is not
 * linked to. mainCompany is the company of the accessed domain and does not follow the selection.
 */
final class MultiTenantCompaniesTest extends TestCase
{
    private const TOKEN_SECRET = 'token-secret-token-secret-token-secret';
    private const CONTROL_KEY = 'control-plane-key-control-plane-key-0001';

    private InMemorySsoRepository $repo;
    private SsoService $sso;
    private CentralToken $tokens;
    private string $ana;
    private string $bob;

    protected function setUp(): void
    {
        $this->repo = new InMemorySsoRepository();
        $this->tokens = new CentralToken(self::TOKEN_SECRET);
        $this->sso = new SsoService($this->repo, $this->createStub(SupabasePasswordClient::class), $this->tokens, new CentralToken('ticket-secret-ticket-secret-ticket-s', 300));

        $this->ana = $this->repo->createIdentity('ana@x.com', 'auth-ana', false);
        $this->repo->upsertLink($this->ana, 'a.example', '1', 10, 100, null, 'manager');
        $this->repo->upsertLink($this->ana, 'b.example', '2', 20, 200, null, 'employee');
        $this->bob = $this->repo->createIdentity('bob@x.com', 'auth-bob', false);
        $this->repo->upsertLink($this->bob, 'b.example', '2', 30, 300, null, 'owner');

        $this->repo->replaceCompanyLinks('a.example', 10, [['people_id' => 1, 'role' => 'manager']]);
        $this->repo->replaceCompanyLinks('b.example', 20, [['people_id' => 2, 'role' => 'employee']]);
        $this->repo->replaceCompanyLinks('b.example', 30, [['people_id' => 900, 'role' => 'owner']]);

        self::assertSame('ok', $this->sso->syncDomains(['tenant_host' => 'a.example', 'domains' => [
            ['domain' => 'app.a.example', 'people_id' => 1, 'company_name' => 'Empresa A', 'domain_type' => 'app', 'app_type' => 'MANAGER', 'api_domain' => 'api.a.example', 'theme' => ['primary' => '#111']],
        ]])['status']);
        self::assertSame('ok', $this->sso->syncDomains(['tenant_host' => 'b.example', 'domains' => [
            ['domain' => 'app.b.example', 'people_id' => 2, 'company_name' => 'Empresa B', 'domain_type' => 'APP', 'app_type' => 'MANAGER', 'api_domain' => 'api.b.example'],
            ['domain' => 'app.bob.example', 'people_id' => 900, 'company_name' => 'Empresa do Bob', 'domain_type' => 'APP', 'api_domain' => 'api.b.example'],
        ]])['status']);
    }

    private function anaToken(string $tenant = 'a.example'): string
    {
        return $this->tokens->issue($this->ana, $tenant, 'manager', 10, null, 100, true);
    }

    public function testPersonWithTwoTenantsListsCompaniesOfBothWithDomainsAndNoForeignCompany(): void
    {
        $r = $this->sso->companies($this->anaToken());
        self::assertSame('ok', $r['status']);
        self::assertSame(['tenant' => 'a.example', 'company' => null], $r['current']);
        $list = array_map(static fn (array $c): string => $c['tenant'] . '#' . $c['company_id'], $r['companies']);
        self::assertSame(['a.example#1', 'b.example#2'], $list);
        self::assertSame('app.a.example', $r['companies'][0]['domains'][0]['domain']);
        self::assertSame('api.b.example', $r['companies'][1]['domains'][0]['api_domain']);
        self::assertSame('Empresa B', $r['companies'][1]['name']);
        self::assertStringNotContainsString('900', json_encode($r['companies'])); // Bob's company never leaks
        self::assertStringNotContainsString('bob', json_encode($r['companies']));
    }

    public function testSwitchToTheOtherTenantIssuesThatTenantsTokenAndApi(): void
    {
        $s = $this->sso->switchCompany($this->anaToken(), 'b.example', 2);
        self::assertSame('ok', $s['status']);
        self::assertSame('b.example', $s['tenant']);
        self::assertSame('api.b.example', $s['company']['domains'][0]['api_domain']);
        $claims = $this->tokens->verify($s['token'], 'b.example');
        self::assertSame([$this->ana, 2, 20, 200, 'employee', true], [$claims['sub'], $claims['company'], $claims['uid'], $claims['people'], $claims['role'], $claims['company_access']]);
        $this->expectException(\DomainException::class);
        $this->tokens->verify($s['token'], 'a.example'); // the new token is not valid in the old tenant
    }

    public function testSwitchWorksBackAndForthWithTheTokenOfEitherTenant(): void
    {
        $toB = $this->sso->switchCompany($this->anaToken(), 'b.example', 2);
        $backToA = $this->sso->switchCompany($toB['token'], 'a.example', 1);
        self::assertSame('ok', $backToA['status']);
        self::assertSame(1, $this->tokens->verify($backToA['token'], 'a.example')['company']);
    }

    public function testSwitchToACompanyWithoutLinkIsDenied(): void
    {
        self::assertSame('denied', $this->sso->switchCompany($this->anaToken(), 'b.example', 900)['status']); // Bob's company
        self::assertSame('denied', $this->sso->switchCompany($this->anaToken(), 'a.example', 2)['status']);   // right id, wrong tenant
        self::assertSame('denied', $this->sso->switchCompany($this->anaToken(), 'c.example', 1)['status']);
        self::assertSame('denied', $this->sso->switchCompany($this->anaToken(), 'a.example', 0)['status']);
    }

    public function testPersistedSelectionIsValidatedAgainstTheLiveList(): void
    {
        // session.mycompany = b.example#2 was valid yesterday; the tenant link to b was revoked since then
        $this->repo->setLinkStatus('b.example', 20, 'revoked');
        self::assertSame('denied', $this->sso->switchCompany($this->anaToken(), 'b.example', 2)['status']);
        $list = $this->sso->companies($this->anaToken())['companies'];
        self::assertSame(['a.example'], array_column($list, 'tenant'));
    }

    public function testReviewLinkGivesNoCompany(): void
    {
        $this->repo->setLinkStatus('b.example', 20, 'review');
        self::assertSame(['a.example'], array_column($this->sso->companies($this->anaToken())['companies'], 'tenant'));
    }

    public function testMainCompanyComesFromTheAccessedDomainAndDoesNotFollowTheSelection(): void
    {
        $toB = $this->sso->switchCompany($this->anaToken(), 'b.example', 2);
        $r = $this->sso->companies($toB['token'], 'APP.A.example');
        self::assertSame(['tenant' => 'b.example', 'company' => 2], $r['current']);
        self::assertSame(['app.a.example', 'a.example', 1, 'MANAGER', ['primary' => '#111']], [$r['main']['domain'], $r['main']['tenant'], $r['main']['company_id'], $r['main']['app_type'], $r['main']['theme']]);
        self::assertNull($this->sso->companies($toB['token'], 'unknown.example')['main']);
        self::assertNull($this->sso->companies($toB['token'], '../etc')['main']);
    }

    public function testInvalidTokensTicketsAndDisabledIdentitiesAreDenied(): void
    {
        self::assertSame('denied', $this->sso->companies('garbage')['status']);
        self::assertSame('denied', $this->sso->companies((new CentralToken('another-secret-another-secret-another'))->issue($this->ana, 'a.example', 'manager'))['status']);
        self::assertSame('denied', $this->sso->companies($this->tokens->issue($this->ana, 'a.example', 'manager', null, time() - 3600))['status']);
        self::assertSame('denied', $this->sso->companies($this->tokens->issue($this->ana, '_select', 'ticket'))['status']);
        $this->repo->disableIdentity($this->ana);
        self::assertSame('denied', $this->sso->companies($this->anaToken())['status']);
        self::assertSame('denied', $this->sso->switchCompany($this->anaToken(), 'a.example', 1)['status']);
    }

    public function testRegisterStoresOnlyOperableCompaniesSoACustomerIsNeverACompany(): void
    {
        $r = $this->sso->register(['tenant_host' => 'a.example', 'legacy_user_id' => 10, 'login' => 'ana@x.com', 'companies' => [
            ['people_id' => 1, 'role' => 'manager'],
            ['people_id' => 5, 'role' => 'customer'],
            ['people_id' => 6, 'role' => 'provider'],
            ['people_id' => 'x', 'role' => 'owner'],
        ]]);
        self::assertSame(['exists', 1], [$r['status'], $r['companies']]);
        $ids = array_column($this->sso->companies($this->anaToken())['companies'], 'company_id');
        self::assertSame([1, 2], $ids);
        self::assertSame('denied', $this->sso->switchCompany($this->anaToken(), 'a.example', 5)['status']);
    }

    public function testDomainProjectionIsWrittenOnlyByTheControlPlaneKey(): void
    {
        $ctl = new SsoController($this->sso, '', null, self::CONTROL_KEY);
        $req = static fn (string $auth, array $body): Request => Request::create('/sso/domains', 'POST', [], [], [], ['HTTP_AUTHORIZATION' => $auth], json_encode($body));
        $body = ['tenant_host' => 'a.example', 'domains' => [['domain' => 'novo.a.example', 'people_id' => 1, 'domain_type' => 'APP']]];
        self::assertSame(401, $ctl->domains($req('', $body))->getStatusCode());
        self::assertSame(401, $ctl->domains($req('Bearer wrong', $body))->getStatusCode());
        self::assertSame(401, (new SsoController($this->sso))->domains($req('Bearer ', $body))->getStatusCode()); // no key configured
        self::assertSame(401, (new SsoController($this->sso, '', null, 'short'))->domains($req('Bearer short', $body))->getStatusCode());
        self::assertSame(422, $ctl->domains($req('Bearer ' . self::CONTROL_KEY, ['tenant_host' => 'a.example', 'domains' => [['domain' => 'bad domain', 'people_id' => 1, 'domain_type' => 'APP']]]))->getStatusCode());
        self::assertSame(200, $ctl->domains($req('Bearer ' . self::CONTROL_KEY, $body))->getStatusCode());
        self::assertNull($this->repo->findDomain('app.a.example')); // the projection of the tenant was replaced
        self::assertSame(1, $this->repo->findDomain('novo.a.example')['people_id']);
    }

    public function testCompaniesAndSwitchEndpointsUseTheBearerToken(): void
    {
        $ctl = new SsoController($this->sso);
        $auth = ['HTTP_AUTHORIZATION' => 'Bearer ' . $this->anaToken()];
        self::assertSame(401, $ctl->companies(Request::create('/sso/companies', 'GET'))->getStatusCode());
        self::assertSame(200, $ctl->companies(Request::create('/sso/companies', 'GET', ['domain' => 'app.b.example'], [], [], $auth))->getStatusCode());
        self::assertSame(403, $ctl->switchCompany(Request::create('/sso/switch', 'POST', [], [], [], $auth, json_encode(['tenant' => 'b.example', 'company' => 900])))->getStatusCode());
        self::assertSame(200, $ctl->switchCompany(Request::create('/sso/switch', 'POST', [], [], [], $auth, json_encode(['tenant' => 'b.example', 'company' => 2])))->getStatusCode());
    }

    public function testLoginIsRateLimitedPerLoginAndAnswers429(): void
    {
        $limiter = new LoginRateLimiter($this->repo);
        $ctl = new SsoController($this->sso, '', $limiter);
        $req = static fn (): Request => Request::create('/sso/login', 'POST', [], [], [], ['REMOTE_ADDR' => '203.0.113.9'], json_encode(['login' => 'ana@x.com', 'password' => 'wrong']));
        for ($i = 0; $i < LoginRateLimiter::MAX_PER_LOGIN; ++$i) {
            self::assertSame(401, $ctl->login($req())->getStatusCode());
        }
        $blocked = $ctl->login($req());
        self::assertSame(429, $blocked->getStatusCode());
        self::assertSame((string) LoginRateLimiter::WINDOW_SECONDS, $blocked->headers->get('Retry-After'));
        // another login from another IP is not affected
        self::assertTrue($limiter->allow('login', '198.51.100.7', 'bob@x.com'));
    }

    public function testRateLimitPerIpCoversSelectAndSwitch(): void
    {
        $limiter = new LoginRateLimiter($this->repo);
        for ($i = 0; $i < LoginRateLimiter::MAX_PER_IP; ++$i) {
            self::assertTrue($limiter->allow('select', '203.0.113.10'));
        }
        self::assertFalse($limiter->allow('select', '203.0.113.10'));
        self::assertTrue($limiter->allow('switch', '203.0.113.10'));
    }
}
