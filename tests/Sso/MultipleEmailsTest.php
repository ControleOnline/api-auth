<?php

namespace App\Tests\Sso;

use App\Sso\CentralToken;
use App\Sso\IdentityEmailService;
use App\Sso\SsoService;
use App\Sso\SupabaseAdminClient;
use PHPUnit\Framework\TestCase;

/**
 * api-auth#5 (Luiz 28/12): one natural person, one ID, N verified e-mails. Proof: Luiz with
 * luiz.kim@controleonline.com, luiz.kim@jaguncos.com.br and luizkim@gmail.com logs in with the 3 and always
 * lands on the same ID and the same tenants. An address of another person only joins through an approved dispute.
 */
final class MultipleEmailsTest extends TestCase
{
    private const TICKET_SECRET = 'ticket-secret-ticket-secret-ticket-s';
    private const MAIN = 'luiz.kim@controleonline.com';
    private const JAGUNCOS = 'luiz.kim@jaguncos.com.br';
    private const GMAIL = 'luizkim@gmail.com';

    private InMemorySsoRepository $repo;
    private CentralToken $tokens;
    private FakeOtp $otp;
    private SsoService $sso;
    private IdentityEmailService $emails;
    private string $luiz;
    private string $gmailIdentity;

    protected function setUp(): void
    {
        $this->repo = new InMemorySsoRepository();
        $this->tokens = new CentralToken('token-secret-token-secret-token-secret');
        $this->otp = new FakeOtp();
        $passwords = new FakePasswords([self::MAIN . '|senha-luiz' => 'auth-luiz', self::GMAIL . '|senha-gmail' => 'auth-gmail']);
        $this->sso = new SsoService($this->repo, $passwords, $this->tokens, new CentralToken(self::TICKET_SECRET, 300));
        $this->emails = new IdentityEmailService($this->repo, $passwords, $this->tokens, $this->otp);

        $this->luiz = $this->repo->createIdentity(self::MAIN, 'auth-luiz', false);
        $this->repo->upsertLink($this->luiz, 'a.example', '1', 10, 100, null, 'owner');
        // the gmail address came from another tenant and became a separate identity with its own password
        $this->gmailIdentity = $this->repo->createIdentity(self::GMAIL, 'auth-gmail', false);
        $this->repo->upsertLink($this->gmailIdentity, 'b.example', '2', 20, 500, null, 'manager');
    }

    private function token(string $identity = ''): string
    {
        return $this->tokens->issue($identity ?: $this->luiz, 'a.example', 'owner', 10, null, 100, true);
    }

    /** @return array{0:string,1:list<string>} identity id + tenants reached by a login */
    private function loginAs(string $email, string $password): array
    {
        $r = $this->sso->login($email, $password);
        self::assertContains($r['status'], ['ok', 'choose'], $email);
        $sub = $r['status'] === 'choose'
            ? (new CentralToken(self::TICKET_SECRET, 300))->verify($r['ticket'], '_select')['sub']
            : $this->tokens->verifyAnyTenant($r['token'])['sub'];

        return [$sub, array_column($r['tenants'], 'tenant_host')];
    }

    private function addJaguncos(): void
    {
        self::assertSame('sent', $this->emails->startAdd($this->token(), self::JAGUNCOS)['status']);
        self::assertSame('added', $this->emails->confirmAdd($this->token(), self::JAGUNCOS, FakeOtp::CODE)['status']);
    }

    private function claimGmail(): void
    {
        self::assertSame('sent', $this->emails->startAdd($this->token(), self::GMAIL)['status']);
        $r = $this->emails->confirmAdd($this->token(), self::GMAIL, FakeOtp::CODE);
        self::assertSame('review', $r['status']);
        self::assertSame('applied', $this->emails->decideMerge($r['merge_request'], 'approve', 'suporte:luiz')['status']);
    }

    public function testUserWithThreeEmailsLogsInWithAllOfThemAndLandsOnTheSameIdAndTenants(): void
    {
        $this->addJaguncos();
        $this->claimGmail();

        $seen = [
            $this->loginAs(self::MAIN, 'senha-luiz'),
            $this->loginAs(self::JAGUNCOS, 'senha-luiz'), // added address: the person's credential
            $this->loginAs(self::GMAIL, 'senha-gmail'),   // merged account: keeps its own password, nothing breaks
        ];
        foreach ($seen as [$sub, $tenants]) {
            self::assertSame($this->luiz, $sub);
            self::assertSame(['a.example', 'b.example'], $tenants);
        }
        self::assertSame([self::MAIN, self::JAGUNCOS, self::GMAIL], array_column($this->emails->list($this->token())['emails'], 'email'));
        // the old identity is disabled: its sessions stop working
        self::assertSame('denied', $this->emails->list($this->token($this->gmailIdentity))['status']);
    }

    public function testAddingAnAddressNeedsTheCodeSentToIt(): void
    {
        self::assertSame('denied', $this->emails->confirmAdd($this->token(), self::JAGUNCOS, FakeOtp::CODE)['status']); // never sent
        $this->emails->startAdd($this->token(), self::JAGUNCOS);
        self::assertSame('denied', $this->emails->confirmAdd($this->token(), self::JAGUNCOS, '000000')['status']);
        self::assertSame('denied', $this->sso->login(self::JAGUNCOS, 'senha-luiz')['status']);
        self::assertSame('invalid', $this->emails->startAdd($this->token(), 'x.1@usuarios.controleonline.com')['status']);
        self::assertSame('denied', $this->emails->startAdd('garbage', self::JAGUNCOS)['status']);
        self::assertSame('exists', $this->emails->startAdd($this->token(), self::MAIN)['status']);
    }

    public function testAddressOfAnotherPersonNeverMovesWithoutAnApprovedDispute(): void
    {
        $this->emails->startAdd($this->token(), self::GMAIL);
        $r = $this->emails->confirmAdd($this->token(), self::GMAIL, FakeOtp::CODE);
        self::assertSame('review', $r['status']);
        self::assertSame($this->gmailIdentity, $this->loginAs(self::GMAIL, 'senha-gmail')[0]); // still the other person
        self::assertSame($r['merge_request'], $this->emails->confirmAdd($this->token(), self::GMAIL, FakeOtp::CODE)['merge_request']); // no duplicate request
        self::assertSame('invalid', $this->emails->decideMerge($r['merge_request'], 'approve', '')['status']); // needs an actor
        self::assertSame('rejected', $this->emails->decideMerge($r['merge_request'], 'reject', 'suporte')['status']);
        self::assertSame('invalid', $this->emails->decideMerge($r['merge_request'], 'approve', 'suporte')['status']); // closed
        self::assertSame($this->gmailIdentity, $this->loginAs(self::GMAIL, 'senha-gmail')[0]);
    }

    public function testPrimaryChangeAndRemovalNeedReauthentication(): void
    {
        $this->addJaguncos();
        self::assertSame('denied', $this->emails->setPrimary($this->token(), self::JAGUNCOS, 'wrong')['status']);
        self::assertSame('ok', $this->emails->setPrimary($this->token(), self::JAGUNCOS, 'senha-luiz')['status']);
        self::assertTrue($this->emails->list($this->token())['emails'][0]['is_primary']);
        self::assertSame(self::JAGUNCOS, $this->emails->list($this->token())['emails'][0]['email']);
        // the password did not change: both addresses still log in with it
        self::assertSame($this->luiz, $this->loginAs(self::JAGUNCOS, 'senha-luiz')[0]);
        self::assertSame($this->luiz, $this->loginAs(self::MAIN, 'senha-luiz')[0]);
        self::assertSame('denied', $this->emails->setPrimary($this->token(), self::GMAIL, 'senha-luiz')['status']); // not hers

        self::assertSame('denied', $this->emails->remove($this->token(), self::JAGUNCOS, 'senha-luiz')['status']); // primary
        self::assertSame('denied', $this->emails->remove($this->token(), self::MAIN, 'senha-luiz')['status']);     // holds the password
        $this->emails->setPrimary($this->token(), self::MAIN, 'senha-luiz');
        self::assertSame('denied', $this->emails->remove($this->token(), self::JAGUNCOS, 'wrong')['status']);
        self::assertSame('ok', $this->emails->remove($this->token(), self::JAGUNCOS, 'senha-luiz')['status']);
        self::assertSame('denied', $this->sso->login(self::JAGUNCOS, 'senha-luiz')['status']);
    }

    public function testRecoveryWorksThroughAnyVerifiedAddressAndRevealsNothing(): void
    {
        $this->addJaguncos();
        $this->claimGmail();
        $admin = $this->createMock(SupabaseAdminClient::class);
        $admin->expects(self::exactly(2))->method('updatePassword')->willReturnCallback(function (string $id, string $pw): void {
            self::assertContains([$id, $pw], [['auth-luiz', 'nova-senha-1'], ['auth-gmail', 'nova-senha-2']]);
        });
        $emails = new IdentityEmailService($this->repo, new FakePasswords([]), $this->tokens, $this->otp, $admin);
        $this->otp->sent = [];

        self::assertSame('sent', $emails->startRecovery('ninguem@x.com')['status']);
        self::assertSame([], $this->otp->sent); // unknown address: same answer, no code
        self::assertSame('sent', $emails->startRecovery(self::JAGUNCOS)['status']);
        self::assertSame('denied', $emails->confirmRecovery(self::JAGUNCOS, '000000', 'nova-senha-1')['status']);
        self::assertSame('invalid', $emails->confirmRecovery(self::JAGUNCOS, FakeOtp::CODE, 'curta')['status']);
        self::assertSame('ok', $emails->confirmRecovery(self::JAGUNCOS, FakeOtp::CODE, 'nova-senha-1')['status']); // person's credential
        $emails->startRecovery(self::GMAIL);
        self::assertSame('ok', $emails->confirmRecovery(self::GMAIL, FakeOtp::CODE, 'nova-senha-2')['status']);    // its own credential
    }
}
