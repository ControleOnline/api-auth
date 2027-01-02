<?php

namespace App\Tests\Sso;

use App\Sso\IdentityProviderFactory;
use App\Sso\LocalAdminClient;
use App\Sso\LocalEmailOtpClient;
use App\Sso\LocalPasswordClient;
use App\Sso\SsoDevSeedCommand;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;
use Symfony\Contracts\HttpClient\HttpClientInterface;

/** Local identity provider of the dev environment (api-auth#18): fail-closed selection, passwords, OTP, admin. */
final class LocalIdentityProviderTest extends TestCase
{
    private InMemoryLocalIdentityStore $store;
    private AbstractLogger $logger;

    protected function setUp(): void
    {
        $this->store = new InMemoryLocalIdentityStore();
        $this->logger = new class extends AbstractLogger {
            /** @var list<array{string,array}> */
            public array $records = [];

            public function log($level, \Stringable|string $message, array $context = []): void
            {
                $this->records[] = [(string) $message, $context];
            }
        };
    }

    public function testSupabaseIsTheDefaultAndAlwaysAllowed(): void
    {
        IdentityProviderFactory::assertAllowed('', '0', 'https://x.supabase.co', 'anon', 'service');
        IdentityProviderFactory::assertAllowed('supabase', '1', '', '', '');
        $this->addToAssertionCount(2);
    }

    public function testLocalNeedsTheExplicitDevOptIn(): void
    {
        $this->expectException(\LogicException::class);
        IdentityProviderFactory::assertAllowed('local', '0', '', '', '');
    }

    public function testLocalRefusesAHostWithSupabaseCredentials(): void
    {
        foreach ([['https://x.supabase.co', '', ''], ['', 'anon', ''], ['', '', 'service']] as [$url, $anon, $service]) {
            try {
                IdentityProviderFactory::assertAllowed('local', '1', $url, $anon, $service);
                self::fail('local must not boot next to Supabase credentials');
            } catch (\LogicException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testUnknownProviderIsRefused(): void
    {
        $this->expectException(\LogicException::class);
        IdentityProviderFactory::assertAllowed('ldap', '1', '', '', '');
    }

    public function testFactoryBuildsLocalClientsOnlyWhenLocal(): void
    {
        $http = $this->createStub(HttpClientInterface::class);
        $local = new IdentityProviderFactory($http, $this->store, $this->logger, 'local', '1', '', '', '');
        self::assertTrue($local->isLocal());
        self::assertInstanceOf(LocalPasswordClient::class, $local->passwords());
        self::assertInstanceOf(LocalEmailOtpClient::class, $local->otp());
        self::assertInstanceOf(LocalAdminClient::class, $local->admin());

        $supabase = new IdentityProviderFactory($http, $this->store, $this->logger, 'supabase', '0', 'https://x.supabase.co', 'a', 's');
        self::assertFalse($supabase->isLocal());
        self::assertNotInstanceOf(LocalPasswordClient::class, $supabase->passwords());
        self::assertNotInstanceOf(LocalEmailOtpClient::class, $supabase->otp());
        self::assertNotInstanceOf(LocalAdminClient::class, $supabase->admin());
    }

    public function testPasswordIsHashedAndChecked(): void
    {
        $admin = new LocalAdminClient($this->store, $this->logger);
        $id = $admin->inviteUser('ana@example.com');
        self::assertNull($this->store->credentialById($id)['password_hash'], 'an invite has no password yet');

        $passwords = new LocalPasswordClient($this->store);
        self::assertNull($passwords->verify('email', 'ana@example.com', 'anything'));

        $admin->updatePassword($id, 'correct horse');
        self::assertNotSame('correct horse', $this->store->credentialById($id)['password_hash']);
        self::assertSame($id, $passwords->verify('email', 'ana@example.com', 'correct horse'));
        self::assertNull($passwords->verify('email', 'ana@example.com', 'wrong'));
        self::assertNull($passwords->verify('email', 'nobody@example.com', 'correct horse'));
        self::assertNull($passwords->verify('phone', '5511999999999', 'correct horse'));
    }

    public function testInviteIsIdempotentAndTechnicalUsersNeedTheTechnicalDomain(): void
    {
        $admin = new LocalAdminClient($this->store, $this->logger);
        self::assertSame($admin->inviteUser('ana@example.com'), $admin->inviteUser('ANA@example.com '));

        $technical = $admin->createTechnicalUser('joao.t1@usuarios.controleonline.com', 'tenant-pass');
        self::assertSame($technical, (new LocalPasswordClient($this->store))->verify('email', 'joao.t1@usuarios.controleonline.com', 'tenant-pass'));

        $this->expectException(\InvalidArgumentException::class);
        $admin->createTechnicalUser('ana2@example.com', 'x');
    }

    public function testUnknownAccountUsesAConstantBcryptDecoyAndNeverThrows(): void
    {
        $info = password_get_info(LocalPasswordClient::DECOY_HASH);
        self::assertSame(PASSWORD_BCRYPT, $info['algo']);
        self::assertSame(password_get_info(password_hash('x', PASSWORD_DEFAULT))['options']['cost'], $info['options']['cost'], 'decoy cost must match real hashes');

        $passwords = new LocalPasswordClient($this->store);
        foreach (['x', "a\0b", "\0", str_repeat('p', 100)] as $password) {
            self::assertNull($passwords->verify('email', 'nobody@example.com', $password));
        }
    }

    public function testPasswordsWithANulByteAreRefusedBeforeHashing(): void
    {
        $admin = new LocalAdminClient($this->store, $this->logger);
        $id = $admin->inviteUser('ana@example.com');
        try {
            $admin->updatePassword($id, "correct\0horse");
            self::fail('a NUL byte must be refused');
        } catch (\InvalidArgumentException) {
            self::assertNull($this->store->credentialById($id)['password_hash']);
        }

        $this->expectException(\InvalidArgumentException::class);
        $admin->createTechnicalUser('joao.t1@usuarios.controleonline.com', "tenant\0pass");
    }

    public function testUpdatePasswordOfAnUnknownUserFails(): void
    {
        $this->expectException(\RuntimeException::class);
        (new LocalAdminClient($this->store, $this->logger))->updatePassword('00000000-0000-4000-8000-000000000000', 'x');
    }

    public function testOtpIsHashedSingleUseAndGoesToTheLogOnly(): void
    {
        $otp = new LocalEmailOtpClient($this->store, $this->logger);
        self::assertTrue($otp->sendCode('Ana@Example.com'));
        $code = (string) $this->logger->records[0][1]['code'];
        self::assertMatchesRegularExpression('/^\d{6}$/', $code);
        self::assertNotSame($code, $this->store->otp('ana@example.com')['code_hash']);

        self::assertFalse($otp->verifyCode('other@example.com', $code));
        self::assertTrue($otp->verifyCode('ana@example.com', $code));
        self::assertFalse($otp->verifyCode('ana@example.com', $code), 'single use');
    }

    public function testOtpExpiresAndLocksAfterTooManyTries(): void
    {
        $otp = new LocalEmailOtpClient($this->store, $this->logger);
        $otp->sendCode('ana@example.com');
        $code = (string) $this->logger->records[0][1]['code'];
        $wrong = $code === '000000' ? '111111' : '000000';
        for ($i = 0; $i < LocalEmailOtpClient::MAX_ATTEMPTS; ++$i) {
            self::assertFalse($otp->verifyCode('ana@example.com', $wrong));
        }
        self::assertFalse($otp->verifyCode('ana@example.com', $code), 'locked after too many wrong codes');

        $otp->sendCode('bia@example.com');
        $code = (string) $this->logger->records[1][1]['code'];
        $this->store->otps['bia@example.com']['expires_at'] = time() - 1;
        self::assertFalse($otp->verifyCode('bia@example.com', $code), 'expired');
        self::assertFalse($otp->verifyCode('bia@example.com', 'abc123'));
    }

    public function testSeedLinksMustNameASeededIdentity(): void
    {
        self::assertSame(['qa.admin' => 12, 'qa.user' => 7], SsoDevSeedCommand::parseLinks(['qa.admin:12', 'qa.user:7']));
        self::assertSame([], SsoDevSeedCommand::parseLinks([]));
        self::assertNull(SsoDevSeedCommand::parseLinks(['someone:12']));
        self::assertNull(SsoDevSeedCommand::parseLinks(['qa.admin:0']));
        self::assertNull(SsoDevSeedCommand::parseLinks(['qa.admin']));
    }
}
