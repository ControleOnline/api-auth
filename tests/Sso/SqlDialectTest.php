<?php

namespace App\Tests\Sso;

use App\Sso\SqlDialect;
use App\Sso\SsoRepository;
use App\Sso\SsoSchema;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Platforms\MySQL80Platform;
use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use PHPUnit\Framework\TestCase;

/**
 * api-auth#18: Postgres (staging/production) keeps its statements byte for byte; the dev MySQL gets its twins.
 * The SQL each platform receives is captured from a mocked connection.
 */
final class SqlDialectTest extends TestCase
{
    /** @var list<string> */
    private array $sql = [];
    /** @var list<array<string,mixed>> */
    private array $params = [];

    private function repository(bool $mysql): SsoRepository
    {
        $this->sql = [];
        $connection = $this->createStub(Connection::class);
        $connection->method('getDatabasePlatform')->willReturn($mysql ? new MySQL80Platform() : new PostgreSQLPlatform());
        $capture = function (string $sql, array $params = []): int {
            $this->sql[] = $sql;
            $this->params[] = $params;

            return 1;
        };
        $connection->method('executeStatement')->willReturnCallback($capture);
        $connection->method('fetchOne')->willReturnCallback(function (string $sql): string {
            $this->sql[] = $sql;

            return '3';
        });
        $connection->method('fetchAssociative')->willReturnCallback(function (string $sql): array|false {
            $this->sql[] = $sql;
            if (str_contains($sql, 'FROM sso_session')) {
                return ['id' => 1, 'identity_id' => 'i', 'family' => 'f', 'tenant_host' => 'h', 'company_id' => null, 'client' => 'app',
                    'used_at' => null, 'revoked_at' => null, 'expired' => 0, 'family_expires_at' => '2027-01-02 13:00:00.000000'];
            }
            if (str_contains($sql, 'FROM sso_handoff')) {
                return ['identity_id' => 'i', 'redirect_uri' => 'https://a.example/cb', 'tenant_host' => 'h', 'company_id' => '7'];
            }

            return false;
        });
        $connection->method('transactional')->willReturnCallback(static fn (\Closure $f): mixed => $f());
        $connection->method('lastInsertId')->willReturn('9');

        return new SsoRepository($connection);
    }

    public function testTranslateOnlyRewritesNowAndTextCasts(): void
    {
        self::assertSame(
            'UPDATE t SET at = NOW(6) WHERE id = :id AND x = \'now\'',
            SqlDialect::translate('UPDATE t SET at = now() WHERE id::text = :id AND x = \'now\'')
        );
    }

    public function testUuidIsVersion4(): void
    {
        self::assertMatchesRegularExpression('/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/', SqlDialect::uuid());
        self::assertNotSame(SqlDialect::uuid(), SqlDialect::uuid());
    }

    public function testPostgresStatementsAreUnchanged(): void
    {
        $repo = $this->repository(false);
        $repo->upsertLink('id', 'T.example', null, 1, null, null, 'admin');
        $repo->hit('bucket', 300);
        $repo->findIdentityById('id');
        $repo->setDefault('id', 'h');

        self::assertStringContainsString('ON CONFLICT (identity_id, tenant_host, legacy_user_id) DO NOTHING', $this->sql[0]);
        self::assertStringContainsString('RETURNING hits', $this->sql[1]);
        self::assertStringContainsString('WHERE id::text = :id', $this->sql[2]);
        self::assertStringContainsString('WHERE id = (SELECT id FROM sso_tenant_link', $this->sql[4]);
        foreach ($this->sql as $sql) {
            self::assertStringNotContainsString('NOW(6)', $sql);
            self::assertStringNotContainsString('DUPLICATE KEY', $sql);
        }
    }

    public function testMysqlGetsTwinsWithoutPostgresOnlySyntax(): void
    {
        $repo = $this->repository(true);
        $repo->upsertLink('id', 'h', null, 1, null, null, 'admin');
        $repo->replaceCompanyLinks('h', 1, [['people_id' => 2, 'role' => 'admin']]);
        $repo->replaceDomains('h', [['domain' => 'a.example', 'people_id' => 1, 'company_name' => null, 'domain_type' => 'app', 'app_type' => null, 'api_domain' => null, 'theme' => ['x' => 1]]]);
        self::assertSame(3, $repo->hit('bucket', 300));
        $repo->purgeRateLimits(600);
        $repo->findIdentityById('id');
        $repo->setDefault('id', 'h');
        $repo->revoke('id', 'h', 'actor');
        $repo->addVerifiedEmail('id', 'a@example.com', 'self');
        self::assertSame(9, $repo->requestMerge('t', 's', null, 'dispute'));
        $repo->mergeIdentities('s', 't');
        $repo->setLegacyUserStatus('h', 1, 'active');
        $repo->updateLegacyUserProfile('h', 1, 5, null);
        $id = $repo->createIdentity('a@example.com', 'auth', false);

        self::assertMatchesRegularExpression('/^[0-9a-f-]{36}$/', $id, 'MySQL ids are generated in PHP');
        foreach ($this->sql as $sql) {
            foreach (['ON CONFLICT', 'RETURNING', 'make_interval', 'jsonb', '::', 'now()', ' USING ', 'CAST('] as $pg) {
                self::assertStringNotContainsString($pg, $sql, $sql);
            }
        }
    }

    public function testMysqlCentralSessionTimesAreUtcAndHandoffIsSingleUse(): void
    {
        $repo = $this->repository(true);
        $repo->createSession(['identity_id' => 'i', 'family' => 'f', 'token_hash' => 'h', 'tenant_host' => 'h', 'company_id' => null,
            'client' => 'app', 'expires_at' => '2027-01-02T10:00:00Z', 'family_expires_at' => '2027-01-09T10:00:00Z']);
        self::assertSame('2027-01-02 10:00:00', $this->params[0]['expires_at']);
        self::assertSame('2027-01-09 10:00:00', $this->params[0]['family_expires_at']);

        $session = $repo->findSession('h');
        self::assertSame('2027-01-02T13:00:00Z', $session['family_expires_at'], 'MySQL DATETIME is read back as UTC');
        self::assertFalse($session['expired']);

        $handoff = $repo->consumeHandoff('code');
        self::assertSame(7, $handoff['company_id']);
        self::assertStringContainsString('FOR UPDATE', $this->sql[2]);
        self::assertStringStartsWith('UPDATE sso_handoff SET used_at = NOW(6)', $this->sql[3]);
    }

    public function testMysqlSchemaCoversEveryTableWithoutPostgresTypes(): void
    {
        $mysql = implode("\n", SsoSchema::mysql());
        preg_match_all('/CREATE TABLE IF NOT EXISTS (\w+)/', implode("\n", SsoSchema::SQL), $pg);
        foreach ($pg[1] as $table) {
            self::assertStringContainsString('CREATE TABLE IF NOT EXISTS ' . $table . ' (', $mysql, $table . ' missing on MySQL');
        }
        foreach (['gen_random_uuid', 'timestamptz', 'jsonb', 'bigserial', 'plpgsql', 'ON CONFLICT', '::', ' uuid '] as $pgOnly) {
            self::assertStringNotContainsString($pgOnly, $mysql);
        }
        foreach ([true, false] as $isMysql) {
            self::assertCount(2, SsoSchema::localIdentity($isMysql));
        }
        self::assertStringContainsString("REGEXP '^[a-z0-9]", $mysql, 'the e-mail rule is enforced by the dev database too');
    }

    /** co_dev is MySQL 5.7, which ignores CHECK: every named CHECK needs its trigger twin (DBA, api-auth#18). */
    public function testEveryMysqlCheckIsAlsoEnforcedByTriggers(): void
    {
        $mysql = implode("\n", SsoSchema::mysql());
        preg_match_all('/CONSTRAINT (\w+) CHECK/', $mysql, $checks);
        self::assertNotEmpty($checks[1]);
        foreach ($checks[1] as $check) {
            self::assertStringContainsString("'check constraint " . $check . " violated'", $mysql, $check . ' has no trigger twin');
        }
        preg_match_all('/CREATE TRIGGER (\w+) BEFORE (INSERT|UPDATE) ON (\w+) FOR EACH ROW BEGIN .*END$/m', $mysql, $triggers);
        self::assertCount(12, $triggers[1]);
        foreach ($triggers[1] as $trigger) {
            self::assertStringContainsString('DROP TRIGGER IF EXISTS ' . $trigger, $mysql, 'trigger install must be idempotent');
        }
        self::assertStringContainsString("SIGNAL SQLSTATE '23514'", $mysql, 'same SQLSTATE as a Postgres CHECK violation');
        self::assertStringContainsString('STRICT_ALL_TABLES', \App\Sso\MysqlUtcSessionMiddleware::SQL_MODE);
    }
}
