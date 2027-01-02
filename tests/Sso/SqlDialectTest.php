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

    private function repository(bool $mysql): SsoRepository
    {
        $this->sql = [];
        $connection = $this->createStub(Connection::class);
        $connection->method('getDatabasePlatform')->willReturn($mysql ? new MySQL80Platform() : new PostgreSQLPlatform());
        $capture = function (string $sql): int {
            $this->sql[] = $sql;

            return 1;
        };
        $connection->method('executeStatement')->willReturnCallback($capture);
        $connection->method('fetchOne')->willReturnCallback(function (string $sql): string {
            $this->sql[] = $sql;

            return '3';
        });
        $connection->method('fetchAssociative')->willReturnCallback(function (string $sql): false {
            $this->sql[] = $sql;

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
}
