<?php

namespace App\Tests\Sso;

use App\Sso\EmailRule;
use App\Sso\SsoSchema;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class EmailRuleTest extends TestCase
{
    #[DataProvider('valid')]
    public function testValid(string $email): void
    {
        self::assertTrue(EmailRule::isValid($email), $email);
    }

    public static function valid(): array
    {
        return [['ana@x.com'], ['a.b+c@sub.dominio.com.br'], ['joao.3@usuarios.controleonline.com'], ['a_b-c%d@x-y.org']];
    }

    #[DataProvider('invalid')]
    public function testInvalid(?string $email): void
    {
        self::assertFalse(EmailRule::isValid($email), (string) $email);
    }

    public static function invalid(): array
    {
        return [['Ana@x.com'], ['joao'], ['a b@x.com'], [' a@x.com'], ['a..b@x.com'], ['a@x'], ['@x.com'], ['a@.com'], ['a@x..com'], ['.a@x.com'], [''], [null], [str_repeat('a', 65) . '@x.com']];
    }

    public function testNormalizeLowercasesAndTrims(): void
    {
        self::assertSame('ana@x.com', EmailRule::normalize('  ANA@X.com '));
        self::assertNull(EmailRule::normalize('joao'));
    }

    public function testTechnicalEmailIsValidAndNeverARealDomain(): void
    {
        $e = EmailRule::technical('João da Silva', '3');
        self::assertSame('joao-da-silva.3@usuarios.controleonline.com', $e);
        self::assertTrue(EmailRule::isValid($e));
        self::assertTrue(EmailRule::isValid(EmailRule::technical('!!!', 'db 7')));
        self::assertTrue(EmailRule::isValid(EmailRule::technical(str_repeat('x', 200), '12', '99')));
        self::assertNotSame(EmailRule::technical('joao', '3'), EmailRule::technical('joao', '4'));
        self::assertNotSame(EmailRule::technical('joao', '3'), EmailRule::technical('joao', '3', '17'));
    }

    public function testDatabaseRuleUsesTheSameRegexAsPhp(): void
    {
        self::assertStringContainsString(EmailRule::REGEX, SsoSchema::SQL[1]);
    }

    public function testSchemaEnforcesEmailInTheDatabase(): void
    {
        $sql = implode("\n", SsoSchema::SQL);
        self::assertStringContainsString('email text NOT NULL', $sql);
        self::assertStringContainsString('CHECK (sso_email_is_valid(email))', $sql);
        self::assertStringContainsString('BEFORE INSERT OR UPDATE OF email ON sso_identity', $sql);
        // Uniqueness moved to sso_identity_email (N e-mails per person): one address never reaches two people.
        self::assertStringContainsString('CREATE UNIQUE INDEX IF NOT EXISTS sso_identity_email_global_uq ON sso_identity_email (lower(email))', $sql);
        self::assertStringContainsString('CHECK (sso_email_is_valid(email))', SsoSchema::SQL[array_search(true, array_map(
            static fn (string $q): bool => str_starts_with($q, 'CREATE TABLE IF NOT EXISTS sso_identity_email ('),
            SsoSchema::SQL,
        ), true)]);
        self::assertStringContainsString('BEFORE INSERT OR UPDATE OF email ON auth.users', implode("\n", SsoSchema::AUTH_TRIGGER_SQL));
        self::assertStringNotContainsString('auth.users', $sql, 'the auth.users trigger is opt-in (--with-auth-trigger)');
    }
}
