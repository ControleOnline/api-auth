<?php

namespace App\Tests\Sso;

use App\Sso\CompanyDirectory;
use App\Sso\DomainProjection;
use PHPUnit\Framework\TestCase;

final class DomainProjectionTest extends TestCase
{
    public function testValidPayloadIsNormalized(): void
    {
        $out = DomainProjection::normalize([
            ['domain' => ' App.Cliente.com.br ', 'people_id' => '7', 'domain_type' => 'app', 'app_type' => 'MANAGER', 'api_domain' => 'API.cliente.com.br', 'company_name' => 'Cliente', 'theme' => ['primary' => '#000']],
            ['domain' => 'loja.cliente.com.br', 'people_id' => 7, 'domain_type' => 'SHOP', 'api_domain' => ''],
        ]);
        self::assertSame([
            ['domain' => 'app.cliente.com.br', 'people_id' => 7, 'company_name' => 'Cliente', 'domain_type' => 'APP', 'app_type' => 'MANAGER', 'api_domain' => 'api.cliente.com.br', 'theme' => ['primary' => '#000']],
            ['domain' => 'loja.cliente.com.br', 'people_id' => 7, 'company_name' => null, 'domain_type' => 'SHOP', 'app_type' => null, 'api_domain' => null, 'theme' => null],
        ], $out);
        self::assertSame([], DomainProjection::normalize([]));
    }

    public function testAnyInvalidRowRejectsThePayload(): void
    {
        $ok = ['domain' => 'app.x.com', 'people_id' => 1, 'domain_type' => 'APP'];
        foreach ([
            'not a list' => ['a' => $ok],
            'bad host' => [['domain' => 'http://app.x.com'] + $ok],
            'no dot' => [['domain' => 'localhost'] + $ok],
            'bad type' => [['domain_type' => 'MAIL'] + $ok],
            'bad people' => [['people_id' => 0] + $ok],
            'bad api' => [['api_domain' => 'api x'] + $ok],
            'bad theme' => [['theme' => 'red'] + $ok],
            'duplicate' => [$ok, $ok],
            'row not array' => ['app.x.com'],
        ] as $case => $payload) {
            self::assertNull(DomainProjection::normalize($payload), $case);
        }
        self::assertNull(DomainProjection::normalize('x'));
        self::assertNull(DomainProjection::normalize(array_fill(0, DomainProjection::MAX_DOMAINS + 1, $ok)));
    }

    public function testDirectoryGroupsDomainsAndDropsNonOperableRows(): void
    {
        $row = static fn (array $over): array => $over + ['tenant_host' => 'a.example', 'legacy_user_id' => 1, 'person_id' => 9, 'company_people_id' => 3, 'role' => 'manager',
            'domain' => null, 'domain_type' => null, 'app_type' => null, 'api_domain' => null, 'company_name' => null];
        $entries = CompanyDirectory::group([
            $row(['domain' => 'app.a.example', 'domain_type' => 'APP', 'company_name' => 'A']),
            $row(['domain' => 'loja.a.example', 'domain_type' => 'SHOP']),
            $row(['domain' => 'app.a.example', 'domain_type' => 'APP', 'legacy_user_id' => 2]), // same company via another user
            $row(['company_people_id' => 4, 'role' => 'customer']),
            $row(['company_people_id' => 5]), // operable company without a domain in the projection
        ]);
        self::assertCount(2, $entries);
        self::assertSame(['app.a.example', 'loja.a.example'], array_column($entries[0]['domains'], 'domain'));
        self::assertSame(['A', 1, 9], [$entries[0]['name'], $entries[0]['uid'], $entries[0]['people']]);
        self::assertSame([5, []], [$entries[1]['company_id'], $entries[1]['domains']]);
        self::assertNull(CompanyDirectory::find($entries, 'a.example', 4));
        self::assertSame(3, CompanyDirectory::find($entries, 'A.example', 3)['company_id']);
    }
}
