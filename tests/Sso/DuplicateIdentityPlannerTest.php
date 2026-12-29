<?php

namespace App\Tests\Sso;

use App\Sso\DuplicateIdentityPlanner;
use PHPUnit\Framework\TestCase;

final class DuplicateIdentityPlannerTest extends TestCase
{
    private static function link(string $id, string $host, int $people, string $status = 'active', bool $technical = false, string $at = '2026-01-01'): array
    {
        return ['identity_id' => $id, 'tenant_host' => $host, 'people_id' => $people, 'status' => $status, 'technical' => $technical, 'created_at' => $at];
    }

    public function testSamePersonOfOneTenantIsMergedIntoTheOldestRealEmail(): void
    {
        $plan = DuplicateIdentityPlanner::plan([
            self::link('tech', 'a.example', 100, 'active', true, '2025-01-01'),
            self::link('new', 'a.example', 100, 'active', false, '2026-03-01'),
            self::link('old', 'a.example', 100, 'active', false, '2026-02-01'),
            self::link('old', 'b.example', 7),
            self::link('alone', 'a.example', 101),
        ]);
        self::assertSame([['target' => 'old', 'sources' => ['new', 'tech']]], $plan['merge']);
        self::assertSame([], $plan['review']);
    }

    public function testAmbiguousGroupsGoToReviewNeverMerged(): void
    {
        $plan = DuplicateIdentityPlanner::plan([
            // x names two different people in the same tenant
            self::link('x', 'a.example', 100),
            self::link('x', 'a.example', 200),
            self::link('y', 'a.example', 100),
            // the shared person is reached only through a link the tenant never proved
            self::link('p', 'c.example', 9),
            self::link('q', 'c.example', 9, 'review'),
        ]);
        self::assertSame([], $plan['merge']);
        self::assertSame(['several_people_in_one_tenant', 'unverified_link'], array_column($plan['review'], 'reason'));
    }

    public function testCommandMergesOnlyWhatIsSafeAndOpensReviewForTheRest(): void
    {
        $repo = new InMemorySsoRepository();
        $a = $repo->createIdentity('ana@a.com', 'auth-a', false);
        $b = $repo->createIdentity('ana@b.com', 'auth-b', false);
        $repo->upsertLink($a, 'a.example', '1', 1, 100, null, 'owner');
        $repo->upsertLink($b, 'a.example', '1', 2, 100, null, 'owner');
        $repo->upsertLink($b, 'b.example', '2', 3, 300, null, 'owner');
        $tester = new \Symfony\Component\Console\Tester\CommandTester(new \App\Sso\SsoMergeDuplicatesCommand($repo));

        $tester->execute([]);
        self::assertStringContainsString('dry run: 1 merge group(s)', $tester->getDisplay());
        self::assertSame('active', $repo->findIdentityById($b)['status']);

        $tester->execute(['--apply' => true]);
        self::assertSame('disabled', $repo->findIdentityById($b)['status']);
        self::assertSame($a, $repo->findIdentity('email', 'ana@b.com')['id']);
        self::assertSame(['a.example', 'a.example', 'b.example'], array_column($repo->links($a), 'tenant_host'));
        self::assertSame('applied', $repo->mergeRequests('applied')[0]['status']);
    }
}
