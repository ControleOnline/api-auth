<?php

namespace App\Sso;

/**
 * Migration of duplicated identities of one natural person (api-auth#5, Luiz 28/12). E-mails are globally unique,
 * so the only remaining duplicate signal is the tenant's own natural person: two identities whose ACTIVE links
 * name the same `(tenant_host, people_id)` are the same person (e.g. one user per e-mail in the same tenant).
 *
 *  - merge:  every identity of the group names one single person per tenant, all through active links;
 *  - review: anything ambiguous (an identity naming two people in one tenant, or the shared person reached only
 *            through a `review` link the tenant never proved). Review is never merged automatically.
 * The target is the oldest identity with a real e-mail (else the oldest one).
 */
final class DuplicateIdentityPlanner
{
    /**
     * @param list<array{identity_id:string,tenant_host:string,people_id:int,status:string,technical:bool,created_at:string}> $links
     * @return array{merge:list<array{target:string,sources:list<string>}>,review:list<array{identities:list<string>,reason:string}>}
     */
    public static function plan(array $links): array
    {
        $parent = [];
        $find = static function (string $x) use (&$parent, &$find): string {
            return $parent[$x] === $x ? $x : ($parent[$x] = $find($parent[$x]));
        };
        $byPerson = [];
        $meta = [];
        foreach ($links as $l) {
            $parent[$l['identity_id']] ??= $l['identity_id'];
            $meta[$l['identity_id']] ??= ['technical' => $l['technical'], 'created_at' => $l['created_at'], 'people' => [], 'review' => []];
            $meta[$l['identity_id']]['people'][$l['tenant_host']][$l['people_id']] = true;
            $key = $l['tenant_host'] . '#' . $l['people_id'];
            if ($l['status'] === 'review') {
                $meta[$l['identity_id']]['review'][$key] = true;
            }
            $byPerson[$key][] = $l['identity_id'];
        }
        foreach ($byPerson as $ids) {
            foreach ($ids as $id) {
                $parent[$find($id)] = $find($ids[0]);
            }
        }
        $groups = [];
        foreach (array_keys($parent) as $id) {
            $groups[$find($id)][] = $id;
        }

        $plan = ['merge' => [], 'review' => []];
        foreach ($groups as $ids) {
            if (count($ids) < 2) {
                continue;
            }
            $reason = self::ambiguity($ids, $meta);
            usort($ids, static fn (string $a, string $b): int => [$meta[$a]['technical'], $meta[$a]['created_at'], $a] <=> [$meta[$b]['technical'], $meta[$b]['created_at'], $b]);
            if ($reason !== null) {
                $plan['review'][] = ['identities' => $ids, 'reason' => $reason];
                continue;
            }
            $plan['merge'][] = ['target' => $ids[0], 'sources' => array_slice($ids, 1)];
        }

        return $plan;
    }

    private static function ambiguity(array $ids, array $meta): ?string
    {
        $perTenant = [];
        foreach ($ids as $id) {
            if ($meta[$id]['review'] !== []) {
                return 'unverified_link';
            }
            foreach ($meta[$id]['people'] as $host => $people) {
                $perTenant[$host] = ($perTenant[$host] ?? []) + $people;
            }
        }
        foreach ($perTenant as $people) {
            if (count($people) > 1) {
                return 'several_people_in_one_tenant';
            }
        }

        return null;
    }
}
