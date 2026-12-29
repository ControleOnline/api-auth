<?php

namespace App\Sso;

/**
 * Keeps the central links in step with the users of a tenant (api-community#1064, SSO 4/5).
 *
 *  - `sync`: the tenant reports a change of one of its users (status, person, roles, companies). Revoking cuts
 *    the tenant access and keeps the identity; reactivating restores the status the link had before.
 *  - `reconcile`: the tenant sends the full list of its users; Auth answers what diverges, by legacy user id
 *    only (never an e-mail of the identity), so the tenant can fix it and run again until zero divergence.
 *
 * The tenant never changes the e-mail of a central identity: it did not prove it owns the address. An e-mail
 * changed in the tenant shows up as `email_mismatch` (pending review); the person adds the new address with
 * proof of ownership in POST /sso/emails.
 */
final class TenantSyncService
{
    public const MAX_USERS = 20000;
    private const STATUSES = ['active', 'revoked'];

    public function __construct(private SsoRepository $repository) {}

    /**
     * @param array{legacy_user_id?:mixed,status?:mixed,people_id?:mixed,roles?:mixed,companies?:mixed,actor?:mixed} $in
     * @return array{status:string,identity_id?:string,link_status?:string,changed?:int}
     */
    public function sync(string $tenantHost, array $in): array
    {
        $host = strtolower(trim($tenantHost));
        $legacyUserId = self::positiveInt($in['legacy_user_id'] ?? null);
        $status = array_key_exists('status', $in) ? (string) $in['status'] : null;
        if ($host === '' || $legacyUserId === null || ($status !== null && !in_array($status, self::STATUSES, true))) {
            return ['status' => 'invalid'];
        }
        $links = $this->repository->tenantLinks($host, $legacyUserId);
        if ($links === []) {
            return ['status' => 'not_found']; // the tenant registers it with POST /sso/register
        }
        $changed = $status === null ? 0 : $this->repository->setLegacyUserStatus($host, $legacyUserId, $status);
        $peopleId = self::positiveInt($in['people_id'] ?? null);
        $role = is_array($in['roles'] ?? null) ? OperableRole::pick($in['roles']) : null;
        $this->repository->updateLegacyUserProfile($host, $legacyUserId, $peopleId, $role);
        if (array_key_exists('companies', $in)) {
            $this->repository->replaceCompanyLinks($host, $legacyUserId, OperableRole::companies($in['companies']));
        }
        $identityId = $links[0]['identity_id'];
        $this->repository->audit(self::actor($host, $in['actor'] ?? null), $status === 'revoked' ? 'link.revoke' : 'link.sync', $identityId, $host, [
            'legacy_user_id' => $legacyUserId,
            'status' => $status,
            'changed' => $changed,
        ]);
        $after = $this->repository->tenantLinks($host, $legacyUserId);

        return ['status' => 'ok', 'identity_id' => $identityId, 'link_status' => self::summaryStatus($after), 'changed' => $changed];
    }

    /**
     * @param array{users?:mixed,actor?:mixed} $in `users: [{legacy_user_id, login?, email?, people_id?, active?}]`
     * @return array<string,mixed>
     */
    public function reconcile(string $tenantHost, array $in): array
    {
        $host = strtolower(trim($tenantHost));
        $users = self::tenantUsers($in['users'] ?? null);
        if ($host === '' || $users === null) {
            return ['status' => 'invalid'];
        }
        $byUser = [];
        foreach ($this->repository->tenantLinks($host) as $link) {
            $byUser[$link['legacy_user_id']][] = $link;
        }
        $emails = $this->repository->verifiedEmailsOf(array_values(array_unique(array_merge([], ...array_map(
            static fn (array $rows): array => array_column($rows, 'identity_id'),
            array_values($byUser)
        )))));
        $report = ['missing' => [], 'orphan' => [], 'status_mismatch' => [], 'people_mismatch' => [], 'email_mismatch' => [], 'review' => [], 'identity_disabled' => []];
        foreach ($users as $id => $user) {
            $rows = $byUser[$id] ?? [];
            if ($rows === []) {
                $report['missing'][] = $id;
                continue;
            }
            self::compare($id, $user, $rows, $emails, $report);
        }
        foreach ($byUser as $id => $rows) {
            if (!isset($users[$id]) && self::summaryStatus($rows) !== 'revoked') {
                $report['orphan'][] = $id; // user deleted in the tenant, link still opens the door
            }
        }
        $divergences = count($report['missing']) + count($report['orphan']) + count($report['status_mismatch']) + count($report['people_mismatch']);
        $pending = count($report['review']) + count($report['email_mismatch']) + count($report['identity_disabled']);
        $this->repository->audit(self::actor($host, $in['actor'] ?? null), 'tenant.reconcile', null, $host, [
            'users' => count($users),
            'links' => count($byUser),
            'divergences' => $divergences,
            'pending_review' => $pending,
        ] + array_map('count', $report));

        return ['status' => 'ok', 'users' => count($users), 'linked_users' => count($byUser), 'divergences' => $divergences, 'pending_review' => $pending, 'report' => $report];
    }

    /**
     * @param array{login:string,email:string,people_id:?int,active:bool} $user
     * @param list<array<string,mixed>> $rows
     * @param array<string,list<string>> $emails
     * @param array<string,list<mixed>> $report
     */
    private static function compare(int $id, array $user, array $rows, array $emails, array &$report): void
    {
        $status = self::summaryStatus($rows);
        if ($user['active'] && $status === 'revoked') {
            $report['status_mismatch'][] = ['legacy_user_id' => $id, 'expected' => 'active'];
        } elseif (!$user['active'] && $status !== 'revoked') {
            $report['status_mismatch'][] = ['legacy_user_id' => $id, 'expected' => 'revoked'];
        }
        if (in_array('review', array_column($rows, 'status'), true)) {
            $report['review'][] = $id;
        }
        if (in_array('disabled', array_column($rows, 'identity_status'), true)) {
            $report['identity_disabled'][] = $id;
        }
        foreach ($rows as $row) {
            if ($user['people_id'] !== null && $row['people_id'] !== null && $row['people_id'] !== $user['people_id']) {
                $report['people_mismatch'][] = $id;
                break;
            }
        }
        $key = EmailRule::normalize($user['login']) ?? EmailRule::normalize($user['email']);
        foreach ($rows as $row) {
            $match = $row['technical_email']
                ? strtolower((string) $row['legacy_login']) === strtolower($user['login'])
                : $key !== null && in_array($key, $emails[$row['identity_id']] ?? [], true);
            if (!$match) {
                $report['email_mismatch'][] = $id;
                break;
            }
        }
    }

    /**
     * One status per tenant user: `active` wins (the user can log in), then `review`, else `revoked`.
     * @param list<array<string,mixed>> $rows
     */
    private static function summaryStatus(array $rows): string
    {
        $statuses = array_column($rows, 'status');
        foreach (['active', 'review'] as $status) {
            if (in_array($status, $statuses, true)) {
                return $status;
            }
        }

        return 'revoked';
    }

    /** @return array<int,array{login:string,email:string,people_id:?int,active:bool}>|null null = invalid list */
    private static function tenantUsers(mixed $users): ?array
    {
        if (!is_array($users) || count($users) > self::MAX_USERS) {
            return null;
        }
        $out = [];
        foreach ($users as $user) {
            $id = is_array($user) ? self::positiveInt($user['legacy_user_id'] ?? null) : null;
            if ($id === null) {
                return null; // one bad row refuses the whole list: a partial list would report false orphans
            }
            $out[$id] = [
                'login' => trim((string) ($user['login'] ?? '')),
                'email' => trim((string) ($user['email'] ?? '')),
                'people_id' => self::positiveInt($user['people_id'] ?? null),
                'active' => filter_var($user['active'] ?? true, FILTER_VALIDATE_BOOL, FILTER_NULL_ON_FAILURE) ?? true,
            ];
        }

        return $out;
    }

    private static function positiveInt(mixed $value): ?int
    {
        $int = filter_var($value, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);

        return $int === false ? null : $int;
    }

    /** Audit actor: always prefixed with the tenant the key is bound to, so a tenant cannot pose as another. */
    private static function actor(string $host, mixed $actor): string
    {
        $who = preg_replace('/[^a-z0-9:._@-]/i', '', is_scalar($actor) ? (string) $actor : '');

        return 'tenant:' . $host . ($who !== '' ? ':' . substr((string) $who, 0, 120) : '');
    }
}
