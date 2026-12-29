<?php

namespace App\Sso;

/**
 * Rate limit of /sso/login, /sso/select and /sso/switch (Security, api-auth#5): per client IP and per login
 * key, fixed windows counted in Postgres (works across PHP workers). Supabase limits by the IP of api-auth
 * itself, so without this one attacker would lock every user out of Supabase or brute-force freely.
 */
class LoginRateLimiter
{
    public const WINDOW_SECONDS = 300;
    public const MAX_PER_IP = 30;
    public const MAX_PER_LOGIN = 10;

    public function __construct(private SsoRepository $repository) {}

    /** True when the attempt may proceed. Every attempt counts, successful or not. */
    public function allow(string $action, ?string $clientIp, ?string $login = null): bool
    {
        if (random_int(1, 200) === 1) {
            $this->repository->purgeRateLimits(self::WINDOW_SECONDS * 2);
        }
        $allowed = $this->repository->hit($action . ':ip:' . hash('sha256', (string) $clientIp), self::WINDOW_SECONDS) <= self::MAX_PER_IP;
        $login = strtolower(trim((string) $login));
        if ($login !== '') {
            // counted even when the IP is already over the limit, so rotating IPs does not reset a login
            $allowed = $this->repository->hit($action . ':login:' . hash('sha256', $login), self::WINDOW_SECONDS) <= self::MAX_PER_LOGIN && $allowed;
        }

        return $allowed;
    }
}
