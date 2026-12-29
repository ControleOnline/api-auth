<?php

namespace App\Sso;

/**
 * Server-to-server keys of `/sso/register`, ONE PER TENANT (api-auth#5, Security rejection).
 * `SSO_SERVICE_KEYS` is a JSON object `{"<tenant_host>": "<key>", ...}`; a key only registers users of
 * its own tenant_host, so a leaked key of tenant A cannot create links in tenant B.
 * Keys shorter than 32 bytes are ignored (fail-closed: no valid key = every call is 401).
 */
final class ServiceKeyRing
{
    public const MIN_KEY_LENGTH = 32;

    /** @var array<string,string> tenant_host => key */
    private array $keys = [];

    public function __construct(string $json = '')
    {
        $data = $json === '' ? null : json_decode($json, true);
        if (!is_array($data)) {
            return;
        }
        foreach ($data as $host => $key) {
            $host = strtolower(trim((string) $host));
            if ($host !== '' && is_string($key) && strlen($key) >= self::MIN_KEY_LENGTH) {
                $this->keys[$host] = $key;
            }
        }
    }

    /** Multitenancy control-plane key (SSO_CONTROL_PLANE_KEY): unset or shorter than 32 bytes = always false. */
    public static function matchesControlPlane(string $configured, string $presented): bool
    {
        return strlen($configured) >= self::MIN_KEY_LENGTH && hash_equals($configured, $presented);
    }

    /** The tenant_host bound to the presented key, or null. Compares against every key (no early exit). */
    public function hostFor(string $presented): ?string
    {
        $match = null;
        foreach ($this->keys as $host => $key) {
            if (hash_equals($key, $presented) && $match === null) {
                $match = $host;
            }
        }

        return $presented === '' ? null : $match;
    }
}
