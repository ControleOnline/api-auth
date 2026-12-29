<?php

namespace App\Sso;

use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Server to server, tenant APIs only (api-community#1064): `Authorization: Bearer <tenant key>` from
 * SSO_SERVICE_KEYS, the same key ring as POST /sso/register. Unknown key = 401; a key used for another
 * tenant_host than the one it is bound to = 403. Errors never leak details (they stay in the server log).
 */
final class SsoTenantSyncController
{
    private ServiceKeyRing $serviceKeys;

    /** @param string $serviceKeys JSON `{"<tenant_host>": "<key>"}` (SSO_SERVICE_KEYS) */
    public function __construct(private TenantSyncService $sync, string $serviceKeys = '')
    {
        $this->serviceKeys = new ServiceKeyRing($serviceKeys);
    }

    /** A tenant user changed: status (revoke/reactivate), person, roles or companies. */
    #[Route('/sso/sync', name: 'sso_sync', methods: ['POST'])]
    public function sync(Request $request): JsonResponse
    {
        return $this->handle($request, fn (string $host, array $data): array => $this->sync->sync($host, $data), [
            'invalid' => 422,
            'not_found' => 404,
        ]);
    }

    /** Full list of the tenant users in, divergence report out (legacy user ids only). */
    #[Route('/sso/reconcile', name: 'sso_reconcile', methods: ['POST'])]
    public function reconcile(Request $request): JsonResponse
    {
        return $this->handle($request, fn (string $host, array $data): array => $this->sync->reconcile($host, $data), [
            'invalid' => 422,
        ]);
    }

    /**
     * @param callable(string,array):array $action
     * @param array<string,int> $codes
     */
    private function handle(Request $request, callable $action, array $codes): JsonResponse
    {
        $boundHost = $this->serviceKeys->hostFor($this->bearer($request));
        if ($boundHost === null) {
            return new JsonResponse(['status' => 'denied'], 401);
        }
        $data = json_decode($request->getContent(), true);
        $data = is_array($data) ? $data : [];
        if (strtolower(trim((string) ($data['tenant_host'] ?? ''))) !== $boundHost) {
            return new JsonResponse(['status' => 'denied'], 403);
        }
        try {
            $result = $action($boundHost, $data);
        } catch (\Throwable) {
            return new JsonResponse(['status' => 'error'], 502);
        }

        return new JsonResponse($result, $codes[$result['status']] ?? 200);
    }

    private function bearer(Request $request): string
    {
        return preg_match('/^Bearer\s+(\S+)$/i', trim((string) $request->headers->get('Authorization', '')), $m) ? $m[1] : '';
    }
}
