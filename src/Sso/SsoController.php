<?php

namespace App\Sso;

use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;

/** auth.controleonline.com: central login + tenant selection. */
final class SsoController
{
    private ServiceKeyRing $serviceKeys;

    /** @param string $serviceKeys JSON `{"<tenant_host>": "<key>"}` (SSO_SERVICE_KEYS) */
    public function __construct(private SsoService $sso, string $serviceKeys = '')
    {
        $this->serviceKeys = new ServiceKeyRing($serviceKeys);
    }

    #[Route('/sso/login', name: 'sso_login', methods: ['POST'])]
    public function login(Request $request): JsonResponse
    {
        $data = $this->body($request);
        $result = $this->sso->login((string) ($data['login'] ?? ''), (string) ($data['password'] ?? ''), isset($data['tenant']) ? (string) $data['tenant'] : null);

        return new JsonResponse($result, $result['status'] === 'denied' ? 401 : 200);
    }

    #[Route('/sso/select', name: 'sso_select', methods: ['POST'])]
    public function select(Request $request): JsonResponse
    {
        $data = $this->body($request);
        $result = $this->sso->select((string) ($data['ticket'] ?? ''), (string) ($data['tenant'] ?? ''));

        return new JsonResponse($result, $result['status'] === 'denied' ? 403 : 200);
    }

    /**
     * Server-to-server: a tenant API reports a user it just created (Authorization: Bearer <its tenant key>).
     * Fail-closed: unknown key = 401; a key used for another tenant_host than the one it is bound to = 403.
     */
    #[Route('/sso/register', name: 'sso_register', methods: ['POST'])]
    public function register(Request $request): JsonResponse
    {
        $given = preg_match('/^Bearer\s+(\S+)$/i', trim((string) $request->headers->get('Authorization', '')), $m) ? $m[1] : '';
        $boundHost = $this->serviceKeys->hostFor($given);
        if ($boundHost === null) {
            return new JsonResponse(['status' => 'denied'], 401);
        }
        $data = $this->body($request);
        if (strtolower(trim((string) ($data['tenant_host'] ?? ''))) !== $boundHost) {
            return new JsonResponse(['status' => 'denied'], 403);
        }
        try {
            $result = $this->sso->register($data);
        } catch (\Throwable) {
            return new JsonResponse(['status' => 'error'], 502); // details stay in the server log, never in the response
        }

        return new JsonResponse($result, $result['status'] === 'invalid' ? 422 : 200);
    }

    private function body(Request $request): array
    {
        $data = json_decode($request->getContent(), true);

        return is_array($data) ? $data : [];
    }
}
