<?php

namespace App\Sso;

use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;

/** auth.controleonline.com: central login + tenant selection. */
final class SsoController
{
    public function __construct(private SsoService $sso, private string $serviceKey = '') {}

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
     * Server-to-server: a tenant API reports a user it just created (Authorization: Bearer <SSO_SERVICE_KEY>).
     * Fail-closed: no configured key = always 401.
     */
    #[Route('/sso/register', name: 'sso_register', methods: ['POST'])]
    public function register(Request $request): JsonResponse
    {
        $given = preg_match('/^Bearer\s+(\S+)$/i', trim((string) $request->headers->get('Authorization', '')), $m) ? $m[1] : '';
        if (strlen($this->serviceKey) < 32 || !hash_equals($this->serviceKey, $given)) {
            return new JsonResponse(['status' => 'denied'], 401);
        }
        try {
            $result = $this->sso->register($this->body($request));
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
