<?php

namespace App\Sso;

use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;

/** auth.controleonline.com: central login + tenant selection. */
final class SsoController
{
    public function __construct(private SsoService $sso) {}

    #[Route('/sso/login', name: 'sso_login', methods: ['POST'])]
    public function login(Request $request): JsonResponse
    {
        $data = $this->body($request);
        $result = $this->sso->login((string) ($data['login'] ?? ''), (string) ($data['password'] ?? ''));

        return new JsonResponse($result, $result['status'] === 'denied' ? 401 : 200);
    }

    #[Route('/sso/select', name: 'sso_select', methods: ['POST'])]
    public function select(Request $request): JsonResponse
    {
        $data = $this->body($request);
        $result = $this->sso->select((string) ($data['ticket'] ?? ''), (string) ($data['tenant'] ?? ''));

        return new JsonResponse($result, $result['status'] === 'denied' ? 403 : 200);
    }

    private function body(Request $request): array
    {
        $data = json_decode($request->getContent(), true);

        return is_array($data) ? $data : [];
    }
}
