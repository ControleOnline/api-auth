<?php

namespace App\Sso;

use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Central session endpoints (app-community#2331): refresh rotation, app handoff, logout and the return-URL
 * allowlist check. Contract: docs/technical/sso-model-and-token.md ("Sessão central").
 */
final class SsoSessionController
{
    /** @param ?LoginRateLimiter $limiter always wired by the container; null only in unit tests */
    public function __construct(
        private CentralSessionService $sessions,
        private ?LoginRateLimiter $limiter = null,
    ) {}

    /** `{refresh_token, tenant?, company?}` → new token + rotated refresh token; 401 when the session is gone. */
    #[Route('/sso/refresh', name: 'sso_refresh', methods: ['POST'])]
    public function refresh(Request $request): JsonResponse
    {
        if (!$this->allowed('refresh', $request)) {
            return $this->tooMany();
        }
        $data = $this->body($request);
        $result = $this->sessions->refresh((string) ($data['refresh_token'] ?? ''), $this->tenant($data), $this->company($data));

        return new JsonResponse($result, $result['status'] === 'ok' ? 200 : 401, ['Cache-Control' => 'no-store']);
    }

    /** sso.controleonline.com: `{refresh_token, redirect_uri, tenant?, company?}` → one-time `code` (60 s). */
    #[Route('/sso/handoff', name: 'sso_handoff', methods: ['POST'])]
    public function handoff(Request $request): JsonResponse
    {
        if (!$this->allowed('handoff', $request)) {
            return $this->tooMany();
        }
        $data = $this->body($request);
        $result = $this->sessions->handoff((string) ($data['refresh_token'] ?? ''), (string) ($data['redirect_uri'] ?? ''), $this->tenant($data), $this->company($data));

        return new JsonResponse($result, $result['status'] === 'ok' ? 200 : 403, ['Cache-Control' => 'no-store']);
    }

    /** The app: `{code, redirect_uri}` → `{token, refresh_token, tenant, company?}`; the code works once. */
    #[Route('/sso/exchange', name: 'sso_exchange', methods: ['POST'])]
    public function exchange(Request $request): JsonResponse
    {
        if (!$this->allowed('exchange', $request)) {
            return $this->tooMany();
        }
        $data = $this->body($request);
        $result = $this->sessions->exchange((string) ($data['code'] ?? ''), (string) ($data['redirect_uri'] ?? ''));

        return new JsonResponse($result, $result['status'] === 'ok' ? 200 : 403, ['Cache-Control' => 'no-store']);
    }

    /** `{refresh_token, scope: local|all}`; always 200 so it never tells whether a session existed. */
    #[Route('/sso/logout', name: 'sso_logout', methods: ['POST'])]
    public function logout(Request $request): JsonResponse
    {
        $data = $this->body($request);

        return new JsonResponse($this->sessions->logout((string) ($data['refresh_token'] ?? ''), ($data['scope'] ?? 'local') === 'all'));
    }

    /** `?redirect_uri=` → `{status: allowed|blocked}`: lets the SSO front show "Retorno bloqueado" before login. */
    #[Route('/sso/return-check', name: 'sso_return_check', methods: ['GET'])]
    public function returnCheck(Request $request): JsonResponse
    {
        $uri = $request->query->get('redirect_uri');

        return new JsonResponse(['status' => is_string($uri) && $this->sessions->isAllowedReturn($uri) ? 'allowed' : 'blocked']);
    }

    private function tenant(array $data): ?string
    {
        return isset($data['tenant']) && is_string($data['tenant']) && $data['tenant'] !== '' ? $data['tenant'] : null;
    }

    private function company(array $data): ?int
    {
        $company = filter_var($data['company'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);

        return $company === false ? null : $company;
    }

    private function allowed(string $action, Request $request): bool
    {
        return $this->limiter === null || $this->limiter->allow($action, $request->getClientIp());
    }

    private function tooMany(): JsonResponse
    {
        return new JsonResponse(['status' => 'denied', 'reason' => 'rate_limited'], 429, ['Retry-After' => (string) LoginRateLimiter::WINDOW_SECONDS]);
    }

    private function body(Request $request): array
    {
        $data = json_decode($request->getContent(), true);

        return is_array($data) ? $data : [];
    }
}
