<?php

namespace App\Sso;

use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;

/** auth.controleonline.com: central login, tenant selection and company switch across tenants. */
final class SsoController
{
    private ServiceKeyRing $serviceKeys;

    /**
     * @param string $serviceKeys JSON `{"<tenant_host>": "<key>"}` (SSO_SERVICE_KEYS)
     * @param ?LoginRateLimiter $limiter always wired by the container; null only in unit tests
     * @param string $controlPlaneKey key of the Multitenancy control plane (SSO_CONTROL_PLANE_KEY, >= 32 bytes)
     */
    public function __construct(
        private SsoService $sso,
        string $serviceKeys = '',
        private ?LoginRateLimiter $limiter = null,
        private string $controlPlaneKey = '',
        private ?CentralSessionService $sessions = null,
    ) {
        $this->serviceKeys = new ServiceKeyRing($serviceKeys);
    }

    #[Route('/sso/login', name: 'sso_login', methods: ['POST'])]
    public function login(Request $request): JsonResponse
    {
        $data = $this->body($request);
        $login = (string) ($data['login'] ?? '');
        if (!$this->allowed('login', $request, $login)) {
            return $this->tooMany();
        }
        $result = $this->withSession($this->sso->login($login, (string) ($data['password'] ?? ''), isset($data['tenant']) ? (string) $data['tenant'] : null));

        return new JsonResponse($result, $result['status'] === 'denied' ? 401 : 200, ['Cache-Control' => 'no-store']);
    }

    #[Route('/sso/select', name: 'sso_select', methods: ['POST'])]
    public function select(Request $request): JsonResponse
    {
        if (!$this->allowed('select', $request)) {
            return $this->tooMany();
        }
        $data = $this->body($request);
        $result = $this->withSession($this->sso->select((string) ($data['ticket'] ?? ''), (string) ($data['tenant'] ?? '')));

        return new JsonResponse($result, $result['status'] === 'denied' ? 403 : 200, ['Cache-Control' => 'no-store']);
    }

    /**
     * Companies of the person in every tenant (Authorization: Bearer <central token of any tenant>).
     * `?domain=<accessed domain>` adds `main`, the company of that domain (branding only, no access).
     */
    #[Route('/sso/companies', name: 'sso_companies', methods: ['GET'])]
    public function companies(Request $request): JsonResponse
    {
        $domain = $request->query->get('domain');
        $result = $this->sso->companies($this->bearer($request), is_string($domain) ? $domain : null);

        return new JsonResponse($result, $result['status'] === 'denied' ? 401 : 200);
    }

    /** Switch currentCompany `{tenant, company}`: new token of the company's tenant, or 403 if not linked. */
    #[Route('/sso/switch', name: 'sso_switch', methods: ['POST'])]
    public function switchCompany(Request $request): JsonResponse
    {
        if (!$this->allowed('switch', $request)) {
            return $this->tooMany();
        }
        $data = $this->body($request);
        $company = filter_var($data['company'] ?? null, FILTER_VALIDATE_INT);
        $result = $this->sso->switchCompany($this->bearer($request), (string) ($data['tenant'] ?? ''), $company === false ? 0 : $company);

        return new JsonResponse($result, $result['status'] === 'denied' ? 403 : 200);
    }

    /**
     * Server-to-server: a tenant API reports a user it just created (Authorization: Bearer <its tenant key>).
     * Fail-closed: unknown key = 401; a key used for another tenant_host than the one it is bound to = 403.
     */
    #[Route('/sso/register', name: 'sso_register', methods: ['POST'])]
    public function register(Request $request): JsonResponse
    {
        $boundHost = $this->serviceKeys->hostFor($this->bearer($request));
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

    /**
     * Server-to-server, Multitenancy control plane only: replaces the read-only people_domain projection of one
     * tenant. Without a configured key (>= 32 bytes) every call is 401.
     */
    #[Route('/sso/domains', name: 'sso_domains', methods: ['POST'])]
    public function domains(Request $request): JsonResponse
    {
        if (!ServiceKeyRing::matchesControlPlane($this->controlPlaneKey, $this->bearer($request))) {
            return new JsonResponse(['status' => 'denied'], 401);
        }
        try {
            $result = $this->sso->syncDomains($this->body($request));
        } catch (\Throwable) {
            return new JsonResponse(['status' => 'error'], 502);
        }

        return new JsonResponse($result, $result['status'] === 'invalid' ? 422 : 200);
    }

    /** A login/select that issued a session token also starts the central session (app-community#2331). */
    private function withSession(array $result): array
    {
        if ($this->sessions !== null && ($result['status'] ?? '') === 'ok' && isset($result['token'])) {
            $refresh = $this->sessions->startForToken((string) $result['token']);
            if ($refresh !== null) {
                $result['refresh_token'] = $refresh;
            }
        }

        return $result;
    }

    private function allowed(string $action, Request $request, ?string $login = null): bool
    {
        return $this->limiter === null || $this->limiter->allow($action, $request->getClientIp(), $login);
    }

    private function tooMany(): JsonResponse
    {
        return new JsonResponse(['status' => 'denied', 'reason' => 'rate_limited'], 429, ['Retry-After' => (string) LoginRateLimiter::WINDOW_SECONDS]);
    }

    private function bearer(Request $request): string
    {
        return preg_match('/^Bearer\s+(\S+)$/i', trim((string) $request->headers->get('Authorization', '')), $m) ? $m[1] : '';
    }

    private function body(Request $request): array
    {
        $data = json_decode($request->getContent(), true);

        return is_array($data) ? $data : [];
    }
}
