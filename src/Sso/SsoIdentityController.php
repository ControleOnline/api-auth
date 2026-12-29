<?php

namespace App\Sso;

use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;

/** N verified e-mails per person, password recovery by any of them and the human decision of merges (api-auth#5). */
final class SsoIdentityController
{
    private const STATUS = ['denied' => 403, 'invalid' => 422, 'error' => 502];

    public function __construct(
        private IdentityEmailService $emails,
        private ?LoginRateLimiter $limiter = null,
        private string $controlPlaneKey = '',
    ) {}

    /** Verified e-mails of the person (Authorization: Bearer <central token>). */
    #[Route('/sso/emails', name: 'sso_emails', methods: ['GET'])]
    public function list(Request $request): JsonResponse
    {
        return $this->reply($this->emails->list($this->bearer($request)), 401);
    }

    /** `{email}`: Supabase sends a one-time code to the new address. */
    #[Route('/sso/emails', name: 'sso_emails_add', methods: ['POST'])]
    public function add(Request $request): JsonResponse
    {
        $data = $this->body($request);

        return $this->limited('email_add', $request, $data['email'] ?? null)
            ?? $this->reply($this->emails->startAdd($this->bearer($request), (string) ($data['email'] ?? '')));
    }

    /** `{email, code}`: proves possession; `added`, or `review` + merge_request when another person owns it. */
    #[Route('/sso/emails/confirm', name: 'sso_emails_confirm', methods: ['POST'])]
    public function confirm(Request $request): JsonResponse
    {
        $data = $this->body($request);

        return $this->limited('email_confirm', $request, $data['email'] ?? null)
            ?? $this->reply($this->emails->confirmAdd($this->bearer($request), (string) ($data['email'] ?? ''), (string) ($data['code'] ?? '')));
    }

    /** `{email, password}`: new primary address, after re-authentication. */
    #[Route('/sso/emails/primary', name: 'sso_emails_primary', methods: ['POST'])]
    public function primary(Request $request): JsonResponse
    {
        $data = $this->body($request);

        return $this->limited('email_primary', $request)
            ?? $this->reply($this->emails->setPrimary($this->bearer($request), (string) ($data['email'] ?? ''), (string) ($data['password'] ?? '')));
    }

    /** `{email, password}`: removes a secondary address, after re-authentication. */
    #[Route('/sso/emails/remove', name: 'sso_emails_remove', methods: ['POST'])]
    public function remove(Request $request): JsonResponse
    {
        $data = $this->body($request);

        return $this->limited('email_remove', $request)
            ?? $this->reply($this->emails->remove($this->bearer($request), (string) ($data['email'] ?? ''), (string) ($data['password'] ?? '')));
    }

    /** `{email}` (no token): recovery code to ANY verified address. Always `sent`. */
    #[Route('/sso/recover', name: 'sso_recover', methods: ['POST'])]
    public function recover(Request $request): JsonResponse
    {
        $data = $this->body($request);

        return $this->limited('recover', $request, $data['email'] ?? null)
            ?? $this->reply($this->emails->startRecovery((string) ($data['email'] ?? '')));
    }

    /** `{email, code, password}` (no token): new password once the code proves possession. */
    #[Route('/sso/recover/confirm', name: 'sso_recover_confirm', methods: ['POST'])]
    public function recoverConfirm(Request $request): JsonResponse
    {
        $data = $this->body($request);
        if ($limited = $this->limited('recover_confirm', $request, $data['email'] ?? null)) {
            return $limited;
        }
        try {
            $result = $this->emails->confirmRecovery((string) ($data['email'] ?? ''), (string) ($data['code'] ?? ''), (string) ($data['password'] ?? ''));
        } catch (\Throwable) {
            $result = ['status' => 'error'];
        }

        return $this->reply($result);
    }

    /** Control plane only: merge requests (`?status=pending|applied|rejected`). */
    #[Route('/sso/merges', name: 'sso_merges', methods: ['GET'])]
    public function merges(Request $request): JsonResponse
    {
        if (!$this->controlPlane($request)) {
            return new JsonResponse(['status' => 'denied'], 401);
        }
        $status = $request->query->get('status');

        return new JsonResponse(['status' => 'ok', 'merges' => $this->emails->merges(is_string($status) ? $status : 'pending')]);
    }

    /** Control plane only: `{id, decision: approve|reject, actor}`. */
    #[Route('/sso/merges/decide', name: 'sso_merges_decide', methods: ['POST'])]
    public function decide(Request $request): JsonResponse
    {
        if (!$this->controlPlane($request)) {
            return new JsonResponse(['status' => 'denied'], 401);
        }
        $data = $this->body($request);
        $id = filter_var($data['id'] ?? null, FILTER_VALIDATE_INT);

        return $this->reply($this->emails->decideMerge($id === false ? 0 : $id, (string) ($data['decision'] ?? ''), (string) ($data['actor'] ?? '')));
    }

    private function limited(string $action, Request $request, mixed $email = null): ?JsonResponse
    {
        if ($this->limiter === null || $this->limiter->allow($action, $request->getClientIp(), is_string($email) ? $email : null)) {
            return null;
        }

        return new JsonResponse(['status' => 'denied', 'reason' => 'rate_limited'], 429, ['Retry-After' => (string) LoginRateLimiter::WINDOW_SECONDS]);
    }

    private function controlPlane(Request $request): bool
    {
        return ServiceKeyRing::matchesControlPlane($this->controlPlaneKey, $this->bearer($request));
    }

    private function reply(array $result, int $denied = 403): JsonResponse
    {
        $code = $result['status'] === 'denied' ? $denied : (self::STATUS[$result['status']] ?? 200);

        return new JsonResponse($result, $code);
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
