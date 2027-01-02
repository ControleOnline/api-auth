<?php

namespace App\Sso;

/**
 * N verified e-mails per natural person (Luiz 28/12, api-auth#5): add with proof of possession, dispute when the
 * address already belongs to another person, primary change/removal with re-authentication, password recovery
 * through any verified address and the human decision of pending merges. Fail-closed on every doubt.
 */
class IdentityEmailService
{
    public const MIN_PASSWORD_LENGTH = 8;

    public function __construct(
        private SsoRepository $repository,
        private SupabasePasswordClient $passwords,
        private CentralToken $tokens,
        private SupabaseEmailOtpClient $otp,
        private ?SupabaseAdminClient $admin = null,
    ) {}

    /** @return array{status:string,emails?:list<array>} */
    public function list(string $bearer): array
    {
        $identityId = SessionIdentity::resolve($this->tokens, $this->repository, $bearer);

        return $identityId === null ? ['status' => 'denied'] : ['status' => 'ok', 'emails' => $this->repository->emails($identityId)];
    }

    /** Step 1 of adding an address: Supabase e-mails a one-time code to it. */
    public function startAdd(string $bearer, string $email): array
    {
        $identityId = SessionIdentity::resolve($this->tokens, $this->repository, $bearer);
        $email = self::realEmail($email);
        if ($identityId === null) {
            return ['status' => 'denied'];
        }
        if ($email === null) {
            return ['status' => 'invalid'];
        }
        if (($this->repository->emailOwner($email)['identity_id'] ?? null) === $identityId) {
            return ['status' => 'exists'];
        }

        return ['status' => $this->otp->sendCode($email) ? 'sent' : 'error'];
    }

    /**
     * Step 2: the code proves possession. A free address joins the person; an address of ANOTHER person never
     * moves by itself: it opens a dispute (merge request) that a human approves or rejects.
     * @return array{status:string,merge_request?:int}
     */
    public function confirmAdd(string $bearer, string $email, string $code): array
    {
        $identityId = SessionIdentity::resolve($this->tokens, $this->repository, $bearer);
        $email = self::realEmail($email);
        if ($identityId === null || $email === null || !$this->otp->verifyCode($email, trim($code))) {
            return ['status' => 'denied'];
        }
        $owner = $this->repository->emailOwner($email);
        if ($owner !== null && $owner['identity_id'] === $identityId) {
            return ['status' => 'exists'];
        }
        if ($owner !== null) {
            $id = $this->repository->requestMerge($identityId, $owner['identity_id'], $email, 'dispute', ['possession_proven_by' => $identityId]);
            $this->repository->audit('sso:emails', 'email.dispute', $identityId, null, ['merge_request' => $id]);

            return ['status' => 'review', 'merge_request' => $id];
        }
        if (!$this->repository->addVerifiedEmail($identityId, $email, 'user')) {
            return ['status' => 'denied']; // raced with another owner: fail-closed
        }
        $this->repository->audit('sso:emails', 'email.add', $identityId, null);

        return ['status' => 'added'];
    }

    /** Changing the primary address requires the current password (re-authentication). */
    public function setPrimary(string $bearer, string $email, string $password): array
    {
        $identityId = $this->reauthenticated($bearer, $password);
        $email = EmailRule::normalize($email);
        if ($identityId === null || $email === null || !$this->repository->setPrimaryEmail($identityId, $email)) {
            return ['status' => 'denied'];
        }
        $this->repository->audit('sso:emails', 'email.primary', $identityId, null);

        return ['status' => 'ok'];
    }

    /** Removes a secondary address (re-authentication). The primary and an address with its own password stay. */
    public function remove(string $bearer, string $email, string $password): array
    {
        $identityId = $this->reauthenticated($bearer, $password);
        $email = EmailRule::normalize($email);
        if ($identityId === null || $email === null || !$this->repository->removeEmail($identityId, $email)) {
            return ['status' => 'denied'];
        }
        $this->repository->audit('sso:emails', 'email.remove', $identityId, null);

        return ['status' => 'ok'];
    }

    /** Recovery step 1 by ANY verified address. Always answers `sent`, so it does not reveal accounts. */
    public function startRecovery(string $email): array
    {
        $email = self::realEmail($email);
        $identity = $email === null ? null : $this->repository->findIdentity('email', $email);
        if ($identity !== null && $identity['status'] === 'active') {
            $this->otp->sendCode($email);
        }

        return ['status' => 'sent'];
    }

    /** Recovery step 2: the code proves possession; the password of the credential of that address changes. */
    public function confirmRecovery(string $email, string $code, string $newPassword): array
    {
        $email = self::realEmail($email);
        if ($email === null || strlen($newPassword) < self::MIN_PASSWORD_LENGTH || !PasswordRule::hashable($newPassword)) {
            return ['status' => 'invalid'];
        }
        $identity = $this->repository->findIdentity('email', $email);
        $authId = $identity['credential_auth_user_id'] ?? $identity['auth_user_id'] ?? null;
        if ($identity === null || $identity['status'] !== 'active' || $authId === null || !$this->otp->verifyCode($email, trim($code))) {
            return ['status' => 'denied'];
        }
        if ($this->admin === null) {
            throw new \RuntimeException('Supabase admin client is not configured.');
        }
        $this->admin->updatePassword((string) $authId, $newPassword);
        $this->repository->audit('sso:emails', 'password.recover', $identity['id'], null);

        return ['status' => 'ok'];
    }

    /** @return list<array<string,mixed>> */
    public function merges(string $status): array
    {
        return $this->repository->mergeRequests(in_array($status, ['pending', 'applied', 'rejected'], true) ? $status : 'pending');
    }

    /** Human decision of a pending merge (control plane / support). `approve` merges source INTO target. */
    public function decideMerge(int $id, string $decision, string $actor): array
    {
        $request = $id > 0 ? $this->repository->findMergeRequest($id) : null;
        $actor = trim($actor);
        if ($request === null || $request['status'] !== 'pending' || !in_array($decision, ['approve', 'reject'], true) || $actor === '') {
            return ['status' => 'invalid'];
        }
        if ($decision === 'approve') {
            $target = $this->repository->findIdentityById($request['target_identity_id']);
            if ($target === null || $target['status'] !== 'active') {
                return ['status' => 'invalid'];
            }
            $this->repository->mergeIdentities($request['source_identity_id'], $request['target_identity_id']);
        }
        $this->repository->closeMergeRequest($id, $decision === 'approve' ? 'applied' : 'rejected', $actor);
        $this->repository->audit($actor, 'identity.merge.' . $decision, $request['target_identity_id'], null, ['merge_request' => $id, 'source' => $request['source_identity_id']]);

        return ['status' => $decision === 'approve' ? 'applied' : 'rejected'];
    }

    private function reauthenticated(string $bearer, string $password): ?string
    {
        $identityId = SessionIdentity::resolve($this->tokens, $this->repository, $bearer);
        $identity = $identityId === null ? null : $this->repository->findIdentityById($identityId);
        if ($identity === null || $identity['email'] === null) {
            return null;
        }
        $checked = SessionIdentity::checkPassword($this->repository, $this->passwords, (string) $identity['email'], $password, SsoService::TIMING_DECOY);

        return ($checked['id'] ?? null) === $identityId ? $identityId : null;
    }

    /** A real, valid address: technical e-mails have no mailbox and can never be added or recovered. */
    private static function realEmail(string $email): ?string
    {
        $email = EmailRule::normalize($email);

        return $email === null || str_ends_with($email, '@' . EmailRule::TECHNICAL_DOMAIN) ? null : $email;
    }
}
