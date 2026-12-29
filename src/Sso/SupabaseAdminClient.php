<?php

namespace App\Sso;

use Symfony\Contracts\HttpClient\HttpClientInterface;

/** Creates users in Supabase Auth (service key). Never logs credentials. */
class SupabaseAdminClient
{
    public function __construct(
        private HttpClientInterface $http,
        private string $supabaseUrl,
        private string $serviceKey,
    ) {}

    /**
     * Real e-mail: Supabase creates the user WITHOUT a password and e-mails an invite to the address.
     * Only whoever reads that mailbox can define the password, so a tenant can never choose the
     * credential of a central identity nor mark an address it did not verify as confirmed (api-auth#5, Security).
     *
     * @return string auth user id (uuid)
     */
    public function inviteUser(string $email, array $metadata = []): string
    {
        return $this->post('/auth/v1/invite', ['email' => $email, 'data' => $metadata]);
    }

    /**
     * Technical e-mail (EmailRule::TECHNICAL_DOMAIN, no mailbox): nobody can receive an invite, so the
     * tenant password is the only possible first credential. Safe because the address is scoped to the
     * tenant and only links from that same tenant become active (SsoService::register).
     *
     * @return string auth user id (uuid)
     */
    public function createTechnicalUser(string $email, ?string $password, array $metadata = []): string
    {
        if (!str_ends_with($email, '@' . EmailRule::TECHNICAL_DOMAIN)) {
            throw new \InvalidArgumentException('Only technical e-mails can be created with a tenant password.');
        }
        $body = ['email' => $email, 'email_confirm' => true, 'user_metadata' => $metadata];
        if ($password !== null && $password !== '') {
            $body['password'] = $password;
        }

        return $this->post('/auth/v1/admin/users', $body);
    }

    private function post(string $path, array $body): string
    {
        if ($this->serviceKey === '') {
            throw new \RuntimeException('SUPABASE_SERVICE_KEY is not configured.');
        }
        $response = $this->http->request('POST', rtrim($this->supabaseUrl, '/') . $path, [
            'headers' => ['apikey' => $this->serviceKey, 'Authorization' => 'Bearer ' . $this->serviceKey],
            'json' => $body,
        ]);
        $data = $response->toArray(false);
        $id = $data['id'] ?? $data['user']['id'] ?? null;
        if ($response->getStatusCode(false) >= 400 || empty($id)) {
            throw new \RuntimeException('Supabase did not create the user (HTTP ' . $response->getStatusCode(false) . ').');
        }

        return (string) $id;
    }
}
