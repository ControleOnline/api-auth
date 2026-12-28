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
     * Creates a confirmed e-mail user. With no password the user is created passwordless
     * (first access goes through "define password"); with a password it can log in right away.
     *
     * @return string auth user id (uuid)
     */
    public function createUser(string $email, ?string $password = null, array $metadata = []): string
    {
        if ($this->serviceKey === '') {
            throw new \RuntimeException('SUPABASE_SERVICE_KEY is not configured.');
        }
        $body = ['email' => $email, 'email_confirm' => true, 'user_metadata' => $metadata];
        if ($password !== null && $password !== '') {
            $body['password'] = $password;
        }
        $response = $this->http->request('POST', rtrim($this->supabaseUrl, '/') . '/auth/v1/admin/users', [
            'headers' => ['apikey' => $this->serviceKey, 'Authorization' => 'Bearer ' . $this->serviceKey],
            'json' => $body,
        ]);
        $data = $response->toArray(false);
        if ($response->getStatusCode(false) >= 400 || empty($data['id'])) {
            throw new \RuntimeException('Supabase did not create the user (HTTP ' . $response->getStatusCode(false) . ').');
        }

        return (string) $data['id'];
    }
}
