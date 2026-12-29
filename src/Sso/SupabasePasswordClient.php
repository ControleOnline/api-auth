<?php

namespace App\Sso;

use Symfony\Contracts\HttpClient\HttpClientInterface;

/** Password check against Supabase Auth (GoTrue). Never logs credentials. */
class SupabasePasswordClient
{
    public function __construct(
        private HttpClientInterface $http,
        private string $supabaseUrl,
        private string $anonKey,
    ) {}

    /** @return string|null auth user id (uuid) when the credentials are valid */
    public function verify(string $type, string $value, string $password): ?string
    {
        $payload = [$type === 'email' ? 'email' : 'phone' => $value, 'password' => $password];
        $response = $this->http->request('POST', rtrim($this->supabaseUrl, '/') . '/auth/v1/token?grant_type=password', [
            'headers' => ['apikey' => $this->anonKey],
            'json' => $payload,
        ]);
        if ($response->getStatusCode(false) !== 200) {
            return null;
        }
        $data = $response->toArray(false);

        return isset($data['user']['id']) ? (string) $data['user']['id'] : null;
    }
}
