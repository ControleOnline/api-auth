<?php

namespace App\Tests\Sso;

use App\Sso\SupabasePasswordClient;

/** Supabase password check: "email|password" => auth user id. */
final class FakePasswords extends SupabasePasswordClient
{
    /** @var list<string> addresses Supabase was asked to check */
    public array $checked = [];

    /** @param array<string,string> $accounts */
    public function __construct(private array $accounts) {}

    public function verify(string $type, string $value, string $password): ?string
    {
        $this->checked[] = $value;

        return $this->accounts[$value . '|' . $password] ?? null;
    }
}
