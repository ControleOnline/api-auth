<?php

namespace App\Sso;

/** Login key: always an e-mail (owner rule of 2026-12-28). Phones are contact data, never a login. */
final class LoginKey
{
    /** @return array{type:string,value:string}|null */
    public static function normalize(string $input): ?array
    {
        $email = EmailRule::normalize($input);

        return $email === null ? null : ['type' => 'email', 'value' => $email];
    }
}
