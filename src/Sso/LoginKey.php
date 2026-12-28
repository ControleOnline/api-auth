<?php

namespace App\Sso;

/** Login key: e-mail or phone number, both valid (api-platform-multi-tenancy#55). */
final class LoginKey
{
    /** @return array{type:string,value:string}|null */
    public static function normalize(string $input): ?array
    {
        $input = trim($input);
        if ($input !== '' && filter_var($input, FILTER_VALIDATE_EMAIL)) {
            return ['type' => 'email', 'value' => strtolower($input)];
        }
        $digits = preg_replace('/\D+/', '', $input) ?? '';
        if ($digits !== '' && preg_match('/^[+\d\s().-]+$/', $input) && strlen($digits) >= 10 && strlen($digits) <= 13) {
            if (strlen($digits) <= 11) {
                $digits = '55' . $digits; // Brazil default
            }

            return ['type' => 'phone', 'value' => '+' . $digits];
        }

        return null;
    }
}
