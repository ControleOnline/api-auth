<?php

declare(strict_types=1);

namespace App\Tests;

use PHPUnit\Framework\TestCase;

/**
 * api-auth#5 (Security): Apache rules run before Symfony, so RouteSurfaceTest cannot see them.
 * No proxy/WebSocket rule may expose a non-auth service through auth.controleonline.com.
 */
final class HtaccessSurfaceTest extends TestCase
{
    public function testNoProxyOrWebSocketForwarding(): void
    {
        $htaccess = file_get_contents(dirname(__DIR__) . '/public/.htaccess');
        self::assertIsString($htaccess);
        $rules = preg_replace('/^\s*#.*$/m', '', $htaccess);

        self::assertDoesNotMatchRegularExpression('/\[[^\]]*\bP\b[^\]]*\]/', $rules, 'mod_rewrite [P] proxy flag');
        self::assertDoesNotMatchRegularExpression('/wss?:\/\//i', $rules);
        self::assertDoesNotMatchRegularExpression('/\bProxyPass/i', $rules);
        self::assertStringNotContainsStringIgnoringCase('websocket', $rules);
    }
}
