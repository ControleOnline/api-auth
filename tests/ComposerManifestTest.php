<?php

declare(strict_types=1);

namespace App\Tests;

use PHPUnit\Framework\TestCase;

/** api-auth#5: no ControleOnline business module may be installed in the auth fork. */
final class ComposerManifestTest extends TestCase
{
    public function testOnlyTheHealthcheckSdkComesFromControleOnline(): void
    {
        $composer = json_decode((string) file_get_contents(dirname(__DIR__) . '/composer.json'), true, flags: JSON_THROW_ON_ERROR);
        $modules = array_values(array_filter(
            array_keys($composer['require'] + ($composer['require-dev'] ?? [])),
            static fn (string $package): bool => str_starts_with($package, 'controleonline/'),
        ));

        self::assertSame(['controleonline/healthcheck-sdk'], $modules);
        self::assertArrayNotHasKey('api-platform/core', $composer['require']);
        self::assertArrayNotHasKey('doctrine/orm', $composer['require']);
    }
}
