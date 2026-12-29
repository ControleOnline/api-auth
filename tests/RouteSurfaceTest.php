<?php

declare(strict_types=1);

namespace App\Tests;

use App\Controller\ServiceIndexController;
use App\Kernel;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Routing\RouterInterface;

/**
 * api-auth#5: api-auth is a lean fork that only answers the central login.
 * A new route outside this list (a business module coming back) fails the build.
 */
final class RouteSurfaceTest extends KernelTestCase
{
    private const EXPECTED = [
        ['path' => '/', 'methods' => ['GET']],
        ['path' => '/health', 'methods' => ['GET', 'HEAD']],
        ['path' => '/sso/companies', 'methods' => ['GET']],
        ['path' => '/sso/domains', 'methods' => ['POST']],
        ['path' => '/sso/emails', 'methods' => ['GET']],
        ['path' => '/sso/emails', 'methods' => ['POST']],
        ['path' => '/sso/emails/confirm', 'methods' => ['POST']],
        ['path' => '/sso/emails/primary', 'methods' => ['POST']],
        ['path' => '/sso/emails/remove', 'methods' => ['POST']],
        ['path' => '/sso/exchange', 'methods' => ['POST']],
        ['path' => '/sso/handoff', 'methods' => ['POST']],
        ['path' => '/sso/login', 'methods' => ['POST']],
        ['path' => '/sso/logout', 'methods' => ['POST']],
        ['path' => '/sso/merges', 'methods' => ['GET']],
        ['path' => '/sso/merges/decide', 'methods' => ['POST']],
        ['path' => '/sso/reconcile', 'methods' => ['POST']],
        ['path' => '/sso/recover', 'methods' => ['POST']],
        ['path' => '/sso/recover/confirm', 'methods' => ['POST']],
        ['path' => '/sso/refresh', 'methods' => ['POST']],
        ['path' => '/sso/register', 'methods' => ['POST']],
        ['path' => '/sso/return-check', 'methods' => ['GET']],
        ['path' => '/sso/select', 'methods' => ['POST']],
        ['path' => '/sso/switch', 'methods' => ['POST']],
        ['path' => '/sso/sync', 'methods' => ['POST']],
    ];

    protected static function getKernelClass(): string
    {
        return Kernel::class;
    }

    public function testOnlyAuthRoutesAreExposed(): void
    {
        self::bootKernel();
        $router = self::getContainer()->get(RouterInterface::class);

        self::assertSame(self::EXPECTED, ServiceIndexController::catalog($router));
    }

    public function testIndexListsTheSameCatalog(): void
    {
        self::bootKernel();
        $controller = self::getContainer()->get(ServiceIndexController::class);
        $body = json_decode((string) $controller()->getContent(), true, flags: JSON_THROW_ON_ERROR);

        self::assertSame('auth.controleonline.com', $body['service']);
        self::assertSame(self::EXPECTED, $body['endpoints']);
    }
}
