<?php

namespace App;

use Symfony\Bundle\FrameworkBundle\Kernel\MicroKernelTrait;
use Symfony\Component\Config\Loader\LoaderInterface;
use Symfony\Component\Config\Resource\FileResource;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\HttpKernel\Kernel as BaseKernel;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;

/**
 * api-auth kernel (api-auth#5). Unlike api-community it does NOT load
 * vendor/controleonline/{module}/config: the business modules are not installed,
 * so the only routes are the ones declared in config/routes (SSO + health + index).
 */
class Kernel extends BaseKernel
{
    use MicroKernelTrait;

    private const CONFIG_EXTS = '.{php,xml,yaml,yml}';

    public function boot(): void
    {
        parent::boot();
        // api-auth#18: the local identity provider (dev only) must never boot on staging/production.
        $env = static fn (string $name): string => (string) ($_SERVER[$name] ?? $_ENV[$name] ?? '');
        Sso\IdentityProviderFactory::assertAllowed(
            $env('SSO_IDENTITY_PROVIDER'),
            $env('SSO_ALLOW_LOCAL_IDENTITY'),
            $env('SUPABASE_URL'),
            $env('SUPABASE_ANON_KEY'),
            $env('SUPABASE_SERVICE_KEY'),
        );
        !defined('APP_NAME') ? define('APP_NAME', $this->getContainer()->getParameter('app_name')) : false;
        date_default_timezone_set($this->getContainer()->getParameter('timezone'));
    }

    public function registerBundles(): iterable
    {
        $contents = require $this->getProjectDir() . '/config/bundles.php';
        foreach ($contents as $class => $envs) {
            if ($envs[$this->environment] ?? $envs['all'] ?? false) {
                yield new $class();
            }
        }
    }

    public function getProjectDir(): string
    {
        return \dirname(__DIR__);
    }

    protected function configureContainer(ContainerBuilder $container, LoaderInterface $loader): void
    {
        $container->addResource(new FileResource($this->getProjectDir() . '/config/bundles.php'));
        $container->setParameter('container.dumper.inline_class_loader', true);
        $confDir = $this->getProjectDir() . '/config';

        $loader->load($confDir . '/{packages}/*' . self::CONFIG_EXTS, 'glob');
        $loader->load($confDir . '/{packages}/' . $this->environment . '/**/*' . self::CONFIG_EXTS, 'glob');
        $loader->load($confDir . '/{services}' . self::CONFIG_EXTS, 'glob');
        $loader->load($confDir . '/{services}_' . $this->environment . self::CONFIG_EXTS, 'glob');
    }

    protected function configureRoutes(RoutingConfigurator $routes): void
    {
        $confDir = $this->getProjectDir() . '/config';

        $routes->import($confDir . '/{routes}/' . $this->environment . '/**/*' . self::CONFIG_EXTS, 'glob');
        $routes->import($confDir . '/{routes}/*' . self::CONFIG_EXTS, 'glob');
        $routes->import($confDir . '/{routes}' . self::CONFIG_EXTS, 'glob');
    }
}
