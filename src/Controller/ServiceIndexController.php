<?php

namespace App\Controller;

use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Routing\RouterInterface;

/**
 * GET / lists every route this service answers (api-auth#5). It is the public proof
 * that api-auth only exposes the central login: anything outside this list is 404.
 */
final class ServiceIndexController
{
    public function __construct(private RouterInterface $router) {}

    #[Route('/', name: 'service_index', methods: ['GET'])]
    public function __invoke(): JsonResponse
    {
        return new JsonResponse([
            'service' => 'auth.controleonline.com',
            'endpoints' => self::catalog($this->router),
        ]);
    }

    /** @return list<array{path: string, methods: list<string>}> */
    public static function catalog(RouterInterface $router): array
    {
        $endpoints = [];
        foreach ($router->getRouteCollection() as $name => $route) {
            if (str_starts_with($name, '_')) {
                continue; // framework internals (error pages in dev)
            }
            $endpoints[] = ['path' => $route->getPath(), 'methods' => $route->getMethods() ?: ['ANY']];
        }
        usort($endpoints, static fn (array $a, array $b): int => [$a['path'], implode(',', $a['methods'])] <=> [$b['path'], implode(',', $b['methods'])]);

        return $endpoints;
    }
}
