<?php

// api-auth is a lean fork of api-community (api-auth#5): only what the central
// login needs. No API Platform, ORM, Twig or business modules.
return [
    Symfony\Bundle\FrameworkBundle\FrameworkBundle::class => ['all' => true],
    Doctrine\Bundle\DoctrineBundle\DoctrineBundle::class => ['all' => true],
    Nelmio\CorsBundle\NelmioCorsBundle::class => ['all' => true],
    Symfony\Bundle\MonologBundle\MonologBundle::class => ['all' => true],
    ControleOnline\Healthcheck\Bridge\Symfony\HealthcheckBundle::class => ['all' => true],
];
