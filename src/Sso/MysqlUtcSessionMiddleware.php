<?php

namespace App\Sso;

use Doctrine\DBAL\Driver;
use Doctrine\DBAL\Driver\Connection as DriverConnection;
use Doctrine\DBAL\Driver\Middleware;
use Doctrine\DBAL\Driver\Middleware\AbstractDriverMiddleware;

/**
 * Dev database on MySQL (api-auth#18): every session runs in UTC, so NOW(6)/CURRENT_TIMESTAMP(6) and the
 * DATETIME(6) columns mean the same instant as `timestamptz` on Postgres. Postgres connections are untouched.
 * Registered by DoctrineBundle through autoconfiguration (doctrine.middleware tag).
 */
final class MysqlUtcSessionMiddleware implements Middleware
{
    public function wrap(Driver $driver): Driver
    {
        return new class($driver) extends AbstractDriverMiddleware {
            public function connect(#[\SensitiveParameter] array $params): DriverConnection
            {
                $connection = parent::connect($params);
                if (in_array($params['driver'] ?? '', ['pdo_mysql', 'mysqli'], true)) {
                    $connection->exec("SET time_zone = '+00:00'");
                }

                return $connection;
            }
        };
    }
}
