<?php

namespace App\Sso;

use Doctrine\DBAL\Driver;
use Doctrine\DBAL\Driver\Connection as DriverConnection;
use Doctrine\DBAL\Driver\Middleware;
use Doctrine\DBAL\Driver\Middleware\AbstractDriverMiddleware;

/**
 * Dev database on MySQL (api-auth#18): every session runs in UTC, so NOW(6)/CURRENT_TIMESTAMP(6) and the
 * DATETIME(6) columns mean the same instant as `timestamptz` on Postgres. The session is also strict: `co_dev`
 * (MySQL 5.7) has an EMPTY global sql_mode, which would silently truncate over-long values and coerce bad ones
 * instead of failing like Postgres does. Postgres connections are untouched.
 * Registered by DoctrineBundle through autoconfiguration (doctrine.middleware tag).
 */
final class MysqlUtcSessionMiddleware implements Middleware
{
    /** Strict mode without ONLY_FULL_GROUP_BY (not needed by the SSO queries). */
    public const SQL_MODE = 'STRICT_ALL_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION';

    public function wrap(Driver $driver): Driver
    {
        return new class($driver) extends AbstractDriverMiddleware {
            public function connect(#[\SensitiveParameter] array $params): DriverConnection
            {
                $connection = parent::connect($params);
                if (in_array($params['driver'] ?? '', ['pdo_mysql', 'mysqli'], true)) {
                    $connection->exec("SET time_zone = '+00:00', sql_mode = '" . MysqlUtcSessionMiddleware::SQL_MODE . "'");
                }

                return $connection;
            }
        };
    }
}
