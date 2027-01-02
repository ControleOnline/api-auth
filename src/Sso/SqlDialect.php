<?php

namespace App\Sso;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Platforms\AbstractMySQLPlatform;

/**
 * SQL dialect of the central model (api-auth#18). Staging and production run on Supabase Postgres and keep the
 * original statements byte for byte. Only the dev environment (d-auth) runs on the free Locaweb MySQL `co_dev`
 * (owner's order, 2027-01-02): there a statement either has a hand-written MySQL twin, or goes through
 * `translate()`, which only rewrites the two constructs that differ in otherwise portable SQL.
 * The MySQL session runs in UTC (MysqlUtcSessionMiddleware), like `timestamptz` on Postgres.
 */
final class SqlDialect
{
    private ?bool $mysql = null;

    public function __construct(private Connection $connection) {}

    public function isMysql(): bool
    {
        return $this->mysql ??= $this->connection->getDatabasePlatform() instanceof AbstractMySQLPlatform;
    }

    /** The Postgres statement as is, or its MySQL twin (or its translation when the twin is omitted). */
    public function pick(string $postgres, ?string $mysql = null): string
    {
        if (!$this->isMysql()) {
            return $postgres;
        }

        return $mysql ?? self::translate($postgres);
    }

    /** `now()` → `NOW(6)` (microseconds, like Postgres) and `col::text` → `col` (ids are already CHAR(36) on MySQL). */
    public static function translate(string $sql): string
    {
        return str_replace(['now()', '::text'], ['NOW(6)', ''], $sql);
    }

    /** Booleans bound as parameters: Postgres takes 'true'/'false', MySQL strict mode only 1/0. */
    public function bool(bool $value): string|int
    {
        if ($this->isMysql()) {
            return $value ? 1 : 0;
        }

        return $value ? 'true' : 'false';
    }

    /** RFC 4122 v4; MySQL has no gen_random_uuid() default, so ids are generated here. */
    public static function uuid(): string
    {
        $bytes = random_bytes(16);
        $bytes[6] = chr((ord($bytes[6]) & 0x0f) | 0x40);
        $bytes[8] = chr((ord($bytes[8]) & 0x3f) | 0x80);

        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($bytes), 4));
    }
}
