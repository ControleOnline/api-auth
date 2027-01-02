<?php

namespace App\Sso;

/**
 * Postgres (Supabase) schema of the central model. Idempotent; run by `sso:schema:install`.
 * The e-mail rule is enforced by the DATABASE (function + CHECK + BEFORE INSERT/UPDATE trigger + UNIQUE lower(email)
 * on sso_identity_email),
 * so no code path, script or manual insert can store a login that is not a valid e-mail.
 */
final class SsoSchema
{
    /** Same rule as EmailRule::REGEX (POSIX ERE). */
    private const EMAIL_FUNCTION = <<<'SQL'
CREATE OR REPLACE FUNCTION sso_email_is_valid(v text) RETURNS boolean
LANGUAGE sql IMMUTABLE AS $f$
    SELECT v IS NOT NULL
       AND v = lower(btrim(v))
       AND length(v) <= 254
       AND position('..' in v) = 0
       AND position('@' in v) BETWEEN 2 AND 65
       AND v ~ '^[a-z0-9]([a-z0-9._%+-]*[a-z0-9])?@[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'
$f$
SQL;

    private const IDENTITY_GUARD = <<<'SQL'
CREATE OR REPLACE FUNCTION sso_identity_email_guard() RETURNS trigger
LANGUAGE plpgsql AS $f$
BEGIN
    IF NOT sso_email_is_valid(NEW.email) THEN
        RAISE EXCEPTION 'sso_identity.email must be a valid lower-case e-mail' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$f$
SQL;

    private const CHECK_CONSTRAINT = <<<'SQL'
DO $f$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'sso_identity_email_valid' AND conrelid = 'sso_identity'::regclass) THEN
        ALTER TABLE sso_identity ADD CONSTRAINT sso_identity_email_valid CHECK (sso_email_is_valid(email));
    END IF;
END $f$
SQL;

    public const SQL = [
        'CREATE EXTENSION IF NOT EXISTS pgcrypto',
        self::EMAIL_FUNCTION,
        'CREATE TABLE IF NOT EXISTS sso_identity (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            auth_user_id uuid NULL UNIQUE,
            email text NOT NULL,
            phone text NULL,
            technical_email boolean NOT NULL DEFAULT false,
            status text NOT NULL DEFAULT \'active\' CHECK (status IN (\'active\',\'disabled\')),
            migration_batch text NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now()
        )',
        self::CHECK_CONSTRAINT,
        self::IDENTITY_GUARD,
        'DROP TRIGGER IF EXISTS sso_identity_email_guard ON sso_identity',
        'CREATE TRIGGER sso_identity_email_guard BEFORE INSERT OR UPDATE OF email ON sso_identity
            FOR EACH ROW EXECUTE FUNCTION sso_identity_email_guard()',
        // Set when the identity was merged into another one (it stays disabled, its tokens stop working).
        'ALTER TABLE sso_identity ADD COLUMN IF NOT EXISTS merged_into uuid NULL REFERENCES sso_identity(id)',
        // N verified e-mails per natural person (Luiz 28/12, api-auth#5). Any verified row logs in to the SAME
        // identity. The e-mail is GLOBALLY unique here, so one address never reaches two people.
        // auth_user_id = the Supabase account that holds the password of THIS address (the primary one, or an
        // account that came in by merge and keeps its own password); null = uses the identity's credential.
        'CREATE TABLE IF NOT EXISTS sso_identity_email (
            id bigserial PRIMARY KEY,
            identity_id uuid NOT NULL REFERENCES sso_identity(id) ON DELETE CASCADE,
            email text NOT NULL CHECK (sso_email_is_valid(email)),
            auth_user_id uuid NULL UNIQUE,
            is_primary boolean NOT NULL DEFAULT false,
            verified_at timestamptz NULL,
            source text NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now()
        )',
        'CREATE UNIQUE INDEX IF NOT EXISTS sso_identity_email_global_uq ON sso_identity_email (lower(email))',
        'CREATE UNIQUE INDEX IF NOT EXISTS sso_identity_email_primary_uq ON sso_identity_email (identity_id) WHERE is_primary',
        'CREATE INDEX IF NOT EXISTS sso_identity_email_identity_idx ON sso_identity_email (identity_id)',
        // Backfill: the e-mail of every existing identity becomes its primary, verified row (idempotent).
        'INSERT INTO sso_identity_email (identity_id, email, auth_user_id, is_primary, verified_at, source)
            SELECT i.id, i.email, i.auth_user_id, true, i.created_at, \'identity\' FROM sso_identity i
             WHERE i.merged_into IS NULL AND NOT EXISTS (SELECT 1 FROM sso_identity_email e WHERE e.identity_id = i.id)
            ON CONFLICT DO NOTHING',
        // Uniqueness now lives in sso_identity_email; sso_identity.email only mirrors the primary address.
        'DROP INDEX IF EXISTS sso_identity_email_uq',
        // Merge of two identities of the same person: a dispute (e-mail proven by one, owned by the other) or an
        // ambiguous migration candidate waits here as `pending` until a human decides. Never merged blindly.
        'CREATE TABLE IF NOT EXISTS sso_identity_merge (
            id bigserial PRIMARY KEY,
            target_identity_id uuid NOT NULL REFERENCES sso_identity(id),
            source_identity_id uuid NOT NULL REFERENCES sso_identity(id),
            email text NULL,
            reason text NOT NULL,
            status text NOT NULL DEFAULT \'pending\' CHECK (status IN (\'pending\',\'applied\',\'rejected\')),
            evidence jsonb NULL,
            decided_by text NULL,
            decided_at timestamptz NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            CHECK (target_identity_id <> source_identity_id)
        )',
        'CREATE UNIQUE INDEX IF NOT EXISTS sso_identity_merge_pending_uq ON sso_identity_merge
            (least(target_identity_id, source_identity_id), greatest(target_identity_id, source_identity_id)) WHERE status = \'pending\'',
        // One row per (identity, tenant host, legacy user): the same e-mail may own several users of a tenant.
        // people_id = the NATURAL PERSON in that tenant (users are always natural persons; a company is optional).
        'CREATE TABLE IF NOT EXISTS sso_tenant_link (
            id bigserial PRIMARY KEY,
            identity_id uuid NOT NULL REFERENCES sso_identity(id) ON DELETE CASCADE,
            tenant_host text NOT NULL,
            tenant_id text NULL,
            legacy_user_id integer NOT NULL,
            people_id integer NULL,
            legacy_login text NULL,
            role text NOT NULL,
            status text NOT NULL DEFAULT \'active\' CHECK (status IN (\'active\',\'revoked\',\'review\')),
            is_default boolean NOT NULL DEFAULT false,
            migration_batch text NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            UNIQUE (identity_id, tenant_host, legacy_user_id)
        )',
        'CREATE INDEX IF NOT EXISTS sso_tenant_link_host_idx ON sso_tenant_link (tenant_host)',
        // Status the link had before a revoke (api-community#1064): reactivating restores it, so a `review`
        // link never becomes `active` by a revoke + reactivate round trip. Null = unknown, restored as `review`.
        'ALTER TABLE sso_tenant_link ADD COLUMN IF NOT EXISTS revoked_from text NULL CHECK (revoked_from IN (\'active\',\'review\'))',
        'CREATE INDEX IF NOT EXISTS sso_tenant_link_legacy_idx ON sso_tenant_link (tenant_host, legacy_user_id)',
        'CREATE UNIQUE INDEX IF NOT EXISTS sso_tenant_link_default_uq ON sso_tenant_link (identity_id) WHERE is_default',
        // Access of a tenant user (natural person) to an OPERABLE company (legal person) of that tenant.
        // Only operable roles are stored: a customer/provider of the commercial chain never becomes a company here.
        'CREATE TABLE IF NOT EXISTS sso_company_link (
            id bigserial PRIMARY KEY,
            tenant_link_id bigint NOT NULL REFERENCES sso_tenant_link(id) ON DELETE CASCADE,
            company_people_id integer NOT NULL,
            role text NOT NULL,
            status text NOT NULL DEFAULT \'active\' CHECK (status IN (\'active\',\'revoked\')),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            UNIQUE (tenant_link_id, company_people_id)
        )',
        // READ-ONLY projection of Multitenancy `people_domain` (Luiz 28/12: the control plane is the source of
        // truth; Auth only reads). Written exclusively by POST /sso/domains with the control-plane key.
        'CREATE TABLE IF NOT EXISTS sso_people_domain (
            domain text PRIMARY KEY CHECK (domain = lower(domain)),
            tenant_host text NOT NULL,
            people_id integer NOT NULL,
            company_name text NULL,
            domain_type text NOT NULL,
            app_type text NULL,
            api_domain text NULL,
            theme jsonb NULL,
            synced_at timestamptz NOT NULL DEFAULT now()
        )',
        'CREATE INDEX IF NOT EXISTS sso_people_domain_company_idx ON sso_people_domain (tenant_host, people_id)',
        // Fixed-window counters of the login/select rate limit (Security, api-auth#5).
        'CREATE TABLE IF NOT EXISTS sso_rate_limit (
            bucket text PRIMARY KEY,
            window_start timestamptz NOT NULL DEFAULT now(),
            hits integer NOT NULL DEFAULT 0
        )',
        'CREATE TABLE IF NOT EXISTS sso_audit (
            id bigserial PRIMARY KEY,
            at timestamptz NOT NULL DEFAULT now(),
            actor text NOT NULL,
            action text NOT NULL,
            identity_id uuid NULL,
            tenant_host text NULL,
            detail jsonb NULL
        )',
        // Central session (app-community#2331): rotating refresh tokens, one family per login/app. Only the
        // sha256 of the opaque token is stored; a reused (already rotated) token revokes its whole family.
        'CREATE TABLE IF NOT EXISTS sso_session (
            id bigserial PRIMARY KEY,
            identity_id uuid NOT NULL,
            family uuid NOT NULL,
            token_hash text NOT NULL UNIQUE,
            tenant_host text NULL,
            company_id bigint NULL,
            client text NOT NULL,
            expires_at timestamptz NOT NULL,
            family_expires_at timestamptz NOT NULL,
            used_at timestamptz NULL,
            revoked_at timestamptz NULL,
            created_at timestamptz NOT NULL DEFAULT now()
        )',
        'CREATE INDEX IF NOT EXISTS sso_session_family_idx ON sso_session (family)',
        'CREATE INDEX IF NOT EXISTS sso_session_identity_idx ON sso_session (identity_id)',
        // One-time code that hands a session from sso.controleonline.com to an app (bound to the return URL).
        'CREATE TABLE IF NOT EXISTS sso_handoff (
            code_hash text PRIMARY KEY,
            identity_id uuid NOT NULL,
            redirect_uri text NOT NULL,
            tenant_host text NOT NULL,
            company_id bigint NULL,
            expires_at timestamptz NOT NULL,
            used_at timestamptz NULL,
            created_at timestamptz NOT NULL DEFAULT now()
        )',
    ];

    /**
     * Guard on Supabase `auth.users` (the table that holds the real login). Installed only with
     * `sso:schema:install --with-auth-trigger` (production: run by the coordinator, after a backup).
     * Rows that already exist are NOT checked (a trigger only sees new writes); new users and e-mail
     * changes must carry a valid lower-case e-mail.
     */
    public const AUTH_TRIGGER_SQL = [
        <<<'SQL'
CREATE OR REPLACE FUNCTION sso_auth_users_email_guard() RETURNS trigger
LANGUAGE plpgsql AS $f$
BEGIN
    IF TG_OP = 'INSERT' OR NEW.email IS DISTINCT FROM OLD.email THEN
        IF NOT sso_email_is_valid(NEW.email) THEN
            RAISE EXCEPTION 'auth.users.email must be a valid lower-case e-mail' USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END
$f$
SQL,
        'DROP TRIGGER IF EXISTS sso_auth_users_email_guard ON auth.users',
        'CREATE TRIGGER sso_auth_users_email_guard BEFORE INSERT OR UPDATE OF email ON auth.users
            FOR EACH ROW EXECUTE FUNCTION sso_auth_users_email_guard()',
    ];

    /** Caminho de volta of the auth trigger. */
    public const AUTH_TRIGGER_DROP_SQL = [
        'DROP TRIGGER IF EXISTS sso_auth_users_email_guard ON auth.users',
        'DROP FUNCTION IF EXISTS sso_auth_users_email_guard()',
    ];

    /**
     * Same model on MySQL (api-auth#18): ONLY for the dev database (free Locaweb `co_dev`, owner's order
     * 2027-01-02). `co_dev` is MySQL 5.7.32 (Percona), which parses CHECK constraints and IGNORES them. Differences
     * from Postgres:
     * - uuid → CHAR(36) generated in PHP (SqlDialect::uuid), timestamptz → DATETIME(6) (session in UTC), jsonb → JSON;
     * - every CHECK (e-mail rule, status lists, lower-case domain, distinct merge pair) is declared as CHECK (enforced
     *   from MySQL 8.0.16) AND enforced by BEFORE INSERT/UPDATE triggers with the same condition (5.7), which raise
     *   SQLSTATE 23514 like the Postgres CHECK. The e-mail columns are binary-collated, so case counts;
     * - partial unique indexes (`WHERE is_primary`, `WHERE is_default`, pending merge pair) → unique index on a
     *   STORED generated column that is NULL outside the condition (NULLs never collide);
     * - no ON DELETE CASCADE from sso_identity: MySQL forbids it on the base column of a generated column, and no
     *   code path deletes identities.
     * Tables only (no backfill): the dev database starts empty.
     *
     * @return list<string>
     */
    public static function mysql(): array
    {
        $email = static fn (string $column): string => sprintf(
            "%1\$s = LOWER(TRIM(%1\$s)) AND CHAR_LENGTH(%1\$s) <= 254 AND LOCATE('..', %1\$s) = 0"
            . " AND LOCATE('@', %1\$s) BETWEEN 2 AND 65 AND %1\$s REGEXP '%2\$s'",
            $column,
            str_replace('\\', '\\\\', EmailRule::REGEX)
        );
        $table = ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
        $status = static fn (string $column, string ...$allowed): string => sprintf(
            '%s IN (%s)',
            $column,
            implode(',', array_map(static fn (string $v): string => "'" . $v . "'", $allowed))
        );

        return array_merge([
            'CREATE TABLE IF NOT EXISTS sso_identity (
                id CHAR(36) NOT NULL PRIMARY KEY,
                auth_user_id CHAR(36) NULL UNIQUE,
                email VARCHAR(254) COLLATE utf8mb4_bin NOT NULL,
                phone VARCHAR(64) NULL,
                technical_email TINYINT(1) NOT NULL DEFAULT 0,
                status VARCHAR(16) NOT NULL DEFAULT \'active\',
                migration_batch VARCHAR(191) NULL,
                merged_into CHAR(36) NULL,
                created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
                updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
                CONSTRAINT sso_identity_status_chk CHECK (status IN (\'active\',\'disabled\')),
                CONSTRAINT sso_identity_email_valid CHECK (' . $email('email') . '),
                CONSTRAINT sso_identity_merged_fk FOREIGN KEY (merged_into) REFERENCES sso_identity(id)
            )' . $table,
            'CREATE TABLE IF NOT EXISTS sso_identity_email (
                id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
                identity_id CHAR(36) NOT NULL,
                email VARCHAR(254) COLLATE utf8mb4_bin NOT NULL,
                auth_user_id CHAR(36) NULL UNIQUE,
                is_primary TINYINT(1) NOT NULL DEFAULT 0,
                verified_at DATETIME(6) NULL,
                source VARCHAR(32) NOT NULL,
                created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
                primary_identity CHAR(36) GENERATED ALWAYS AS (IF(is_primary, identity_id, NULL)) STORED,
                UNIQUE KEY sso_identity_email_global_uq (email),
                UNIQUE KEY sso_identity_email_primary_uq (primary_identity),
                KEY sso_identity_email_identity_idx (identity_id),
                CONSTRAINT sso_identity_email_valid_chk CHECK (' . $email('email') . '),
                CONSTRAINT sso_identity_email_identity_fk FOREIGN KEY (identity_id) REFERENCES sso_identity(id)
            )' . $table,
            'CREATE TABLE IF NOT EXISTS sso_identity_merge (
                id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
                target_identity_id CHAR(36) NOT NULL,
                source_identity_id CHAR(36) NOT NULL,
                email VARCHAR(254) NULL,
                reason VARCHAR(64) NOT NULL,
                status VARCHAR(16) NOT NULL DEFAULT \'pending\',
                evidence JSON NULL,
                decided_by VARCHAR(191) NULL,
                decided_at DATETIME(6) NULL,
                created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
                pending_pair VARCHAR(73) GENERATED ALWAYS AS (IF(status = \'pending\', CONCAT(LEAST(target_identity_id, source_identity_id), \'|\', GREATEST(target_identity_id, source_identity_id)), NULL)) STORED,
                UNIQUE KEY sso_identity_merge_pending_uq (pending_pair),
                CONSTRAINT sso_identity_merge_status_chk CHECK (status IN (\'pending\',\'applied\',\'rejected\')),
                CONSTRAINT sso_identity_merge_distinct_chk CHECK (target_identity_id <> source_identity_id),
                CONSTRAINT sso_identity_merge_target_fk FOREIGN KEY (target_identity_id) REFERENCES sso_identity(id),
                CONSTRAINT sso_identity_merge_source_fk FOREIGN KEY (source_identity_id) REFERENCES sso_identity(id)
            )' . $table,
            'CREATE TABLE IF NOT EXISTS sso_tenant_link (
                id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
                identity_id CHAR(36) NOT NULL,
                tenant_host VARCHAR(191) NOT NULL,
                tenant_id VARCHAR(191) NULL,
                legacy_user_id INT NOT NULL,
                people_id INT NULL,
                legacy_login VARCHAR(191) NULL,
                role VARCHAR(32) NOT NULL,
                status VARCHAR(16) NOT NULL DEFAULT \'active\',
                revoked_from VARCHAR(16) NULL,
                is_default TINYINT(1) NOT NULL DEFAULT 0,
                migration_batch VARCHAR(191) NULL,
                created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
                updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
                default_identity CHAR(36) GENERATED ALWAYS AS (IF(is_default, identity_id, NULL)) STORED,
                UNIQUE KEY sso_tenant_link_uq (identity_id, tenant_host, legacy_user_id),
                UNIQUE KEY sso_tenant_link_default_uq (default_identity),
                KEY sso_tenant_link_host_idx (tenant_host),
                KEY sso_tenant_link_legacy_idx (tenant_host, legacy_user_id),
                CONSTRAINT sso_tenant_link_status_chk CHECK (status IN (\'active\',\'revoked\',\'review\')),
                CONSTRAINT sso_tenant_link_revoked_from_chk CHECK (revoked_from IN (\'active\',\'review\')),
                CONSTRAINT sso_tenant_link_identity_fk FOREIGN KEY (identity_id) REFERENCES sso_identity(id)
            )' . $table,
            'CREATE TABLE IF NOT EXISTS sso_company_link (
                id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
                tenant_link_id BIGINT NOT NULL,
                company_people_id INT NOT NULL,
                role VARCHAR(32) NOT NULL,
                status VARCHAR(16) NOT NULL DEFAULT \'active\',
                created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
                updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
                UNIQUE KEY sso_company_link_uq (tenant_link_id, company_people_id),
                CONSTRAINT sso_company_link_status_chk CHECK (status IN (\'active\',\'revoked\')),
                CONSTRAINT sso_company_link_tenant_fk FOREIGN KEY (tenant_link_id) REFERENCES sso_tenant_link(id) ON DELETE CASCADE
            )' . $table,
            'CREATE TABLE IF NOT EXISTS sso_people_domain (
                domain VARCHAR(191) COLLATE utf8mb4_bin NOT NULL PRIMARY KEY,
                tenant_host VARCHAR(191) NOT NULL,
                people_id INT NOT NULL,
                company_name VARCHAR(255) NULL,
                domain_type VARCHAR(32) NOT NULL,
                app_type VARCHAR(32) NULL,
                api_domain VARCHAR(191) NULL,
                theme JSON NULL,
                synced_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
                KEY sso_people_domain_company_idx (tenant_host, people_id),
                CONSTRAINT sso_people_domain_lower_chk CHECK (domain = LOWER(domain))
            )' . $table,
            'CREATE TABLE IF NOT EXISTS sso_rate_limit (
                bucket VARCHAR(191) NOT NULL PRIMARY KEY,
                window_start DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
                hits INT NOT NULL DEFAULT 0
            )' . $table,
            'CREATE TABLE IF NOT EXISTS sso_audit (
                id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
                at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
                actor VARCHAR(191) NOT NULL,
                action VARCHAR(64) NOT NULL,
                identity_id CHAR(36) NULL,
                tenant_host VARCHAR(191) NULL,
                detail JSON NULL
            )' . $table,
            // Central session (app-community#2331); times are UTC (see CentralSessionStore::mysqlTime).
            'CREATE TABLE IF NOT EXISTS sso_session (
                id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
                identity_id CHAR(36) NOT NULL,
                family CHAR(36) NOT NULL,
                token_hash CHAR(64) NOT NULL UNIQUE,
                tenant_host VARCHAR(191) NULL,
                company_id BIGINT NULL,
                client VARCHAR(64) NOT NULL,
                expires_at DATETIME(6) NOT NULL,
                family_expires_at DATETIME(6) NOT NULL,
                used_at DATETIME(6) NULL,
                revoked_at DATETIME(6) NULL,
                created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
                KEY sso_session_family_idx (family),
                KEY sso_session_identity_idx (identity_id)
            )' . $table,
            'CREATE TABLE IF NOT EXISTS sso_handoff (
                code_hash CHAR(64) NOT NULL PRIMARY KEY,
                identity_id CHAR(36) NOT NULL,
                redirect_uri TEXT NOT NULL,
                tenant_host VARCHAR(191) NOT NULL,
                company_id BIGINT NULL,
                expires_at DATETIME(6) NOT NULL,
                used_at DATETIME(6) NULL,
                created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
            )' . $table,
        ],
            // CHECK twins for MySQL 5.7 (see the docblock). Same conditions as the CHECK constraints above.
            self::mysqlCheckTriggers('sso_identity', [
                'sso_identity_status_chk' => $status('NEW.status', 'active', 'disabled'),
                'sso_identity_email_valid' => $email('NEW.email'),
            ]),
            self::mysqlCheckTriggers('sso_identity_email', [
                'sso_identity_email_valid_chk' => $email('NEW.email'),
            ]),
            self::mysqlCheckTriggers('sso_identity_merge', [
                'sso_identity_merge_status_chk' => $status('NEW.status', 'pending', 'applied', 'rejected'),
                'sso_identity_merge_distinct_chk' => 'NEW.target_identity_id <> NEW.source_identity_id',
            ]),
            self::mysqlCheckTriggers('sso_tenant_link', [
                'sso_tenant_link_status_chk' => $status('NEW.status', 'active', 'revoked', 'review'),
                'sso_tenant_link_revoked_from_chk' => $status('NEW.revoked_from', 'active', 'review'),
            ]),
            self::mysqlCheckTriggers('sso_company_link', [
                'sso_company_link_status_chk' => $status('NEW.status', 'active', 'revoked'),
            ]),
            self::mysqlCheckTriggers('sso_people_domain', [
                'sso_people_domain_lower_chk' => 'NEW.domain = LOWER(NEW.domain)',
            ]),
        );
    }

    /**
     * BEFORE INSERT and BEFORE UPDATE triggers that raise SQLSTATE 23514 when a condition is FALSE. A NULL result
     * passes, exactly like a CHECK constraint. Idempotent (drop + create). MySQL 5.7 ignores CHECK constraints.
     *
     * @param array<string, string> $checks constraint name => condition over NEW.<column>
     *
     * @return list<string>
     */
    private static function mysqlCheckTriggers(string $table, array $checks): array
    {
        $body = '';
        foreach ($checks as $name => $condition) {
            $body .= sprintf("IF NOT (%s) THEN SIGNAL SQLSTATE '23514' SET MESSAGE_TEXT = 'check constraint %s violated'; END IF; ", $condition, $name);
        }
        $statements = [];
        foreach (['insert' => 'INSERT', 'update' => 'UPDATE'] as $suffix => $event) {
            $trigger = $table . '_chk_' . $suffix;
            $statements[] = 'DROP TRIGGER IF EXISTS ' . $trigger;
            $statements[] = sprintf('CREATE TRIGGER %s BEFORE %s ON %s FOR EACH ROW BEGIN %sEND', $trigger, $event, $table, $body);
        }

        return $statements;
    }

    /**
     * Credentials of the LOCAL identity provider (api-auth#18, dev only, see IdentityProviderFactory): what Supabase
     * Auth keeps in `auth.users` when the provider is `supabase`. Password and OTP are stored hashed (password_hash);
     * `expires_at` is a unix timestamp, so it does not depend on the session time zone.
     *
     * @return list<string>
     */
    public static function localIdentity(bool $mysql): array
    {
        if ($mysql) {
            return [
                'CREATE TABLE IF NOT EXISTS sso_local_credential (
                    auth_user_id CHAR(36) NOT NULL PRIMARY KEY,
                    email VARCHAR(254) COLLATE utf8mb4_bin NOT NULL UNIQUE,
                    password_hash VARCHAR(255) NULL,
                    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
                    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci',
                'CREATE TABLE IF NOT EXISTS sso_local_otp (
                    email VARCHAR(254) COLLATE utf8mb4_bin NOT NULL PRIMARY KEY,
                    code_hash VARCHAR(255) NOT NULL,
                    expires_at BIGINT NOT NULL,
                    attempts INT NOT NULL DEFAULT 0
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci',
            ];
        }

        return [
            'CREATE TABLE IF NOT EXISTS sso_local_credential (
                auth_user_id uuid PRIMARY KEY,
                email text NOT NULL UNIQUE,
                password_hash text NULL,
                created_at timestamptz NOT NULL DEFAULT now(),
                updated_at timestamptz NOT NULL DEFAULT now()
            )',
            'CREATE TABLE IF NOT EXISTS sso_local_otp (
                email text PRIMARY KEY,
                code_hash text NOT NULL,
                expires_at bigint NOT NULL,
                attempts integer NOT NULL DEFAULT 0
            )',
        ];
    }
}
