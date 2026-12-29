<?php

namespace App\Sso;

/**
 * Postgres (Supabase) schema of the central model. Idempotent; run by `sso:schema:install`.
 * The e-mail rule is enforced by the DATABASE (function + CHECK + BEFORE INSERT/UPDATE trigger + UNIQUE lower(email)),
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
        'CREATE UNIQUE INDEX IF NOT EXISTS sso_identity_email_uq ON sso_identity (lower(email))',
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
}
