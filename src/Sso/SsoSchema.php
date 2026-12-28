<?php

namespace App\Sso;

/** Postgres (Supabase) schema of the central model. Idempotent; run by `sso:schema:install`. */
final class SsoSchema
{
    public const SQL = [
        'CREATE TABLE IF NOT EXISTS sso_identity (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            auth_user_id uuid NULL UNIQUE,
            email text NULL,
            phone text NULL,
            status text NOT NULL DEFAULT \'active\' CHECK (status IN (\'active\',\'disabled\')),
            migration_batch text NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now()
        )',
        'CREATE UNIQUE INDEX IF NOT EXISTS sso_identity_email_uq ON sso_identity (lower(email)) WHERE email IS NOT NULL',
        'CREATE UNIQUE INDEX IF NOT EXISTS sso_identity_phone_uq ON sso_identity (phone) WHERE phone IS NOT NULL',
        'CREATE TABLE IF NOT EXISTS sso_tenant_link (
            id bigserial PRIMARY KEY,
            identity_id uuid NOT NULL REFERENCES sso_identity(id) ON DELETE CASCADE,
            tenant_host text NOT NULL,
            legacy_user_id integer NULL,
            role text NOT NULL,
            status text NOT NULL DEFAULT \'active\' CHECK (status IN (\'active\',\'revoked\')),
            is_default boolean NOT NULL DEFAULT false,
            migration_batch text NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            UNIQUE (identity_id, tenant_host)
        )',
        'CREATE INDEX IF NOT EXISTS sso_tenant_link_host_idx ON sso_tenant_link (tenant_host)',
        'CREATE UNIQUE INDEX IF NOT EXISTS sso_tenant_link_default_uq ON sso_tenant_link (identity_id) WHERE is_default',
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
}
