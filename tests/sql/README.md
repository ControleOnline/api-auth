# Teste da validação de e-mail no Postgres (api-auth#5)

`sso_email_guard.sql` exercita `sso_email_is_valid`, o CHECK, a trigger de `sso_identity`, o UNIQUE em `lower(email)` e a
trigger de `auth.users`. Rodar contra um Postgres **descartável** (nunca produção), depois de criar um `auth.users` falso:

    psql -v ON_ERROR_STOP=0 -f - <<< "CREATE SCHEMA IF NOT EXISTS auth; CREATE TABLE IF NOT EXISTS auth.users (id uuid primary key default gen_random_uuid(), email text, phone text);"
    bin/console sso:schema:install --with-auth-trigger        # aponta para o Postgres descartável
    psql -f tests/sql/sso_email_guard.sql

Esperado (16 comandos): ERRO em `Ana@X.com`, duplicado `ana@x.com`, `joao`, `a b@x.com`, ` ana2@x.com`, `a..b@x.com`,
`a@x`, `NULL`, `UPDATE ... 'ANA@x.com'`, `auth.users` com `bad login`, `NULL` e `UPDATE ... 'Bad@x.com'`;
OK no primeiro `ana@x.com`, `joao.3@usuarios.controleonline.com`, `ok.new@x.com`, `good@x.com` e no UPDATE de `phone`.
Os SELECTs finais devem listar só `joao.3@usuarios...`, `ok.new@x.com` e `good@x.com`.
Resultado verificado em 28/12/2026 com PostgreSQL 16.16 (modo single-user), instalando o schema duas vezes (idempotência).
