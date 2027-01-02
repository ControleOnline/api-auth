# Ambiente dev do api-auth: MySQL da Locaweb + provedor de identidade local

Ordem do Luiz (02/01/2027, api-auth#18): o dev **não usa Supabase**. O
`d-auth.controleonline.com` roda no MySQL gratuito da Locaweb (`co_dev`,
TeamPass 103), com as senhas guardadas pelo próprio api-auth. Staging e
produção continuam no Supabase (`docs/technical/database-supabase.md`), sem
nenhuma mudança de comportamento.

## Variáveis do `.env.local` do dev

| Variável | Valor no dev |
| --- | --- |
| `DATABASE_DRIVER` | `pdo_mysql` |
| `DATABASE_SERVER_VERSION` | `5.7.32` (o `co_dev` é MySQL 5.7 da Percona) |
| `DATABASE_CHARSET` | `utf8mb4` |
| `DATABASE_HOST` / `PORT` / `NAME` / `USER` / `PASSWORD` | do `co_dev` (TeamPass 103) |
| `SSO_IDENTITY_PROVIDER` | `local` |
| `SSO_ALLOW_LOCAL_IDENTITY` | `1` (só no dev) |
| `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_KEY` | vazias |

## Trava (fail-closed)

`SSO_IDENTITY_PROVIDER=local` só sobe com `SSO_ALLOW_LOCAL_IDENTITY=1` **e**
sem nenhuma credencial do Supabase. Se alguém copiar `local` para o
`.env.local` de staging ou produção (que têm as chaves do Supabase), o kernel
se recusa a subir (`Kernel::boot` → `IdentityProviderFactory::assertAllowed`).
O valor padrão é `supabase`.

## O que muda no código

- `SqlDialect`: no Postgres as queries continuam idênticas, byte a byte. No
  MySQL, cada query específica do Postgres (`RETURNING`, `ON CONFLICT`,
  `make_interval`, `jsonb`, `DELETE … USING`) tem uma versão para o MySQL. Nas
  outras, só `now()` e `::text` são reescritos.
- `MysqlUtcSessionMiddleware`: a sessão do MySQL roda em UTC, como o
  `timestamptz` do Postgres, e em modo estrito (`STRICT_ALL_TABLES`): o
  `sql_mode` global do `co_dev` é vazio, e sem isso o MySQL cortaria valores
  longos em silêncio em vez de dar erro.
- `SsoSchema::mysql()`: o mesmo modelo em MySQL. Os índices únicos parciais
  viram colunas geradas. O `co_dev` é MySQL 5.7, que aceita `CHECK` mas não
  aplica. Por isso cada `CHECK` (regra de e-mail, listas de status, domínio
  minúsculo) também tem gatilhos `BEFORE INSERT/UPDATE` com a mesma condição,
  que devolvem o erro SQLSTATE 23514, igual ao Postgres.
- Provedor local (`LocalPasswordClient`, `LocalEmailOtpClient`,
  `LocalAdminClient`, tabelas `sso_local_credential` e `sso_local_otp`):
  - senha e código OTP ficam guardados com `password_hash`;
  - o OTP vale 10 minutos, aceita no máximo 5 tentativas e só pode ser usado
    uma vez;
  - o código OTP vai **só para o log** da aplicação, nunca para a resposta
    HTTP (o api-auth não tem mailer).

## Comandos (DevOps, no host do dev)

```bash
php bin/console sso:schema:install            # tabelas sso_* e sso_local_* no co_dev
php bin/console sso:dev:seed --dry-run        # mostra o que seria criado
php bin/console sso:dev:seed --tenant-host=d.controleonline.com --link=qa.admin:<legacy_user_id>
```

O `sso:dev:seed` cria `qa.admin`, `qa.employee` e `qa.user` em `@example.com`
(domínio reservado, sem caixa postal real), e só roda com o provedor local.
Rodar de novo não duplica nada (é idempotente). A senha vem de `--password`
ou de `SSO_DEV_SEED_PASSWORD`; sem elas, o comando gera uma senha e a mostra
uma única vez no terminal. Guarde essa senha no TeamPass.

## `/health` público

Desde api-auth#18, o `/health` mostra só `status`, `contract` e o check do
banco (`metrics: false` em `config/packages/healthcheck.yaml`). As métricas de
host, memória, CPU, disco e logs saíram da superfície pública.
