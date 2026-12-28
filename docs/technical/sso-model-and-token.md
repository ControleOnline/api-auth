# SSO: modelo central e contrato do token (api-auth#5)

## Modelo (Supabase Postgres, `sso:schema:install`)
- `sso_identity`: uma pessoa = uma identidade central. Chave de login: e-mail **ou** telefone (únicos). `auth_user_id` liga ao `auth.users` do Supabase (a senha fica lá, nunca em claro aqui).
- `sso_tenant_link`: vínculo identidade × tenant (`tenant_host`), com `role`, `status` (`active`/`revoked`), `is_default` e `legacy_user_id` (id em `users` do tenant). Único por (identidade, tenant).
- `sso_audit`: quem fez o quê (revogação, padrão, migração).
- Só papéis **operáveis** viram vínculo (owner, director, manager, admin, employee, salesman, franchisee, courier, professor). Cliente, fornecedor e demais relações da cadeia comercial nunca viram vínculo nem empresa operável.
- Revogar (`status=revoked`) corta o acesso ao tenant e mantém a identidade.

## Fluxo
1. `POST /sso/login` `{login, password}`: a senha é conferida no Supabase Auth.
   - 0 vínculos ativos: `401 {status: denied}` (fail-closed; mesma resposta de senha errada).
   - 1 vínculo: `200 {status: ok, tenant, tenants, token}`.
   - vários: `200 {status: choose, tenants, ticket}` (o ticket vale 5 min e **não** serve como token de API).
2. `POST /sso/select` `{ticket, tenant}`: `200 {status: ok, token}` ou `403 denied` se não há vínculo ativo.

## Token (JWT HS256, 15 min)
Claims: `iss=auth.controleonline.com`, `sub` (id da identidade central), `tenant` (app host), `role`, `uid` (users.id legado no tenant, opcional), `iat`, `exp`, `jti`.

Uma API deve validar assinatura, `iss` e `exp`, e exigir `tenant == host da requisição` (token do tenant A é negado no B). Qualquer falha = 401. Implementação de referência: `App\Sso\CentralToken::verify`.

Segredos (`SSO_TOKEN_SECRET`, `SSO_TICKET_SECRET` com ≥ 32 bytes, `SUPABASE_URL`, `SUPABASE_ANON_KEY`) ficam em `.env.local` no servidor (TeamPass), nunca no repositório.

## Ainda fora desta entrega
- Refresh/logout central, rate limit do `/sso/login`, tela de vínculos e tenant padrão.
- Enxugar o fork (remover módulos e endpoints que não são de auth) e mover a hospedagem para o plano compartilhado da Locaweb (complementos do Luiz em api-auth#5).
