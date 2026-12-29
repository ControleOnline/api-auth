# SSO: modelo central e contrato do token (api-auth#5)

## Modelo (Supabase Postgres, `sso:schema:install`)
Regras do dono (28/12/2026):
- **Todo usuário é uma pessoa física** (`people_id` = a pessoa no tenant). Empresa é opcional; não existe usuário pessoa jurídica.
- **Todo login é e-mail**, único em `lower(email)`. Quem não tem e-mail recebe um **e-mail técnico** `<login>.<tenantId>@usuarios.controleonline.com` (domínio sem caixa de correio, só no auth; os bancos de origem não mudam).
- **E-mail único**: criar em outro tenant um usuário com e-mail que já existe **vincula** a identidade existente ao novo tenant e à pessoa dele; nunca cria outra. Como o tenant não provou a posse do e-mail, esse vínculo entra como `review` (ver Cadastro).

Tabelas:
- `sso_identity`: uma identidade por e-mail. `email text NOT NULL` + `technical_email`. `auth_user_id` liga ao `auth.users` (a senha fica lá).
- `sso_tenant_link`: identidade × tenant (`tenant_host`) × usuário legado (`legacy_user_id`), com `people_id`, `legacy_login` (só para e-mail técnico), `role`, `status` (`active`/`revoked`/`review`), `is_default`. Um e-mail pode ter vários vínculos no mesmo tenant.
- `sso_audit`: quem fez o quê.
- `role`: o papel operável do usuário (owner, director, manager, admin, employee, salesman, franchisee, courier, professor) ou `user`. Qualquer vínculo `active` dá acesso ao **tenant**; só papel operável dá `company_access` (empresa) no token: sem vínculo operável o usuário loga e não alcança empresa alguma (fail-closed nas empresas).
- `review`: vínculo que **nunca** é selecionado até revisão (fail-closed). Entra assim quando o mesmo login aponta para pessoas diferentes no mesmo tenant e quando um tenant registra um e-mail que **já tem** identidade central (posse do e-mail não provada).

### Validação de e-mail no banco
`sso_email_is_valid(text)` (minúsculas, sem espaço, sem `..`, local ≤ 64, total ≤ 254, domínio com ponto) é usada por: CHECK `sso_identity_email_valid`, trigger `BEFORE INSERT OR UPDATE OF email` em `sso_identity` e `UNIQUE INDEX (lower(email))`. A mesma função pode guardar `auth.users` com `sso:schema:install --with-auth-trigger` (opt-in; produção só com backup). Caminho de volta: `sso:schema:install --drop-auth-trigger`. Teste: `tests/sql/`.

## Fluxo
1. `POST /sso/login` `{login, password, tenant?}`: `login` é o e-mail; um login antigo que não é e-mail só vale com `tenant` (resolve o e-mail técnico do vínculo). A senha é conferida no Supabase Auth.
   - 0 vínculos ativos: `401 {status: denied}` (fail-closed; mesma resposta de senha errada).
   - 1 vínculo: `200 {status: ok, tenant, tenants, token}`.
   - vários: `200 {status: choose, tenants, ticket}` (o ticket vale 5 min e **não** serve como token de API).
2. `POST /sso/select` `{ticket, tenant}`: `200 {status: ok, token}` ou `403 denied` se não há vínculo ativo.

## Token (JWT HS256, 15 min)
Claims: `iss=auth.controleonline.com`, `sub` (id da identidade central), `tenant` (app host), `role`, `company_access`, `uid` (users.id legado no tenant), `people` (pessoa física no tenant), `iat`, `exp`, `jti`.

Uma API deve validar assinatura, `iss` e `exp`, e exigir `tenant == host da requisição` (token do tenant A é negado no B). Qualquer falha = 401. Implementação de referência: `App\Sso\CentralToken::verify`.

**Revogação:** o token não é consultado de novo no servidor; depois de `revoke` ele continua válido até o `exp` (no máximo 15 min). Quem precisa de corte imediato deve checar o vínculo na API.

Segredos (`SSO_TOKEN_SECRET`, `SSO_TICKET_SECRET` com ≥ 32 bytes, `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_KEY`, `SSO_SERVICE_KEYS`) ficam em `.env.local` no servidor (TeamPass), nunca no repositório.

## Ainda fora desta entrega
- Refresh/logout central, tela de vínculos e tenant padrão.
- Promover um vínculo `review` para `active` (prova de posse do e-mail pelo usuário do tenant ou decisão humana).
- Recomendações da revisão de Security, obrigatórias antes do corte de produção: rate limit por IP e por login em `/sso/login` e `/sso/select` (o limite do Supabase conta pelo IP do auth), tempo de resposta igual para identidade inexistente, e `CORS_ALLOW_ORIGIN` restrito aos apps.
- Mover a hospedagem para o plano compartilhado da Locaweb, fora do VPS vps66769 (complemento do Luiz em api-auth#5): depende de DevOps/humano (painel Locaweb).

## Superfície do serviço
O fork é enxuto: só `GET /` (lista de rotas), `GET|HEAD /health` e `POST /sso/{login,select,register}`. Sem API Platform, ORM nem módulos de negócio; `tests/RouteSurfaceTest.php` trava essa lista. O `public/.htaccess` não tem proxy nem WebSocket (o proxy herdado para `ws://localhost:8080` saiu); `tests/HtaccessSurfaceTest.php` trava isso, porque o Apache age antes do Symfony.

## Cadastro (servidor a servidor): `POST /sso/register`
`Authorization: Bearer <chave do tenant>`. **Uma chave por tenant**: `SSO_SERVICE_KEYS` é um JSON `{"<tenant_host>": "<chave>"}` (cada chave ≥ 32 bytes). Chave desconhecida = `401`; chave usada com outro `tenant_host` no corpo = `403`. Sem chaves configuradas = sempre 401. A antiga `SSO_SERVICE_KEY` única não é mais lida.

Corpo: `{tenant_host, tenant_id?, login, email?, legacy_user_id, people_id, roles?, password?}`. Chave da identidade = `login` se for e-mail, senão `email` da pessoa, senão e-mail técnico. `tenant_id` já gravado para o host vence o do corpo.

| Caso | O que acontece | Vínculo |
| --- | --- | --- |
| E-mail real novo | Supabase **convida** o endereço (`/auth/v1/invite`): sem senha, não confirmado; quem lê a caixa define a senha. `password` do corpo é **ignorada**. | `active` |
| E-mail técnico novo | criado confirmado no Supabase, com a `password` do corpo (não existe caixa para convite; o endereço é do tenant) | `active` |
| Identidade já existe | só vincula, nunca duplica | `review`, exceto e-mail técnico já vinculado ativo **ao mesmo tenant** |

Isso fecha o sequestro entre tenants apontado pela Security: um tenant não escolhe a senha de uma identidade central nem junta um usuário seu à identidade de outra pessoa. Idempotente por (tenant, usuário legado). Resposta: `{status: created|linked|exists, identity_id, technical_email, link_status, invited}`.
