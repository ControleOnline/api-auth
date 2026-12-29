# SSO: modelo central e contrato do token (api-auth#5)

## Modelo (Supabase Postgres, `sso:schema:install`)
Regras do dono (28/12/2026):
- **Todo usuário é uma pessoa física** (`people_id` = a pessoa no tenant). Empresa é opcional; não existe usuário pessoa jurídica.
- **Uma pessoa, um ID, vários e-mails** (Luiz, 28/12 23:53): a identidade central tem N e-mails verificados em `sso_identity_email`; entrar com qualquer um deles leva ao mesmo ID, aos mesmos vínculos PF↔PJ e aos mesmos tenants (ver "E-mails da pessoa").
- **Todo login é e-mail**, único em `lower(email)` (globalmente, em `sso_identity_email`). Quem não tem e-mail recebe um **e-mail técnico** `<login>.<tenantId>@usuarios.controleonline.com` (domínio sem caixa de correio, só no auth; os bancos de origem não mudam).
- **E-mail único**: criar em outro tenant um usuário com e-mail que já existe **vincula** a identidade existente ao novo tenant e à pessoa dele; nunca cria outra. Como o tenant não provou a posse do e-mail, esse vínculo entra como `review` (ver Cadastro).

Tabelas:
- `sso_identity`: uma identidade por pessoa. `email` espelha o e-mail **principal**; `technical_email`; `auth_user_id` liga ao `auth.users` (a senha fica lá); `merged_into` aponta para a identidade que a absorveu (a absorvida fica `disabled`).
- `sso_identity_email`: os e-mails da pessoa: `email` (único global), `verified_at`, `is_primary` (um por identidade), `source` (`identity`/`technical`/`user`), `auth_user_id` (conta Supabase que guarda a senha **deste** e-mail; `null` = usa a credencial da identidade).
- `sso_identity_merge`: pedidos de junção de duas identidades (`dispute`, `migration`, `migration_review`), `pending` → `applied`/`rejected`, com quem decidiu.
- `sso_tenant_link`: identidade × tenant (`tenant_host`) × usuário legado (`legacy_user_id`), com `people_id`, `legacy_login` (só para e-mail técnico), `role`, `status` (`active`/`revoked`/`review`), `is_default`. Um e-mail pode ter vários vínculos no mesmo tenant.
- `sso_company_link`: acesso do usuário do tenant (vínculo `sso_tenant_link`) a uma **empresa operável** (`company_people_id`, a PJ no tenant), com `role` e `status`. Só papel operável é gravado: cliente/fornecedor da cadeia comercial nunca vira empresa.
- `sso_people_domain`: **projeção somente-leitura** do `people_domain` do Multitenancy (decisão do Luiz, 28/12): `domain` (único), `tenant_host`, `people_id` (PJ), `company_name`, `domain_type` (API/APP/ERP/SHOP/WEBSITE), `app_type`, `api_domain`, `theme`. A fonte da verdade é o control plane; o Auth só guarda a cópia, gravada por `POST /sso/domains`, e nunca edita domínio.
- `sso_rate_limit`: contadores de janela fixa do rate limit.
- `sso_audit`: quem fez o quê.
- `role`: o papel operável do usuário (owner, director, manager, admin, employee, salesman, franchisee, courier, professor) ou `user`. Qualquer vínculo `active` dá acesso ao **tenant**; só papel operável dá `company_access` (empresa) no token: sem vínculo operável o usuário loga e não alcança empresa alguma (fail-closed nas empresas).
- `review`: vínculo que **nunca** é selecionado até revisão (fail-closed). Entra assim quando o mesmo login aponta para pessoas diferentes no mesmo tenant e quando um tenant registra um e-mail que **já tem** identidade central (posse do e-mail não provada).

### Validação de e-mail no banco
`sso_email_is_valid(text)` (minúsculas, sem espaço, sem `..`, local ≤ 64, total ≤ 254, domínio com ponto) é usada por: CHECK `sso_identity_email_valid`, trigger `BEFORE INSERT OR UPDATE OF email` em `sso_identity`, CHECK de `sso_identity_email.email` e `UNIQUE INDEX (lower(email))` em `sso_identity_email`. A mesma função pode guardar `auth.users` com `sso:schema:install --with-auth-trigger` (opt-in; produção só com backup). Caminho de volta: `sso:schema:install --drop-auth-trigger`. Teste: `tests/sql/`.

## Fluxo
1. `POST /sso/login` `{login, password, tenant?}`: `login` é **qualquer e-mail verificado** da pessoa; um login antigo que não é e-mail só vale com `tenant` (resolve o e-mail técnico do vínculo). A senha é conferida no Supabase Auth.
   - 0 vínculos ativos: `401 {status: denied}` (fail-closed; mesma resposta de senha errada).
   - 1 vínculo: `200 {status: ok, tenant, tenants, token}`.
   - vários: `200 {status: choose, tenants, ticket}` (o ticket vale 5 min e **não** serve como token de API).
2. `POST /sso/select` `{ticket, tenant}`: `200 {status: ok, token}` ou `403 denied` se não há vínculo ativo.
3. `GET /sso/companies?domain=<domínio acessado>` com `Authorization: Bearer <token central de qualquer tenant>`: `200 {status: ok, current, main, companies}`.
   - `companies`: empresas operáveis da pessoa em **todos** os tenants: `{tenant, company_id, name, role, people, uid, domains: [{domain, type, app_type, api_domain}]}`. Só entram vínculo de tenant `active` + vínculo de empresa `active` com papel operável; empresa de outra pessoa nunca aparece.
   - `main`: empresa do **domínio acessado**, lida da projeção `people_domain` (`domain, tenant, company_id, name, domain_type, app_type, api_domain, theme`). É resolução pública de branding/tema/config: não dá acesso e **não muda** com a empresa selecionada. `null` se o domínio não está na projeção.
   - `current`: `{tenant, company}` do token apresentado.
   - Token inválido/expirado, ticket ou identidade desativada: `401 denied`.
4. `POST /sso/switch` `{tenant, company}` com o mesmo Bearer: troca a **currentCompany**, inclusive para outro tenant. A empresa precisa estar na lista viva da pessoa; senão `403 denied`. Resposta `200 {status: ok, tenant, token, company}`: o `token` é do tenant da empresa (com `company`, `uid`, `people` e `role` do vínculo que alcança a empresa) e `company.domains` traz o domínio/API para o front trocar tenant, token e API juntos, não só o id local.

### Contrato do front (ui-people, SSO 3/5)
- `mainCompany` = `main` do domínio acessado; não muda ao trocar de empresa.
- Lista de empresas = `companies` (todos os tenants), em vez de `companies/my` de um tenant só.
- Trocar `currentCompany` = `POST /sso/switch`; guardar o novo `token` e passar a chamar o `api_domain` da empresa escolhida.
- `session.mycompany` persistida: validar com `POST /sso/switch` (ou contra `companies`) antes de usar; `403` = seleção velha ou estrangeira, cair na primeira empresa da lista.

## Token (JWT HS256, 15 min)
Claims: `iss=auth.controleonline.com`, `sub` (id da identidade central), `tenant` (app host), `role`, `company_access`, `uid` (users.id legado no tenant), `people` (pessoa física no tenant), `company` (só depois de `/sso/switch`: a empresa escolhida, já validada contra os vínculos), `iat`, `exp`, `jti`.

Uma API deve validar assinatura, `iss` e `exp`, e exigir `tenant == host da requisição` (token do tenant A é negado no B). Qualquer falha = 401. Implementação de referência: `App\Sso\CentralToken::verify`. Só o próprio auth aceita token de qualquer tenant (`verifyAnyTenant`), e só em `/sso/companies` e `/sso/switch`, que releem os vínculos vivos.

**Revogação:** o token não é consultado de novo no servidor; depois de `revoke` ele continua válido até o `exp` (no máximo 15 min). Quem precisa de corte imediato deve checar o vínculo na API.

Segredos (`SSO_TOKEN_SECRET`, `SSO_TICKET_SECRET` com ≥ 32 bytes, `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_KEY`, `SSO_SERVICE_KEYS`, `SSO_CONTROL_PLANE_KEY` com ≥ 32 bytes) ficam em `.env.local` no servidor (TeamPass), nunca no repositório.

## E-mails da pessoa (N e-mails, um ID)
Todas com `Authorization: Bearer <token central>` e rate limit por IP e por e-mail (429).
- `GET /sso/emails`: `{status: ok, emails: [{email, is_primary, verified, has_credential, source}]}`.
- `POST /sso/emails` `{email}`: o Supabase manda um código (OTP) para o e-mail. E-mail técnico é recusado (422).
- `POST /sso/emails/confirm` `{email, code}`: o código prova a posse.
  - E-mail livre: `added`.
  - E-mail de **outra** pessoa: nada muda; abre disputa `{status: review, merge_request}`. Só junta depois da decisão humana.
  - Código errado ou não enviado: `403 denied`.
- `POST /sso/emails/primary` `{email, password}`: troca o principal; exige a senha atual (reautenticação). A senha não muda.
- `POST /sso/emails/remove` `{email, password}`: remove um e-mail secundário; exige a senha. O principal e um e-mail que guarda senha própria (`has_credential`) não são removidos.

**Senha por e-mail:** o login confere a senha na conta Supabase que guarda a credencial daquele e-mail: a própria (principal, ou conta que veio por junção) ou, para e-mail adicionado, a da identidade. Assim nenhuma junção quebra senha: cada conta absorvida continua entrando com a senha que já tinha.

**Recuperação por qualquer e-mail verificado** (sem token):
- `POST /sso/recover` `{email}`: manda o código; responde sempre `sent`, exista ou não a conta.
- `POST /sso/recover/confirm` `{email, code, password}`: com o código certo, troca a senha da credencial daquele e-mail (mínimo 8 caracteres).

**Decisão de junção** (só o control plane, `Authorization: Bearer <SSO_CONTROL_PLANE_KEY>`):
- `GET /sso/merges?status=pending|applied|rejected`.
- `POST /sso/merges/decide` `{id, decision: approve|reject, actor}`. `approve` junta a identidade de origem na de destino: e-mails (cada um com sua credencial) e vínculos de tenant/empresa passam para o destino; a origem fica `disabled` e seus tokens param de valer.

**Migração de duplicados:** `bin/console sso:identities:merge-duplicates` (dry run) e `--apply`. Como o e-mail é único global, o sinal de duplicado é a pessoa do próprio tenant: identidades cujos vínculos **ativos** apontam para o mesmo `(tenant_host, people_id)`.
- Grupo sem ambiguidade: junta no destino mais antigo com e-mail real.
- Ambíguo (uma identidade aponta para duas pessoas no mesmo tenant, ou a pessoa só aparece por vínculo `review`): vira pedido `pending` para revisão humana, nunca junção automática.

**Configuração Supabase (DevOps):** o template de e-mail de OTP/magic link precisa conter `{{ .Token }}`. Para um e-mail novo, o OTP cria no Supabase uma conta auxiliar sem senha; ela não entra no auth central (o login sempre passa pelas tabelas acima).

## Sessão central (app-community#2331, SSO 3/5)
Tabelas `sso_session` (refresh token opaco, só o sha256 é gravado, uma *família* por login/app) e `sso_handoff` (código de uso único).
- `POST /sso/login` e `POST /sso/select` com `status: ok` também devolvem `refresh_token` (família do próprio SSO, `client = sso`).
- `POST /sso/refresh` `{refresh_token, tenant?, company?}` → `200 {status: ok, token, refresh_token, tenant, company?}`; senão `401 denied`. O refresh token **gira** a cada uso. Reusar um token já girado revoga a família inteira (auditoria `session.reuse`). Validade: 14 dias sem uso, 30 dias no máximo por família. Cada refresh relê os vínculos vivos (`SsoService::grant`, mesma regra do select/switch): vínculo revogado ou identidade desativada encerram a sessão no próximo refresh. Um `tenant`/`company` negado não consome o token.
- `POST /sso/handoff` `{refresh_token (família sso), redirect_uri, tenant?, company?}` → `200 {status: ok, code, expires_in: 60}`; senão `403`. Só o front `sso.controleonline.com` chama. O `redirect_uri` precisa ser `https` com host na projeção `people_domain` ou em `SSO_RETURN_HOSTS` (lista separada por vírgula; `http` só para `localhost`/`127.0.0.1`). Também são recusados usuário/senha na URL e fragmento.
- `POST /sso/exchange` `{code, redirect_uri}` → `200 {status: ok, token, refresh_token, tenant, company?}` (família nova do app, `client` = host do retorno); senão `403`. O código vale uma vez, por 60 s, e só com o **mesmo** `redirect_uri`. O token nunca viaja na URL: o app recebe `?code=` no retorno e troca o código aqui.
- `POST /sso/logout` `{refresh_token, scope: local|all}` → sempre `200 {status: ok}`. `local` encerra só a família (este app, que continua com os outros). `all` é o logout central e encerra todas as sessões da pessoa. O token de acesso já emitido vale até o `exp` (≤ 15 min).
- `GET /sso/return-check?redirect_uri=` → `{status: allowed|blocked}`. Público: o front mostra "Retorno bloqueado" antes do login.
- Respostas com token levam `Cache-Control: no-store`. Rate limit de 30 por IP a cada 5 min em refresh, handoff e exchange.

## Ainda fora desta entrega
- Tela de vínculos e tenant padrão.
- Promover um vínculo `review` para `active` (prova de posse do e-mail pelo usuário do tenant ou decisão humana).
- `CORS_ALLOW_ORIGIN` restrito aos apps (recomendação de Security): é configuração do servidor (DevOps); o padrão do `.env` ainda é `*`.
- O lado do Multitenancy que envia a projeção para `POST /sso/domains` (SSO 2/5). O lado do tenant (`/sso/register`, `/sso/sync`, `/sso/reconcile`) é da api-community#1064 (SSO 4/5).
- Mover a hospedagem para o plano compartilhado da Locaweb, fora do VPS vps66769 (complemento do Luiz em api-auth#5): depende de DevOps/humano (painel Locaweb).

## Superfície do serviço
O fork é enxuto: só `GET /` (lista de rotas), `GET|HEAD /health`, `GET /sso/{companies,emails,merges,return-check}`, `POST /sso/{login,select,switch,register,sync,reconcile,domains,emails,recover,refresh,handoff,exchange,logout}`, `POST /sso/emails/{confirm,primary,remove}`, `POST /sso/recover/confirm` e `POST /sso/merges/decide`. Sem API Platform, ORM nem módulos de negócio; `tests/RouteSurfaceTest.php` trava essa lista. O `public/.htaccess` não tem proxy nem WebSocket (o proxy herdado para `ws://localhost:8080` saiu); `tests/HtaccessSurfaceTest.php` trava isso, porque o Apache age antes do Symfony.

## Cadastro (servidor a servidor): `POST /sso/register`
`Authorization: Bearer <chave do tenant>`. **Uma chave por tenant**: `SSO_SERVICE_KEYS` é um JSON `{"<tenant_host>": "<chave>"}` (cada chave ≥ 32 bytes). Chave desconhecida = `401`; chave usada com outro `tenant_host` no corpo = `403`. Sem chaves configuradas = sempre 401. A antiga `SSO_SERVICE_KEY` única não é mais lida.

Corpo: `{tenant_host, tenant_id?, login, email?, legacy_user_id, people_id, roles?, password?, companies?}`. `companies: [{people_id, role}]` são as empresas (PJ) que o usuário opera no tenant: a lista **substitui** a anterior daquele usuário, também quando ele já existe (`status: exists`), e só papel operável é gravado. Chave da identidade = `login` se for e-mail, senão `email` da pessoa, senão e-mail técnico. `tenant_id` já gravado para o host vence o do corpo.

| Caso | O que acontece | Vínculo |
| --- | --- | --- |
| E-mail real novo | Supabase **convida** o endereço (`/auth/v1/invite`): sem senha, não confirmado; quem lê a caixa define a senha. `password` do corpo é **ignorada**. | `active` |
| E-mail técnico novo | criado confirmado no Supabase, com a `password` do corpo (não existe caixa para convite; o endereço é do tenant) | `active` |
| Identidade já existe | só vincula, nunca duplica | `review`, exceto e-mail técnico já vinculado ativo **ao mesmo tenant** |

Isso fecha o sequestro entre tenants apontado pela Security: um tenant não escolhe a senha de uma identidade central nem junta um usuário seu à identidade de outra pessoa. Idempotente por (tenant, usuário legado). Resposta: `{status: created|linked|exists, identity_id, technical_email, link_status, invited}`.

## Sincronização tenant ↔ central (api-community#1064, SSO 4/5)
Servidor a servidor, com a **mesma chave do tenant** do `/sso/register` (`SSO_SERVICE_KEYS`): chave desconhecida = `401`, chave de outro `tenant_host` = `403`, erro interno = `502` sem detalhe.

`POST /sso/sync` `{tenant_host, legacy_user_id, status?: active|revoked, people_id?, roles?, companies?, actor?}`: o tenant avisa que um usuário mudou.
- `revoked` corta o acesso ao tenant e mantém a identidade. O status anterior fica em `sso_tenant_link.revoked_from`.
- `active` reativa e **restaura o status que o vínculo tinha** antes do corte: `active` volta `active`, `review` continua `review`, e um vínculo cortado sem essa memória volta como `review` (fail-closed). Revogar e reativar nunca promove um vínculo.
- `people_id`/`roles`/`companies` atualizam a pessoa, o papel e as empresas operáveis (cliente/fornecedor nunca vira empresa).
- Idempotente: repetir a mesma chamada não muda nada (`changed: 0`). Usuário sem vínculo = `404 {status: not_found}`; o tenant registra com `/sso/register`.
- Auditoria `link.sync` / `link.revoke` com o ator `tenant:<host>:<actor>` (o host vem da chave, então um tenant não se passa por outro).

`POST /sso/reconcile` `{tenant_host, users: [{legacy_user_id, login?, email?, people_id?, active?}], actor?}` (até 20.000 usuários; uma linha inválida recusa a lista inteira, porque uma lista parcial geraria órfãos falsos). A resposta traz **só ids de usuário legado**, nunca e-mail da identidade:
- `divergences` (o tenant corrige sozinho): `missing` (usuário sem vínculo: legado criado direto no tenant → registrar), `orphan` (vínculo aberto de usuário apagado no tenant → revogar), `status_mismatch` (`expected: active|revoked`), `people_mismatch`.
- `pending_review` (precisa de pessoa): `review` (vínculo em revisão), `email_mismatch` (o e-mail mudou no tenant; o tenant não troca e-mail central sem prova de posse: a pessoa adiciona o novo em `POST /sso/emails`), `identity_disabled`.
- Auditoria `tenant.reconcile` com as contagens. Depois de corrigir, rodar de novo deve dar `divergences: 0`.

Nome: o modelo central não guarda nome da pessoa; o nome continua no tenant.

## Projeção `people_domain`: `POST /sso/domains`
`Authorization: Bearer <SSO_CONTROL_PLANE_KEY>` (só o control plane do Multitenancy; sem chave configurada = sempre 401). Corpo: `{tenant_host, domains: [{domain, people_id, domain_type, app_type?, api_domain?, company_name?, theme?}]}` (máx. 500). A lista **substitui** a projeção daquele tenant; uma linha inválida recusa tudo (`422`), para a projeção nunca ficar pela metade. Domínio que o control plane moveu de tenant é movido aqui também (a unicidade global é garantida lá).

## Rate limit e tempo de resposta (Security)
- `/sso/login`: no máximo 30 tentativas por IP e 10 por login a cada 5 min; `/sso/select` e `/sso/switch`: 30 por IP. Acima disso, `429 {status: denied, reason: rate_limited}` com `Retry-After: 300`. Contagem no Postgres (`sso_rate_limit`), valendo entre workers PHP.
- O IP vem de `Request::getClientIp()`. Se houver proxy/CDN na frente (ex.: Cloudflare), `TRUSTED_PROXIES` no `.env.local` precisa incluir as faixas dele; senão todos os usuários atrás do mesmo proxy dividem o limite por IP (DevOps confere no deploy).
- O login sempre confere a senha no Supabase, mesmo quando a identidade não existe ou está desativada (endereço isca), então o tempo de resposta não revela se a conta existe.
