[![Scrutinizer Code Quality](https://scrutinizer-ci.com/g/controleonline/api-auth/badges/quality-score.png?b=master)](https://scrutinizer-ci.com/g/controleonline/api-auth/?branch=master)

# api-auth - Controle Online
API do SSO em auth.controleonline.com: fork do [api-community](https://github.com/ControleOnline/api-community) com banco próprio no Supabase (Postgres). Guarda só o login e o domínio do tenancy para onde ele vai (api-platform-multi-tenancy#55).

- Banco e conexão: [docs/technical/database-supabase.md](docs/technical/database-supabase.md)
- Wiki: https://github.com/ControleOnline/api-auth/wiki

## Superfície (fork enxuto, api-auth#5)

O api-auth só tem o que o login único precisa. Não instala API Platform, ORM, Twig nem os módulos de negócio do api-community (produtos, pedidos, financeiro, pessoas etc.). Rotas expostas:

| Método | Rota | Uso |
| --- | --- | --- |
| GET | `/` | lista as rotas deste serviço (prova pública da superfície) |
| GET, HEAD | `/health` | healthcheck (`controleonline/healthcheck-sdk`) |
| POST | `/sso/login` | login central (e-mail + senha no Supabase Auth) |
| POST | `/sso/select` | escolha do tenant quando há vários vínculos |
| POST | `/sso/register` | cadastro servidor a servidor (uma chave por tenant em `SSO_SERVICE_KEYS`), com as empresas operáveis do usuário |
| GET | `/sso/companies` | empresas da pessoa em **todos** os tenants, com domínio/API de cada; `?domain=` devolve a `main` (empresa do domínio acessado) |
| POST | `/sso/switch` | troca a currentCompany (inclusive de tenant): novo token do tenant da empresa, ou 403 sem vínculo |
| POST | `/sso/domains` | projeção somente-leitura do `people_domain`, enviada só pelo control plane do Multitenancy (`SSO_CONTROL_PLANE_KEY`) |
| GET/POST | `/sso/emails` | e-mails verificados da pessoa (N e-mails, um ID); POST manda o código para um e-mail novo |
| POST | `/sso/emails/confirm` | prova de posse; e-mail de outra pessoa abre disputa (`review`) |
| POST | `/sso/emails/primary`, `/sso/emails/remove` | troca de principal / remoção, com reautenticação |
| POST | `/sso/recover`, `/sso/recover/confirm` | recuperação de senha por qualquer e-mail verificado |
| GET/POST | `/sso/merges`, `/sso/merges/decide` | decisão humana das junções de identidade (control plane) |

Qualquer outra rota responde 404. O teste `tests/RouteSurfaceTest.php` quebra o build se aparecer rota nova fora dessa lista. Modelo e contrato do token: [docs/technical/sso-model-and-token.md](docs/technical/sso-model-and-token.md).

### Front Ends

<a href="https://github.com/ControleOnline/controle-online" target="_blank">
  <img src="https://www.controleonline.com/wp-content/uploads/2018/08/aplicaticos_app.png" />
</a>
<a href="https://github.com/ControleOnline/pdv-community" target="_blank">
  <img src="https://www.cielo.com.br/assets_cielo/cielo_store/features/mobile/cielo-lio.png" />
</a>

### Comercial Contacts

<a href="https://www.controleonline.com/" target="_blank">
  <img src="https://www.controleonline.com/wp-content/uploads/2018/09/logo_cc_sembranco.svg" />
</a>



### Contact for Developers

<a href="https://chat.whatsapp.com/EjMN2VQ8jnf2J02FYtzitq" target="_blank">
  <img src="https://static.whatsapp.net/rsrc.php/yZ/r/JvsnINJ2CZv.svg" />
</a>

### Top contributors

<a href="https://github.com/ControleOnline/api-community/graphs/contributors" target="_blank">
  <img src="https://contrib.rocks/image?repo=ControleOnline/api-community" />
</a>

## Links obrigatorios

- [Documentacao para clientes](http://ajuda.controleonline.com/)
- [Site institucional](http://controleonline.com/)
- [Wiki tecnica](https://github.com/ControleOnline/api-community/wiki)
