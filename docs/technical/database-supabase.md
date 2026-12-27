# Banco do api-auth: Supabase (Postgres)

Decisão do Kim em api-platform-multi-tenancy#55 (23/12): o `api-auth`
(auth.controleonline.com) é um fork do api-community com **banco próprio** no
Supabase, plano gratuito, região São Paulo (`sa-east-1`).

## Projetos

| Projeto | Ref | Uso | Senha do Postgres |
| --- | --- | --- | --- |
| `controleonline-auth-logins` | `byvxdunxqjwqtwzohvoy` | login → domínio do tenancy (este serviço) | TeamPass item 90 |
| `controleonline-multitenancy` | `hjcuqcjeagqmwereoeia` | dados de acesso aos bancos dos clientes | TeamPass item 91 |

- Chave de criptografia das credenciais dos clientes (sodium secretbox, 32 bytes
  em base64): TeamPass item 92. Ela fica fora do Supabase, para que um vazamento
  do banco não exponha as senhas.
- As chaves de API de cada projeto (anon, service_role, publishable, secret)
  estão no TeamPass, pasta 4.
- O token de gestão do Supabase é o item 81 do TeamPass.

Os dois projetos não se juntam num banco só: o banco do multi-tenancy guarda
as credenciais de todos os outros bancos.

## Conexão

| Variável | Valor |
| --- | --- |
| `DATABASE_DRIVER` | `pdo_pgsql` |
| `DATABASE_HOST` | `aws-1-sa-east-1.pooler.supabase.com` |
| `DATABASE_PORT` | `5432` (pooler em modo sessão) |
| `DATABASE_NAME` | `postgres` |
| `DATABASE_USER` | `postgres.<ref>` |
| `DATABASE_PASSWORD` | TeamPass (item 90 para os logins) |
| `DATABASE_SSLMODE` | `require` |

- Use o pooler em **modo sessão (5432)**. O modo transação (6543) não aceita
  os prepared statements do PDO.
- A conexão direta `db.<ref>.supabase.co` é só IPv6. Por isso o pooler, que tem
  IPv4, é o caminho para a hospedagem.
- O PHP da hospedagem precisa da extensão `pdo_pgsql`.

## Conferir a conexão

Depois de configurar o ambiente:

```bash
php bin/console dbal:run-sql "select current_user, version()" --force-fetch
```

## O que ainda não está aqui

- **Modelo mínimo:** login → domínio do tenancy. As migrations herdadas do
  api-community são de MySQL e de tabelas de cada tenancy, e não valem para o
  auth.
- **Hospedagem:** auth.controleonline.com na Locaweb, junto com a
  api-platform-mcp#277, com secrets de deploy.
- **Operação:** alerta de pausa do plano grátis (C3PO), porque o projeto pausa
  depois de 1 semana sem uso, e dump diário por cron guardado fora do Supabase.
