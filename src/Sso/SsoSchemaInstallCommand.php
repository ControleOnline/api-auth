<?php

namespace App\Sso;

use Doctrine\DBAL\Connection;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'sso:schema:install', description: 'Cria (idempotente) as tabelas e a validação de e-mail do modelo central (Supabase; MySQL só no dev).')]
final class SsoSchemaInstallCommand extends Command
{
    public function __construct(private Connection $connection, private IdentityProviderFactory $identityProvider)
    {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addOption('with-auth-trigger', null, InputOption::VALUE_NONE, 'Também cria a trigger de e-mail válido em auth.users (produção: só com backup).')
            ->addOption('drop-auth-trigger', null, InputOption::VALUE_NONE, 'Caminho de volta: remove a trigger de auth.users.')
            ->addOption('print', null, InputOption::VALUE_NONE, 'Só imprime o SQL, não executa.');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $mysql = (new SqlDialect($this->connection))->isMysql();
        if ($mysql && ($input->getOption('with-auth-trigger') || $input->getOption('drop-auth-trigger'))) {
            $output->writeln('<error>auth.users only exists on Supabase; the auth trigger options do not apply to MySQL.</error>');

            return Command::INVALID;
        }
        if ($mysql) {
            $statements = SsoSchema::mysql(); // dev database only (api-auth#18)
        } else {
            $statements = $input->getOption('drop-auth-trigger') ? SsoSchema::AUTH_TRIGGER_DROP_SQL : SsoSchema::SQL;
            if ($input->getOption('with-auth-trigger') && !$input->getOption('drop-auth-trigger')) {
                $statements = array_merge($statements, SsoSchema::AUTH_TRIGGER_SQL);
            }
        }
        if ($this->identityProvider->isLocal() && !$input->getOption('drop-auth-trigger')) {
            $statements = array_merge($statements, SsoSchema::localIdentity($mysql));
        }
        foreach ($statements as $sql) {
            if ($input->getOption('print')) {
                $output->writeln($sql . ';');
                continue;
            }
            $this->connection->executeStatement($sql);
        }
        $output->writeln($input->getOption('print') ? '-- printed only' : 'sso schema ok (' . count($statements) . ' statements)');

        return Command::SUCCESS;
    }
}
