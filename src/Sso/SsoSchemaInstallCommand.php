<?php

namespace App\Sso;

use Doctrine\DBAL\Connection;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'sso:schema:install', description: 'Cria (idempotente) as tabelas do modelo central no Supabase.')]
final class SsoSchemaInstallCommand extends Command
{
    public function __construct(private Connection $connection)
    {
        parent::__construct();
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        foreach (SsoSchema::SQL as $sql) {
            $this->connection->executeStatement($sql);
        }
        $output->writeln('sso schema ok (' . count(SsoSchema::SQL) . ' statements)');

        return Command::SUCCESS;
    }
}
