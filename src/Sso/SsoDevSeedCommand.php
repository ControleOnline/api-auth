<?php

namespace App\Sso;

use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Synthetic test identities for the dev environment (api-auth#18). Refused unless the LOCAL identity provider is
 * active, which itself only boots on an opted-in dev host (IdentityProviderFactory), so it can never write fake
 * logins into Supabase. Idempotent: an existing identity is left as is (its password only changes with
 * --reset-password). Addresses use the reserved example.com domain (RFC 2606): no real mailbox.
 */
#[AsCommand(name: 'sso:dev:seed', description: 'Cria (idempotente) identidades sintéticas de teste no dev (só com o provedor de identidade local).')]
final class SsoDevSeedCommand extends Command
{
    public const BATCH = 'dev-seed';
    /** local part => role of its tenant link */
    public const IDENTITIES = [
        'qa.admin' => 'admin',
        'qa.employee' => 'employee',
        'qa.user' => OperableRole::PLAIN_USER,
    ];
    public const DOMAIN = 'example.com';

    public function __construct(
        private IdentityProviderFactory $identityProvider,
        private LocalIdentityStore $localStore,
        private SsoRepository $repository,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addOption('dry-run', null, InputOption::VALUE_NONE, 'Só mostra o que seria criado.')
            ->addOption('password', null, InputOption::VALUE_REQUIRED, 'Senha das identidades novas (padrão: env SSO_DEV_SEED_PASSWORD; sem ela, uma aleatória impressa uma vez).')
            ->addOption('reset-password', null, InputOption::VALUE_NONE, 'Também redefine a senha das identidades que já existem.')
            ->addOption('tenant-host', null, InputOption::VALUE_REQUIRED, 'Host do tenant dos vínculos (ex.: d.controleonline.com).')
            ->addOption('link', null, InputOption::VALUE_REQUIRED | InputOption::VALUE_IS_ARRAY, 'Vínculo <local-part>:<legacy_user_id> no tenant (ex.: qa.admin:12). Exige --tenant-host.');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        if (!$this->identityProvider->isLocal()) {
            $output->writeln('<error>sso:dev:seed only runs with SSO_IDENTITY_PROVIDER=local (dev). Nothing was written.</error>');

            return Command::FAILURE;
        }
        $links = self::parseLinks((array) $input->getOption('link'));
        $tenantHost = strtolower(trim((string) $input->getOption('tenant-host')));
        if ($links === null || ($links !== [] && $tenantHost === '')) {
            $output->writeln('<error>--link must be <local-part>:<legacy_user_id> of a seeded identity, and needs --tenant-host.</error>');

            return Command::INVALID;
        }
        $dryRun = (bool) $input->getOption('dry-run');
        $password = (string) ($input->getOption('password') ?? getenv('SSO_DEV_SEED_PASSWORD') ?: '');
        $generated = $password === '';
        if ($generated) {
            $password = rtrim(strtr(base64_encode(random_bytes(12)), '+/', '-_'), '=');
        }

        foreach (self::IDENTITIES as $local => $role) {
            $email = $local . '@' . self::DOMAIN;
            $identity = $this->repository->findIdentity('email', $email);
            $credential = $this->localStore->credentialByEmail($email);
            if ($identity !== null) {
                $action = 'exists';
                if ($input->getOption('reset-password') && $credential !== null) {
                    $action = 'password reset';
                    $dryRun || $this->localStore->setPasswordHash($credential['auth_user_id'], password_hash($password, PASSWORD_DEFAULT));
                }
                $identityId = (string) $identity['id'];
            } else {
                $action = 'created';
                $identityId = '(new)';
                if (!$dryRun) {
                    $authUserId = $credential['auth_user_id'] ?? $this->localStore->createCredential($email, password_hash($password, PASSWORD_DEFAULT));
                    $identityId = $this->repository->createIdentity($email, $authUserId, false, self::BATCH);
                }
            }
            $output->writeln(sprintf('%s %s (%s)', $email, $action, $identityId));
            if (isset($links[$local])) {
                $output->writeln(sprintf('  link %s user %d role %s', $tenantHost, $links[$local], $role));
                $dryRun || $this->repository->upsertLink($identityId, $tenantHost, null, $links[$local], null, null, $role, 'active', self::BATCH);
            }
        }
        if ($generated && !$dryRun) {
            // printed once to the operator's terminal (dev only); store it in TeamPass, it is never logged
            $output->writeln('generated password of the new identities: ' . $password);
        }
        $output->writeln($dryRun ? '-- dry run, nothing written' : 'dev seed ok');

        return Command::SUCCESS;
    }

    /** @return array<string,int>|null local part => legacy user id; null when a value is malformed */
    public static function parseLinks(array $values): ?array
    {
        $links = [];
        foreach ($values as $value) {
            if (!preg_match('/^([a-z0-9.]+):([1-9]\d*)$/', (string) $value, $m) || !isset(self::IDENTITIES[$m[1]])) {
                return null;
            }
            $links[$m[1]] = (int) $m[2];
        }

        return $links;
    }
}
