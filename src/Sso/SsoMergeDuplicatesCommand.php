<?php

namespace App\Sso;

use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Joins duplicated identities of the same natural person (DuplicateIdentityPlanner). Dry run by default.
 * With --apply: unambiguous groups are merged (each e-mail keeps its own password) and ambiguous ones become
 * pending merge requests for a human (GET/POST /sso/merges). Idempotent: merged identities are disabled.
 */
#[AsCommand(name: 'sso:identities:merge-duplicates', description: 'Junta identidades duplicadas da mesma PF (dry run por padrão).')]
final class SsoMergeDuplicatesCommand extends Command
{
    public function __construct(private SsoRepository $repository)
    {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->addOption('apply', null, InputOption::VALUE_NONE, 'Executa os merges sem ambiguidade e abre revisão para os ambíguos.');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $plan = DuplicateIdentityPlanner::plan($this->repository->personLinks());
        $apply = (bool) $input->getOption('apply');
        foreach ($plan['merge'] as $merge) {
            $output->writeln(sprintf('merge %s <= %s', $merge['target'], implode(',', $merge['sources'])));
            foreach ($apply ? $merge['sources'] : [] as $source) {
                $id = $this->repository->requestMerge($merge['target'], $source, null, 'migration', ['rule' => 'same_tenant_person']);
                $this->repository->mergeIdentities($source, $merge['target']);
                $this->repository->closeMergeRequest($id, 'applied', 'sso:identities:merge-duplicates');
                $this->repository->audit('sso:identities:merge-duplicates', 'identity.merge.migration', $merge['target'], null, ['source' => $source]);
            }
        }
        foreach ($plan['review'] as $review) {
            $output->writeln(sprintf('review (%s) %s', $review['reason'], implode(',', $review['identities'])));
            $target = $review['identities'][0];
            foreach ($apply ? array_slice($review['identities'], 1) : [] as $source) {
                $this->repository->requestMerge($target, $source, null, 'migration_review', ['reason' => $review['reason']]);
            }
        }
        $output->writeln(sprintf('%s: %d merge group(s), %d review group(s)', $apply ? 'applied' : 'dry run', count($plan['merge']), count($plan['review'])));

        return Command::SUCCESS;
    }
}
