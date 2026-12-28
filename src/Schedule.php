<?php

namespace App;

use Symfony\Component\Console\Messenger\RunCommandMessage;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Scheduler\Attribute\AsSchedule;
use Symfony\Component\Scheduler\RecurringMessage;
use Symfony\Component\Scheduler\Schedule as SymfonySchedule;
use Symfony\Component\Scheduler\ScheduleProviderInterface;
use Symfony\Contracts\Cache\CacheInterface;

#[AsSchedule]
class Schedule implements ScheduleProviderInterface
{
    private ?SymfonySchedule $schedule = null;

    public function __construct(
        #[Autowire(service: 'cache.scheduler')]
        private CacheInterface $schedulerCache,
        private LockFactory $lockFactory,
    ) {
    }

    public function getSchedule(): SymfonySchedule
    {
        // Only the /health metrics snapshot (controleonline/healthcheck-sdk). The tenant
        // cron jobs of api-community live in its modules, which api-auth does not install.
        return $this->schedule ??= (new SymfonySchedule())
            ->lock($this->lockFactory->createLock('scheduler:healthcheck'))
            ->stateful($this->schedulerCache)
            ->processOnlyLastMissedRun(true)
            ->add(RecurringMessage::every('1 minute', new RunCommandMessage('healthcheck:metrics --no-interaction')));
    }
}
