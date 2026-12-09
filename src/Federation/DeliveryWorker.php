<?php

declare(strict_types=1);

namespace Deost\Ams\Federation;

use PDOException;
use RedisException;

/**
 * One pass at a time of `php bin/ams federation:deliver --every=N`.
 *
 * A restart of the database or of Redis must not stop the worker. The queue is still
 * there afterwards, but the old connections are not usable: a PDO handle stays dead once
 * its server has gone away, and every service holds the handles it was built with. So
 * after such a failure the next pass builds the delivery service again, over new
 * connections, instead of failing the same way forever (or exiting, as an uncaught
 * RedisException did).
 */
final class DeliveryWorker
{
    private ?OutboxDelivery $delivery = null;

    /**
     * @param \Closure(): OutboxDelivery $connect builds the delivery service over new connections
     * @param \Closure(string): void $say
     */
    public function __construct(
        private readonly \Closure $connect,
        private readonly \Closure $say,
    ) {
    }

    /**
     * Deliver what is due. Returns false when the database or Redis was unavailable;
     * with $rethrow, such a failure is thrown instead (a single run from the console).
     */
    public function pass(bool $verbose = false, bool $rethrow = false): bool
    {
        try {
            $this->delivery ??= ($this->connect)();
            $stats = $this->delivery->deliver(500);
            if ($verbose || $stats['sent'] + $stats['failed'] + $stats['dropped'] > 0) {
                ($this->say)(sprintf('[%s] sent %d, failed %d, dropped %d, pending %d', gmdate('c'), $stats['sent'], $stats['failed'], $stats['dropped'], $this->delivery->pending()));
            }

            return true;
        } catch (PDOException | RedisException $e) {
            $this->delivery = null;
            if ($rethrow) {
                throw $e;
            }
            ($this->say)(sprintf('[%s] database or Redis unavailable, retrying: %s', gmdate('c'), $e->getMessage()));

            return false;
        }
    }
}
