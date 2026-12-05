<?php

declare(strict_types=1);

namespace Deost\Ams\Federation;

/**
 * Sends what the outbox holds for this server to its peers, in order per stream, with
 * retries. Queuing is done by the services that create the events (FederatedConversations);
 * this class only delivers, so the request path and the worker share one implementation.
 */
final class OutboxDelivery
{
    public function __construct(
        private readonly Federation $federation,
        private readonly Outbox $outbox,
    ) {
    }

    /**
     * Deliver what is queued for this server: the head of each due stream, then the
     * next head, until nothing is due or $limit rows went out. A failed row parks only
     * its own stream, so nothing behind it overtakes it and other conversations to the
     * same peer keep moving.
     *
     * @return array{sent: int, failed: int, dropped: int}
     */
    public function deliver(int $limit = 100): array
    {
        $stats = ['sent' => 0, 'failed' => 0, 'dropped' => 0];
        if (!$this->federation->enabled()) {
            return $stats;
        }
        $budget = $limit;
        while ($budget > 0 && ($batch = $this->outbox->claim($this->federation->host(), $budget)) !== []) {
            $budget -= count($batch);
            foreach ($batch as $row) {
                $this->deliverRow($row, $stats);
            }
        }

        return $stats;
    }

    /**
     * @param array{id: int, host: string, stream: string, path: string, body: array<string, mixed>, attempts: int} $row
     * @param array{sent: int, failed: int, dropped: int} $stats
     */
    private function deliverRow(array $row, array &$stats): void
    {
        try {
            $res = $this->federation->post($row['host'], $row['path'], $row['body']);
            // 409: the peer is behind (a commit still on its way). 5xx and 429: try later.
            if ($res['status'] === 409 || $res['status'] === 429 || $res['status'] >= 500) {
                throw new FederationException("HTTP {$res['status']}: " . mb_substr($res['body'], 0, 200));
            }
            if ($res['status'] >= 400) {
                error_log("federation outbox: {$row['host']}{$row['path']} refused with HTTP {$res['status']}: " . mb_substr($res['body'], 0, 300));
                $stats['dropped']++;
            } else {
                $stats['sent']++;
            }
            $this->outbox->delete($row['id']);
        } catch (FederationException $e) {
            $attempts = $row['attempts'] + 1;
            if ($attempts >= Outbox::MAX_ATTEMPTS) {
                error_log("federation outbox: giving up on {$row['host']}{$row['path']}: {$e->getMessage()}");
                $this->outbox->delete($row['id']);
                $stats['dropped']++;
            } else {
                $this->outbox->failed($row['id'], $attempts, $e->getMessage());
                $stats['failed']++;
            }
        }
    }

    /** Best effort, right after a request queued something; the worker retries the rest. */
    public function flush(): void
    {
        try {
            $this->deliver(50);
        } catch (\Throwable $e) {
            error_log('federation outbox: ' . $e->getMessage());
        }
    }

    public function pending(): int
    {
        return $this->federation->enabled() ? $this->outbox->pending($this->federation->host()) : 0;
    }
}
