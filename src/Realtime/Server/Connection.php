<?php

declare(strict_types=1);

namespace Deost\Ams\Realtime\Server;

use Deost\Ams\Realtime\EventBus;
use React\Stream\ThroughStream;

/**
 * One open SSE stream. Events never go out of order or twice: live events that arrive
 * while the backlog is still being replayed are queued, and anything at or below the
 * cursor is dropped.
 *
 * Output is buffered until the HTTP server is actually consuming the stream - bytes
 * written to a ThroughStream before anyone listens would otherwise vanish.
 */
final class Connection
{
    public string $cursor = '0-0';
    private bool $replaying = true;
    /** @var list<array{string, string, array<string, mixed>}> */
    private array $queue = [];
    private string $buffer = '';

    public function __construct(
        public readonly int $userId,
        public readonly ThroughStream $stream,
    ) {
    }

    public function write(string $chunk): void
    {
        if (!$this->stream->isWritable()) {
            return;
        }
        if ($this->stream->listeners('data') === []) {
            $this->buffer .= $chunk;

            return;
        }
        if ($this->buffer !== '') {
            $chunk = $this->buffer . $chunk;
            $this->buffer = '';
        }
        $this->stream->write($chunk);
    }

    /** Flush buffered output once the HTTP server has attached. Returns true when flushed. */
    public function flush(): bool
    {
        if ($this->stream->listeners('data') === []) {
            return false;
        }
        if ($this->buffer !== '') {
            $this->stream->write($this->buffer);
            $this->buffer = '';
        }

        return true;
    }

    /** @param array<string, mixed> $data */
    public function live(string $id, string $type, array $data): void
    {
        if ($this->replaying) {
            $this->queue[] = [$id, $type, $data];

            return;
        }
        $this->send($id, $type, $data);
    }

    public function finishReplay(): void
    {
        $this->replaying = false;
        foreach ($this->queue as [$id, $type, $data]) {
            $this->send($id, $type, $data);
        }
        $this->queue = [];
    }

    /** @param array<string, mixed> $data */
    public function send(string $id, string $type, array $data): void
    {
        if (EventBus::compareIds($id, $this->cursor) <= 0) {
            return;
        }
        $this->cursor = $id;
        $this->write("id: {$id}\nevent: {$type}\ndata: " . json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n\n");
    }
}
