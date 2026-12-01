<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Unit\Realtime;

use Deost\Ams\Realtime\EventBus;
use Deost\Ams\Realtime\Server\Connection;
use PHPUnit\Framework\TestCase;
use React\Stream\ThroughStream;

final class ConnectionTest extends TestCase
{
    public function testBuffersUntilTheHttpServerListens(): void
    {
        $stream = new ThroughStream();
        $connection = new Connection(1, $stream);
        $connection->write("retry: 2000\n\n");

        $received = '';
        $stream->on('data', function (string $chunk) use (&$received) { $received .= $chunk; });
        self::assertTrue($connection->flush());
        self::assertSame("retry: 2000\n\n", $received);
    }

    public function testLiveEventsWaitForTheReplayAndNeverDuplicate(): void
    {
        $stream = new ThroughStream();
        $received = '';
        $stream->on('data', function (string $chunk) use (&$received) { $received .= $chunk; });

        $connection = new Connection(1, $stream);
        $connection->cursor = '100-0';
        $connection->live('103-0', 'message.created', ['n' => 3]);  // arrives during replay
        $connection->send('101-0', 'message.created', ['n' => 1]);  // replayed backlog
        $connection->send('102-0', 'message.created', ['n' => 2]);
        $connection->send('101-0', 'message.created', ['n' => 1]);  // duplicate: dropped
        $connection->finishReplay();
        $connection->live('103-0', 'message.created', ['n' => 3]);  // duplicate: dropped

        preg_match_all('/^id: (\S+)$/m', $received, $ids);
        self::assertSame(['101-0', '102-0', '103-0'], $ids[1]);
    }

    public function testStreamIdsCompareNumerically(): void
    {
        self::assertSame(-1, EventBus::compareIds('99-5', '100-0'));
        self::assertSame(1, EventBus::compareIds('100-10', '100-9'));
        self::assertSame(0, EventBus::compareIds('7-1', '7-1'));
    }
}
