<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Unit\Mls;

use Deost\Ams\Http\HttpError;
use Deost\Ams\Mls\ConversationUid;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** The format of the conversation uid a client binds an MLS group to; needs no database. */
final class ConversationUidTest extends TestCase
{
    public function testAcceptsThirtyTwoLowercaseHexCharactersOrNothing(): void
    {
        $uid = bin2hex(random_bytes(16));
        self::assertSame($uid, ConversationUid::parse($uid));
        self::assertNull(ConversationUid::parse(null));
        self::assertNull(ConversationUid::parse(''));
    }

    /** @return iterable<string, array{mixed}> */
    public static function malformed(): iterable
    {
        yield 'too short' => [str_repeat('a', 31)];
        yield 'too long' => [str_repeat('a', 33)];
        yield 'uppercase' => [str_repeat('A', 32)];
        yield 'not hex' => [str_repeat('g', 32)];
        yield 'trailing newline' => [str_repeat('a', 32) . "\n"];
        yield 'number' => [12345];
        yield 'array' => [[str_repeat('a', 32)]];
    }

    #[DataProvider('malformed')]
    public function testRefusesAnythingElse(mixed $value): void
    {
        $this->expectException(HttpError::class);
        ConversationUid::parse($value);
    }
}
