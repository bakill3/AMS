<?php

declare(strict_types=1);

namespace Deost\Ams\Http;

final class StreamedResponse extends Response
{
    /**
     * @param \Closure(): void       $callback
     * @param array<string, string> $headers
     */
    public function __construct(private readonly \Closure $callback, int $status = 200, array $headers = [])
    {
        parent::__construct('', $status, $headers);
    }

    protected function sendBody(): void
    {
        ($this->callback)();
    }
}
