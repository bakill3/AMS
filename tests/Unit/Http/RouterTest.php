<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Unit\Http;

use Deost\Ams\Controllers\ApiController;
use Deost\Ams\Http\Kernel;
use Deost\Ams\Http\Request;
use Deost\Ams\Http\Router;
use PHPUnit\Framework\TestCase;

final class RouterTest extends TestCase
{
    public function testMatchesStaticAndParameterisedRoutes(): void
    {
        $match = Kernel::routes()->match('GET', '/api/conversations/12/messages');
        self::assertIsArray($match);
        [$route, $params] = $match;
        self::assertSame([ApiController::class, 'messages'], $route->handler);
        self::assertSame(['id' => '12'], $params);
        self::assertTrue($route->auth);
    }

    public function testDistinguishesNotFoundFromMethodNotAllowed(): void
    {
        $router = Kernel::routes();

        self::assertSame(404, $router->match('GET', '/nope'));
        self::assertSame(405, $router->match('DELETE', '/api/conversations'));
    }

    public function testPublicAuditEndpointsNeedNoSession(): void
    {
        foreach (['/health', '/ledger', '/transparency', '/api/ledger', '/api/transparency/head', '/api/transparency/entries'] as $path) {
            $match = Kernel::routes()->match('GET', $path);
            self::assertIsArray($match, $path);
            self::assertFalse($match[0]->session, $path);
            self::assertFalse($match[0]->auth, $path);
        }
    }

    public function testParametersDoNotSpanSegments(): void
    {
        self::assertSame(404, (new Router())->get('/a/{id}', [self::class, 'x'])->match('GET', '/a/1/2'));
    }

    public function testCspAllowsWasmButNoInlineScript(): void
    {
        $csp = Kernel::securityHeaders()['Content-Security-Policy'];

        self::assertStringContainsString("script-src 'self' 'wasm-unsafe-eval'", $csp);
        self::assertStringNotContainsString('unsafe-inline', $csp);
        self::assertStringContainsString("frame-ancestors 'none'", $csp);
    }

    public function testOnionLocationPointsClearWebVisitorsAtTheHiddenService(): void
    {
        $clear = new Request('GET', '/chat', [], [], ['HTTP_HOST' => 'chat.example.org']);
        $onion = new Request('GET', '/chat', [], [], ['HTTP_HOST' => 'abcdefghij.onion']);

        self::assertSame('http://abcdefghij.onion/chat', Kernel::onionLocation($clear, 'AbCdEfGhIj.onion '));
        self::assertNull(Kernel::onionLocation($onion, 'abcdefghij.onion'), 'already on the onion address');
        self::assertNull(Kernel::onionLocation($clear, ''), 'no address configured');
        self::assertNull(Kernel::onionLocation($clear, 'example.org'), 'not an onion address');
    }

    public function testRequestReadsJsonBodiesAndHeaders(): void
    {
        $request = new Request('POST', '/api/x', [], [], [
            'CONTENT_TYPE' => 'application/json',
            'HTTP_X_CSRF_TOKEN' => 'abc',
            'HTTP_HOST' => 'chat.example.org:8443',
        ], '{"body":"hi","message_id":5}');

        self::assertSame('hi', $request->string('body'));
        self::assertSame(5, $request->input('message_id'));
        self::assertSame('abc', $request->header('X-CSRF-Token'));
        self::assertSame('chat.example.org', $request->host());
        self::assertSame(['body' => 'hi', 'message_id' => 5], $request->all());
    }
}
