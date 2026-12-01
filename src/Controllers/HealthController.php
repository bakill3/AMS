<?php

declare(strict_types=1);

namespace Deost\Ams\Controllers;

use Deost\Ams\Http\Request;
use Deost\Ams\Http\Response;
use Deost\Ams\Support\Database;

final class HealthController extends Controller
{
    public function show(Request $request): Response
    {
        $checks = [
            'database' => $this->check(fn () => (int) Database::run($this->app->pdo(), 'SELECT 1')->fetchColumn() === 1),
            'redis' => $this->check(fn () => $this->app->redis()->ping() !== false),
            'master_key' => $this->check(fn () => strlen($this->app->vault()->derive('health-check')) === 32),
        ];
        $healthy = !in_array(false, $checks, true);

        return Response::json(['status' => $healthy ? 'ok' : 'degraded', 'checks' => $checks], $healthy ? 200 : 503);
    }

    private function check(callable $probe): bool
    {
        try {
            return (bool) $probe();
        } catch (\Throwable) {
            return false;
        }
    }
}
