<?php

declare(strict_types=1);

use Deost\Ams\App;
use Deost\Ams\Http\Request;

// `php -S localhost:8000 -t public public/index.php` serves real files directly.
if (PHP_SAPI === 'cli-server' && is_file(__DIR__ . parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH))) {
    return false;
}

require dirname(__DIR__) . '/vendor/autoload.php';

App::boot(dirname(__DIR__))
    ->kernel()
    ->handle(Request::fromGlobals())
    ->send();
