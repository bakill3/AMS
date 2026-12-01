<?php

declare(strict_types=1);

if (!function_exists('e')) {
    /** Escape a value for safe HTML output. */
    function e(mixed $value): string
    {
        return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
}

if (!function_exists('asset')) {
    /** Public URL for a file in public/assets, cache-busted by modification time. */
    function asset(string $path): string
    {
        $file = dirname(__DIR__, 2) . '/public/assets/' . ltrim($path, '/');
        $version = is_file($file) ? (string) filemtime($file) : '0';

        return '/assets/' . ltrim($path, '/') . '?v=' . $version;
    }
}

if (!function_exists('asset_integrity')) {
    /**
     * Subresource Integrity hash (sha384) of a public asset. Browsers refuse to run a
     * script whose bytes do not match, so a tampered file on a CDN or proxy is rejected.
     */
    function asset_integrity(string $path): string
    {
        static $cache = [];
        $file = dirname(__DIR__, 2) . '/public/assets/' . ltrim($path, '/');

        if (!isset($cache[$file])) {
            $digest = is_file($file) ? hash_file('sha384', $file, true) : false;
            $cache[$file] = $digest === false ? '' : 'sha384-' . base64_encode($digest);
        }

        return $cache[$file];
    }
}
