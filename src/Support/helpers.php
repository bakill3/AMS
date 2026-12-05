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
            $stat = is_file($file) ? stat($file) : false;
            if ($stat === false) {
                return $cache[$file] = '';
            }
            // Hashing every asset takes tens of milliseconds and the CSP needs the import map
            // on every response, so each hash is kept on disk until the file changes.
            $stored = sys_get_temp_dir() . '/ams-sri-' . hash('sha256', "{$file}|{$stat['mtime']}|{$stat['size']}") . '.txt';
            $known = is_file($stored) ? file_get_contents($stored) : false;
            if (is_string($known) && str_starts_with($known, 'sha384-')) {
                return $cache[$file] = $known;
            }
            $digest = hash_file('sha384', $file, true);
            if ($digest === false) {
                return $cache[$file] = '';
            }
            $cache[$file] = 'sha384-' . base64_encode($digest);
            @file_put_contents($stored, $cache[$file], LOCK_EX);
        }

        return $cache[$file];
    }
}

if (!function_exists('import_map')) {
    /**
     * Import map that gives every ES module under public/assets an integrity hash. Entry
     * modules carry SRI on their own script tag; this extends it to everything they import,
     * so the page names the exact bytes of the whole module graph. It does not protect
     * against the server that renders the page (see docs/CLIENT-INTEGRITY.md).
     */
    function import_map(): string
    {
        static $json = null;
        if ($json === null) {
            $root = dirname(__DIR__, 2) . '/public/assets/';
            $integrity = [];
            $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS));
            foreach ($files as $file) {
                if ($file instanceof SplFileInfo && $file->getExtension() === 'js') {
                    $relative = str_replace(DIRECTORY_SEPARATOR, '/', substr($file->getPathname(), strlen($root)));
                    $integrity['/assets/' . $relative] = asset_integrity($relative);
                }
            }
            ksort($integrity);
            $json = json_encode(['integrity' => $integrity], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP);
        }

        return $json;
    }
}
