<?php

declare(strict_types=1);

namespace Deost\Ams\Ai;

use RuntimeException;

/**
 * Installs the on-device AI runtime and models listed in ai/manifest.json into public/ai,
 * so browsers load them from this server and never from a CDN. Every file is pinned by
 * SHA-256 and size; a mismatch aborts before anything is moved into place. ready.json is
 * written last, and the client offers AI features only when it exists.
 */
final class AssetFetcher
{
    /** @var callable(string, string): void */
    private $download;

    /**
     * @param callable(string, string): void $download fetches a URL into a local file
     */
    public function __construct(private readonly string $target, callable $download)
    {
        $this->download = $download;
    }

    /**
     * @param array{sources: list<array<string, mixed>>, features: array<string, string>} $manifest
     * @return list<string> paths installed or already present
     */
    public function install(array $manifest, ?callable $say = null): array
    {
        $say ??= static fn (string $line) => null;
        // Until every file checks out, clients must not offer features that would fail.
        @unlink($this->path('ready.json'));
        $done = [];
        foreach ($manifest['sources'] as $source) {
            $url = (string) $source['url'];
            /** @var array<string, array{to: string, sha256: string, size: int}> $wanted */
            $wanted = isset($source['extract']) ? $source['extract'] : ['' => $source];
            $missing = array_filter($wanted, fn (array $f) => !$this->present($f));
            if ($missing === []) {
                array_push($done, ...array_column($wanted, 'to'));
                continue;
            }
            $say('fetching ' . $url);
            $tmp = $this->tempFile();
            try {
                ($this->download)($url, $tmp);
                foreach ($missing as $entry => $file) {
                    $bytes = $entry === '' ? (string) file_get_contents($tmp) : $this->entry($tmp, $entry);
                    $this->put($file, $bytes);
                    $done[] = $file['to'];
                }
            } finally {
                @unlink($tmp);
            }
        }
        $this->write('ready.json', (string) json_encode(['features' => $manifest['features']], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));

        return $done;
    }

    /** @param array{to: string, sha256: string, size: int} $file */
    private function present(array $file): bool
    {
        $path = $this->path($file['to']);

        return is_file($path) && filesize($path) === $file['size'] && hash_file('sha256', $path) === $file['sha256'];
    }

    /** @param array{to: string, sha256: string, size: int} $file */
    private function put(array $file, string $bytes): void
    {
        if (strlen($bytes) !== $file['size'] || hash('sha256', $bytes) !== $file['sha256']) {
            throw new RuntimeException($file['to'] . ' does not match its pinned SHA-256; refusing to install it');
        }
        $this->write($file['to'], $bytes);
    }

    private function write(string $relative, string $bytes): void
    {
        $path = $this->path($relative);
        if (!is_dir(dirname($path)) && !mkdir(dirname($path), 0755, true) && !is_dir(dirname($path))) {
            throw new RuntimeException('cannot create ' . dirname($path));
        }
        $tmp = $path . '.part';
        if (file_put_contents($tmp, $bytes) !== strlen($bytes) || !rename($tmp, $path)) {
            @unlink($tmp);
            throw new RuntimeException('cannot write ' . $path);
        }
    }

    /**
     * One file out of a gzipped tar, read as a stream. Only that file is held in memory, so
     * a package far larger than PHP's memory limit still works (PharData inflates it all).
     */
    private function entry(string $tarball, string $entry): string
    {
        $in = fopen('compress.zlib://' . $tarball, 'rb');
        if ($in === false) {
            throw new RuntimeException('cannot open the downloaded package');
        }
        try {
            $longName = null;
            while (($header = $this->read($in, 512, true)) !== null && trim($header, "\0") !== '') {
                $size = (int) octdec(trim(substr($header, 124, 12), " \0"));
                $blocks = (int) ceil($size / 512) * 512;
                $type = $header[156];
                $name = $longName ?? $this->headerName($header);
                $longName = null;
                if ($type === 'x' || $type === 'L') {
                    // A pax or GNU header carrying the next entry's full name.
                    $data = substr((string) $this->read($in, $blocks), 0, $size);
                    $longName = $type === 'L' ? rtrim($data, "\0")
                        : (preg_match('/^\d+ path=(.*)$/m', $data, $m) === 1 ? $m[1] : null);
                    continue;
                }
                if (($type === '0' || $type === "\0") && $name === $entry) {
                    return $size === 0 ? '' : (string) $this->read($in, $size);
                }
                for ($left = $blocks; $left > 0; $left -= 1 << 20) {
                    $this->read($in, min($left, 1 << 20));
                }
            }
        } finally {
            fclose($in);
        }
        throw new RuntimeException($entry . ' is missing from the downloaded package');
    }

    private function headerName(string $header): string
    {
        $name = rtrim(substr($header, 0, 100), "\0");
        $prefix = substr($header, 257, 5) === 'ustar' ? rtrim(substr($header, 345, 155), "\0") : '';

        return $prefix === '' ? $name : $prefix . '/' . $name;
    }

    /**
     * Exactly $length bytes, or null at a clean end of stream when $endOk.
     *
     * @param resource $in
     */
    private function read($in, int $length, bool $endOk = false): ?string
    {
        $out = '';
        while (strlen($out) < $length) {
            $chunk = fread($in, max(1, $length - strlen($out)));
            if ($chunk === false || $chunk === '') {
                if ($out === '' && $endOk) {
                    return null;
                }
                throw new RuntimeException('the downloaded package is truncated');
            }
            $out .= $chunk;
        }

        return $out;
    }

    private function path(string $relative): string
    {
        if ($relative === '' || str_contains($relative, '..') || str_starts_with($relative, '/') || str_contains($relative, '\\')) {
            throw new RuntimeException('unsafe asset path ' . $relative);
        }

        return rtrim($this->target, '/') . '/' . $relative;
    }

    private function tempFile(): string
    {
        $path = tempnam(sys_get_temp_dir(), 'ams-ai');
        if ($path === false) {
            throw new RuntimeException('cannot create a temporary file');
        }

        return $path;
    }
}
