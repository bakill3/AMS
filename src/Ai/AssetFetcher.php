<?php

declare(strict_types=1);

namespace Deost\Ams\Ai;

use PharData;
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
            $tmp = $this->tempFile(isset($source['extract']) ? '.tgz' : '');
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

    private function entry(string $tarball, string $entry): string
    {
        $archive = new PharData($tarball);
        if (!isset($archive[$entry])) {
            throw new RuntimeException($entry . ' is missing from the downloaded package');
        }

        return $archive[$entry]->getContent();
    }

    private function path(string $relative): string
    {
        if ($relative === '' || str_contains($relative, '..') || str_starts_with($relative, '/') || str_contains($relative, '\\')) {
            throw new RuntimeException('unsafe asset path ' . $relative);
        }

        return rtrim($this->target, '/') . '/' . $relative;
    }

    private function tempFile(string $suffix): string
    {
        $base = tempnam(sys_get_temp_dir(), 'ams-ai');
        if ($base === false) {
            throw new RuntimeException('cannot create a temporary file');
        }
        if ($suffix === '') {
            return $base;
        }
        // PharData picks the format from the file name.
        @unlink($base);

        return $base . $suffix;
    }
}
