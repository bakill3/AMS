<?php

declare(strict_types=1);

namespace Deost\Ams\Tests\Unit\Ai;

use Deost\Ams\Ai\AssetFetcher;
use PharData;
use PHPUnit\Framework\TestCase;
use RuntimeException;

/** The installer must never put a file in place, or advertise a feature, unless every pin matches. */
final class AssetFetcherTest extends TestCase
{
    private string $dir;
    private string $tgz;
    /** @var array<string, string> url => bytes the fake network serves */
    private array $served = [];
    private int $downloads = 0;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/ams-ai-test-' . bin2hex(random_bytes(4));
        mkdir($this->dir);
        $tar = $this->dir . '/pkg.tar';
        $archive = new PharData($tar);
        $archive->addFromString('package/dist/lib.js', 'export const x = 1;');
        $archive->compress(\Phar::GZ);
        $this->tgz = (string) file_get_contents($this->dir . '/pkg.tar.gz');
        $this->served = ['https://registry.test/pkg.tgz' => $this->tgz, 'https://models.test/m.onnx' => 'weights'];
    }

    protected function tearDown(): void
    {
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($it as $f) {
            $f->isDir() ? rmdir($f->getPathname()) : unlink($f->getPathname());
        }
        rmdir($this->dir);
    }

    public function testInstallsVerifiedFilesThenSkipsThem(): void
    {
        $fetcher = $this->fetcher();
        $this->assertSame(['lib.js', 'models/m.onnx'], $fetcher->install($this->manifest()));
        $this->assertSame('export const x = 1;', file_get_contents($this->dir . '/out/lib.js'));
        $this->assertSame('weights', file_get_contents($this->dir . '/out/models/m.onnx'));
        $this->assertSame(['features' => ['embed' => 'm']], json_decode((string) file_get_contents($this->dir . '/out/ready.json'), true));
        $this->assertSame(2, $this->downloads);

        $fetcher->install($this->manifest());
        $this->assertSame(2, $this->downloads, 'files that already match are not fetched again');
    }

    public function testRefusesTamperedBytesAndWithdrawsReadiness(): void
    {
        $this->fetcher()->install($this->manifest());
        unlink($this->dir . '/out/models/m.onnx');
        $this->served['https://models.test/m.onnx'] = 'weightz';

        try {
            $this->fetcher()->install($this->manifest());
            $this->fail('a file with the wrong hash was accepted');
        } catch (RuntimeException $e) {
            $this->assertStringContainsString('models/m.onnx does not match', $e->getMessage());
        }
        $this->assertFileDoesNotExist($this->dir . '/out/models/m.onnx');
        $this->assertFileDoesNotExist($this->dir . '/out/ready.json');
    }

    public function testRejectsPathsOutsideTheTarget(): void
    {
        $manifest = $this->manifest();
        $manifest['sources'][1]['to'] = '../escape.onnx';
        $this->expectException(RuntimeException::class);
        $this->fetcher()->install($manifest);
    }

    public function testMissingArchiveEntryFails(): void
    {
        $manifest = $this->manifest();
        $manifest['sources'][0]['extract'] = ['package/dist/other.js' => $manifest['sources'][0]['extract']['package/dist/lib.js']];
        $this->expectExceptionMessage('package/dist/other.js is missing');
        $this->fetcher()->install($manifest);
    }

    public function testFindsEntriesAfterOthersAndWithLongNames(): void
    {
        $long = 'package/' . str_repeat('deep/', 25) . 'model.bin';
        $bytes = random_bytes(70000);
        $archive = new PharData($this->dir . '/big.tar');
        $archive->addFromString('package/dist/skip.bin', random_bytes(5000));
        $archive->addFromString($long, $bytes);
        $archive->compress(\Phar::GZ);
        $this->served['https://registry.test/big.tgz'] = (string) file_get_contents($this->dir . '/big.tar.gz');

        $manifest = $this->manifest();
        $manifest['sources'][] = ['url' => 'https://registry.test/big.tgz', 'extract' => [
            $long => ['to' => 'model.bin', 'sha256' => hash('sha256', $bytes), 'size' => strlen($bytes)],
        ]];
        $this->fetcher()->install($manifest);
        $this->assertSame($bytes, file_get_contents($this->dir . '/out/model.bin'));
    }

    public function testTruncatedArchiveFails(): void
    {
        $this->served['https://registry.test/pkg.tgz'] = (string) gzencode(substr((string) gzdecode($this->tgz), 0, 520));
        $this->expectExceptionMessage('truncated');
        $this->fetcher()->install($this->manifest());
    }

    private function fetcher(): AssetFetcher
    {
        return new AssetFetcher($this->dir . '/out', function (string $url, string $to): void {
            $this->downloads++;
            file_put_contents($to, $this->served[$url] ?? throw new RuntimeException('404 ' . $url));
        });
    }

    /** @return array{sources: list<array<string, mixed>>, features: array<string, string>} */
    private function manifest(): array
    {
        $lib = 'export const x = 1;';

        return [
            'sources' => [
                ['url' => 'https://registry.test/pkg.tgz', 'extract' => [
                    'package/dist/lib.js' => ['to' => 'lib.js', 'sha256' => hash('sha256', $lib), 'size' => strlen($lib)],
                ]],
                ['url' => 'https://models.test/m.onnx', 'to' => 'models/m.onnx', 'sha256' => hash('sha256', 'weights'), 'size' => 7],
            ],
            'features' => ['embed' => 'm'],
        ];
    }
}
