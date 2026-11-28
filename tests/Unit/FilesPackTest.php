<?php

declare(strict_types=1);

namespace BitsHost\UpmvcFiles\Tests\Unit;

use App\Etc\Events;
use BitsHost\UpmvcFiles\FilePolicy;
use BitsHost\UpmvcFiles\FilesServiceProvider;
use BitsHost\UpmvcFiles\FileVault;
use BitsHost\UpmvcFiles\LocalStorageDriver;
use BitsHost\UpmvcFiles\SignedDownloadToken;
use PHPUnit\Framework\TestCase;

final class FilesPackTest extends TestCase
{
    private string $tmpRoot;
    private LocalStorageDriver $driver;
    private FileVault $vault;

    protected function setUp(): void
    {
        if (class_exists(Events::class)) {
            Events::flush();
        }
        $this->tmpRoot = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'upmvc_files_test_' . bin2hex(random_bytes(6));
        $this->driver  = new LocalStorageDriver($this->tmpRoot);
        $this->vault   = new FileVault($this->driver, new FilePolicy(maxBytes: 1024 * 1024));
    }

    protected function tearDown(): void
    {
        if (class_exists(Events::class)) {
            Events::flush();
        }
        $this->removeDir($this->tmpRoot);
    }

    public function testStoreReadDeleteAndEmitEvents(): void
    {
        $events = [];
        if (class_exists(Events::class)) {
            Events::listen('files.stored', function (array $p) use (&$events): void {
                $events[] = ['stored', $p];
            });
            Events::listen('files.deleted', function (array $p) use (&$events): void {
                $events[] = ['deleted', $p];
            });
        }

        $bytes  = "hello private file\n";
        $stored = $this->vault->storeBytes($bytes, 'report.txt', tenantId: 7, prefix: 'invoices');

        $this->assertStringStartsWith('t_7/invoices/', $stored->key);
        $this->assertStringEndsWith('.txt', $stored->key);
        $this->assertSame('text/plain', $stored->mimeType);
        $this->assertSame(strlen($bytes), $stored->sizeBytes);
        $this->assertSame(hash('sha256', $bytes), $stored->sha256);
        $this->assertSame(7, $stored->tenantId);

        // Tenant 7 can read; Tenant 9 CANNOT read (cross-tenant isolation)
        $this->assertSame($bytes, $this->vault->read($stored->key, expectedTenantId: 7));
        $this->assertNull($this->vault->read($stored->key, expectedTenantId: 9));
        $this->assertFalse($this->vault->delete($stored->key, expectedTenantId: 9));

        // Tenant 7 deletes cleanly
        $this->assertTrue($this->vault->delete($stored->key, expectedTenantId: 7));
        $this->assertNull($this->vault->read($stored->key, expectedTenantId: 7));

        if (class_exists(Events::class)) {
            $this->assertCount(2, $events);
            $this->assertSame('stored', $events[0][0]);
            $this->assertSame('deleted', $events[1][0]);
        }
    }

    public function testRejectsSpoofedPhpBytesNamedAsImage(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('MIME type not allowed');
        $this->vault->storeBytes("<?php echo 'pwned'; ?>", 'avatar.jpg');
    }

    public function testRejectsBlockedExtensionEvenWithPlainTextBytes(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('File extension not allowed');
        $this->vault->storeBytes('plain text content', 'shell.php');
    }

    public function testRejectsOversizedFile(): void
    {
        $tinyVault = new FileVault($this->driver, new FilePolicy(maxBytes: 10));
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('exceeds maximum allowed size');
        $tinyVault->storeBytes(str_repeat('A', 20), 'big.txt');
    }

    public function testLocalDriverBlocksPathTraversal(): void
    {
        foreach (['../secret.txt', 'a/../../etc/passwd', "bad\0key.txt", 'a\\b.txt', '/abs/path.txt'] as $bad) {
            try {
                $this->driver->put($bad, 'x');
                $this->fail("Expected InvalidArgumentException for key: {$bad}");
            } catch (\InvalidArgumentException) {
                $this->assertTrue(true);
            }
        }
    }

    public function testSignedDownloadTokenIssueVerifyTamperAndExpiry(): void
    {
        $secret = '0123456789abcdef0123456789abcdef';
        $now    = 1_700_000_000;

        $token  = SignedDownloadToken::issue('t_3/2026/11/abc.pdf', $secret, ttlSeconds: 60, tenantId: 3, now: $now);
        $parsed = SignedDownloadToken::verify($token, $secret, now: $now + 30);

        $this->assertNotNull($parsed);
        $this->assertSame('t_3/2026/11/abc.pdf', $parsed['key']);
        $this->assertSame(3, $parsed['tenant_id']);

        // Expired token rejected
        $this->assertNull(SignedDownloadToken::verify($token, $secret, now: $now + 61));

        // Tampered token rejected
        $this->assertNull(SignedDownloadToken::verify($token . 'x', $secret, now: $now + 10));

        // Short secret fails closed
        $this->expectException(\InvalidArgumentException::class);
        SignedDownloadToken::issue('a.txt', 'too-short');
    }

    public function testServiceProviderExists(): void
    {
        $this->assertTrue(class_exists(FilesServiceProvider::class));
    }

    private function removeDir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        $items = scandir($dir);
        if (!is_array($items)) {
            return;
        }
        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $path = $dir . DIRECTORY_SEPARATOR . $item;
            if (is_dir($path)) {
                $this->removeDir($path);
            } else {
                @unlink($path);
            }
        }
        @rmdir($dir);
    }
}
