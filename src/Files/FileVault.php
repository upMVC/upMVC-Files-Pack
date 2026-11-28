<?php

declare(strict_types=1);

namespace BitsHost\UpmvcFiles;

use App\Etc\Events;

/**
 * High-level private file vault: validates real MIME bytes, generates non-guessable keys,
 * enforces optional tenant prefix isolation, and emits upMVC 2.8 Events.
 */
final class FileVault
{
    private const MIME_TO_EXT = [
        'application/pdf' => 'pdf',
        'image/jpeg'      => 'jpg',
        'image/png'       => 'png',
        'image/webp'      => 'webp',
        'text/plain'      => 'txt',
        'text/csv'        => 'csv',
    ];

    public function __construct(
        private readonly StorageDriverInterface $driver,
        private readonly FilePolicy $policy = new FilePolicy(),
    ) {
    }

    public function storeBytes(
        string $bytes,
        string $originalName,
        ?int $tenantId = null,
        string $prefix = '',
    ): StoredFile {
        $detectedMime = $this->detectMime($bytes);
        $this->policy->assertAllowed($bytes, $originalName, $detectedMime);

        $ext = self::MIME_TO_EXT[strtolower($detectedMime)]
            ?? preg_replace('/[^a-z0-9]/', '', strtolower(pathinfo($originalName, PATHINFO_EXTENSION)))
            ?: 'bin';

        $key = $this->buildKey($ext, $tenantId, $prefix);
        $this->driver->put($key, $bytes);

        $stored = new StoredFile(
            key: $key,
            originalName: basename($originalName),
            mimeType: $detectedMime,
            sizeBytes: strlen($bytes),
            sha256: hash('sha256', $bytes),
            driver: $this->driver->name(),
            tenantId: $tenantId,
            createdAt: gmdate('c'),
        );

        $this->emitEvent('files.stored', [
            'key'        => $stored->key,
            'mime_type'  => $stored->mimeType,
            'size_bytes' => $stored->sizeBytes,
            'tenant_id'  => $stored->tenantId,
            'driver'     => $stored->driver,
        ]);

        return $stored;
    }

    /**
     * Store a PHP $_FILES entry safely (reads bytes from tmp_name, ignores client MIME).
     *
     * @param array<string, mixed> $file
     */
    public function storeUpload(array $file, ?int $tenantId = null, string $prefix = ''): StoredFile
    {
        $err = (int) ($file['error'] ?? UPLOAD_ERR_NO_FILE);
        if ($err !== UPLOAD_ERR_OK) {
            throw new \InvalidArgumentException("Upload failed with PHP error code {$err}.");
        }

        $tmp  = (string) ($file['tmp_name'] ?? '');
        $name = (string) ($file['name'] ?? 'upload.bin');
        if ($tmp === '' || !is_file($tmp)) {
            throw new \InvalidArgumentException('Uploaded temp file is missing.');
        }

        $bytes = @file_get_contents($tmp);
        if ($bytes === false) {
            throw new \RuntimeException('Failed reading uploaded temp file.');
        }

        return $this->storeBytes($bytes, $name, $tenantId, $prefix);
    }

    public function read(string $key, ?int $expectedTenantId = null): ?string
    {
        if (!$this->matchesTenantScope($key, $expectedTenantId)) {
            return null;
        }
        return $this->driver->get($key);
    }

    public function delete(string $key, ?int $expectedTenantId = null): bool
    {
        if (!$this->matchesTenantScope($key, $expectedTenantId)) {
            return false;
        }
        $deleted = $this->driver->delete($key);
        if ($deleted) {
            $this->emitEvent('files.deleted', [
                'key'       => $key,
                'tenant_id' => $expectedTenantId,
                'driver'    => $this->driver->name(),
            ]);
        }
        return $deleted;
    }

    public function issueDownloadToken(
        string $key,
        string $secret,
        int $ttlSeconds = 300,
        ?int $tenantId = null,
    ): string {
        if (!$this->matchesTenantScope($key, $tenantId)) {
            throw new \InvalidArgumentException('Storage key does not belong to the given tenant.');
        }
        return SignedDownloadToken::issue($key, $secret, $ttlSeconds, $tenantId);
    }

    private function detectMime(string $bytes): string
    {
        $finfo = new \finfo(FILEINFO_MIME_TYPE);
        $mime  = $finfo->buffer($bytes);
        return is_string($mime) && $mime !== '' ? strtolower($mime) : 'application/octet-stream';
    }

    private function buildKey(string $ext, ?int $tenantId, string $prefix): string
    {
        $parts = [];
        if ($tenantId !== null) {
            if ($tenantId < 1) {
                throw new \InvalidArgumentException('tenantId must be >= 1 when provided.');
            }
            $parts[] = 't_' . $tenantId;
        }

        $cleanPrefix = trim($prefix, '/');
        if ($cleanPrefix !== '') {
            if (preg_match('/^[a-zA-Z0-9_-]+(?:\/[a-zA-Z0-9_-]+)*$/', $cleanPrefix) !== 1) {
                throw new \InvalidArgumentException('Invalid storage prefix.');
            }
            $parts[] = $cleanPrefix;
        }

        $parts[] = gmdate('Y');
        $parts[] = gmdate('m');
        $parts[] = bin2hex(random_bytes(16)) . '.' . $ext;

        return implode('/', $parts);
    }

    private function matchesTenantScope(string $key, ?int $expectedTenantId): bool
    {
        if ($expectedTenantId === null) {
            return true;
        }
        return str_starts_with($key, 't_' . $expectedTenantId . '/');
    }

    /** @param array<string, mixed> $payload */
    private function emitEvent(string $event, array $payload): void
    {
        if (class_exists(Events::class)) {
            Events::emit($event, $payload);
        }
    }
}
