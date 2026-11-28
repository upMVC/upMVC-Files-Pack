<?php

declare(strict_types=1);

namespace BitsHost\UpmvcFiles;

/**
 * Private local-disk storage driver (stores files under storage/, never public/).
 * Enforces strict key sanitization and root-boundary path checks.
 */
final class LocalStorageDriver implements StorageDriverInterface
{
    private readonly string $rootDir;

    public function __construct(string $rootDir)
    {
        $trimmed = rtrim($rootDir, "/\\");
        if ($trimmed === '') {
            throw new \InvalidArgumentException('Storage root directory cannot be empty.');
        }

        if (!is_dir($trimmed) && !@mkdir($trimmed, 0750, true) && !is_dir($trimmed)) {
            throw new \RuntimeException("Could not create storage directory: {$trimmed}");
        }

        $real = realpath($trimmed);
        if ($real === false) {
            throw new \RuntimeException("Could not resolve storage root: {$trimmed}");
        }

        $this->rootDir = rtrim($real, "/\\");
    }

    public function name(): string
    {
        return 'local';
    }

    public function put(string $key, string $bytes): void
    {
        $path = $this->resolvePath($key);
        $dir  = dirname($path);
        if (!is_dir($dir) && !@mkdir($dir, 0750, true) && !is_dir($dir)) {
            throw new \RuntimeException("Could not create directory for key: {$key}");
        }

        $tmp = $dir . DIRECTORY_SEPARATOR . '.tmp_' . bin2hex(random_bytes(8));
        $written = @file_put_contents($tmp, $bytes, LOCK_EX);
        if ($written === false || $written !== strlen($bytes)) {
            @unlink($tmp);
            throw new \RuntimeException("Failed writing file for key: {$key}");
        }

        @chmod($tmp, 0640);
        if (!@rename($tmp, $path)) {
            @unlink($tmp);
            throw new \RuntimeException("Failed finalizing file for key: {$key}");
        }
    }

    public function get(string $key): ?string
    {
        $path = $this->resolvePath($key);
        if (!is_file($path)) {
            return null;
        }
        $data = @file_get_contents($path);
        return $data === false ? null : $data;
    }

    public function delete(string $key): bool
    {
        $path = $this->resolvePath($key);
        if (!is_file($path)) {
            return false;
        }
        return @unlink($path);
    }

    public function exists(string $key): bool
    {
        return is_file($this->resolvePath($key));
    }

    public function size(string $key): ?int
    {
        $path = $this->resolvePath($key);
        if (!is_file($path)) {
            return null;
        }
        $sz = @filesize($path);
        return $sz === false ? null : $sz;
    }

    private function resolvePath(string $key): string
    {
        if (
            $key === ''
            || str_contains($key, "\0")
            || str_contains($key, '\\')
            || str_starts_with($key, '/')
            || preg_match('#(^|/)\.\.(/|$)#', $key) === 1
            || preg_match('/^[a-zA-Z0-9._\/-]+$/', $key) !== 1
        ) {
            throw new \InvalidArgumentException('Invalid storage key.');
        }

        $full = $this->rootDir . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $key);

        // Verify resolved parent/target stays strictly inside rootDir
        $realExisting = realpath($full);
        $prefix       = $this->rootDir . DIRECTORY_SEPARATOR;
        if ($realExisting !== false && !str_starts_with($realExisting, $prefix)) {
            throw new \InvalidArgumentException('Storage key escapes root directory.');
        }

        return $full;
    }
}
