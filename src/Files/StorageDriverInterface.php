<?php

declare(strict_types=1);

namespace BitsHost\UpmvcFiles;

/**
 * Minimal storage driver contract (local disk now; S3/R2 adapters later).
 */
interface StorageDriverInterface
{
    public function name(): string;

    public function put(string $key, string $bytes): void;

    public function get(string $key): ?string;

    public function delete(string $key): bool;

    public function exists(string $key): bool;

    public function size(string $key): ?int;
}
