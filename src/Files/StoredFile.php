<?php

declare(strict_types=1);

namespace BitsHost\UpmvcFiles;

/**
 * Immutable metadata returned when a file is stored.
 */
final readonly class StoredFile
{
    public function __construct(
        public string $key,
        public string $originalName,
        public string $mimeType,
        public int $sizeBytes,
        public string $sha256,
        public string $driver,
        public ?int $tenantId,
        public string $createdAt,
    ) {
    }
}
