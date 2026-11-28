<?php

declare(strict_types=1);

namespace BitsHost\UpmvcFiles;

/**
 * Explicit allowlist policy for private uploads (fail-closed by default).
 */
final readonly class FilePolicy
{
    /** @var list<string> */
    public const DEFAULT_ALLOWED_MIMES = [
        'application/pdf',
        'image/jpeg',
        'image/png',
        'image/webp',
        'text/plain',
        'text/csv',
    ];

    /** @var list<string> */
    public const BLOCKED_EXTENSIONS = [
        'php', 'phtml', 'phar', 'php3', 'php4', 'php5', 'php7', 'php8',
        'exe', 'bat', 'cmd', 'com', 'sh', 'bash', 'ps1', 'js', 'mjs', 'html', 'htm', 'svg',
    ];

    /**
     * @param list<string> $allowedMimes
     * @param list<string> $blockedExtensions
     */
    public function __construct(
        public int $maxBytes = 10_485_760,
        public array $allowedMimes = self::DEFAULT_ALLOWED_MIMES,
        public array $blockedExtensions = self::BLOCKED_EXTENSIONS,
    ) {
        if ($this->maxBytes < 1) {
            throw new \InvalidArgumentException('maxBytes must be >= 1.');
        }
    }

    public function assertAllowed(string $bytes, string $originalName, string $detectedMime): void
    {
        $size = strlen($bytes);
        if ($size === 0) {
            throw new \InvalidArgumentException('Empty file is not allowed.');
        }
        if ($size > $this->maxBytes) {
            throw new \InvalidArgumentException("File exceeds maximum allowed size ({$this->maxBytes} bytes).");
        }

        $ext = strtolower(pathinfo($originalName, PATHINFO_EXTENSION));
        if ($ext !== '' && in_array($ext, $this->blockedExtensions, true)) {
            throw new \InvalidArgumentException("File extension not allowed: .{$ext}");
        }

        $mime = strtolower(trim($detectedMime));
        if (!in_array($mime, $this->allowedMimes, true)) {
            throw new \InvalidArgumentException("File MIME type not allowed: {$mime}");
        }
    }
}
