<?php

declare(strict_types=1);

namespace BitsHost\UpmvcFiles;

/**
 * Stateless HMAC-SHA256 expiring download tokens for private files.
 * Fail-closed: requires a secret of at least 16 bytes (e.g. APP_KEY).
 */
final class SignedDownloadToken
{
    public static function issue(
        string $key,
        string $secret,
        int $ttlSeconds = 300,
        ?int $tenantId = null,
        ?int $now = null,
    ): string {
        self::assertSecret($secret);
        if (trim($key) === '') {
            throw new \InvalidArgumentException('Storage key cannot be empty.');
        }
        if ($ttlSeconds < 1) {
            throw new \InvalidArgumentException('ttlSeconds must be >= 1.');
        }

        $payload = [
            'k'   => $key,
            'tid' => $tenantId,
            'exp' => ($now ?? time()) + $ttlSeconds,
        ];
        $encoded = self::b64Encode((string) json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR));
        $sig     = self::b64Encode(hash_hmac('sha256', $encoded, $secret, true));

        return $encoded . '.' . $sig;
    }

    /**
     * Verify signature and expiry; returns payload or null if invalid/expired.
     *
     * @return array{key:string, tenant_id:?int, exp:int}|null
     */
    public static function verify(string $token, string $secret, ?int $now = null): ?array
    {
        self::assertSecret($secret);

        $parts = explode('.', $token);
        if (count($parts) !== 2 || $parts[0] === '' || $parts[1] === '') {
            return null;
        }

        [$encoded, $sig] = $parts;
        $expected        = self::b64Encode(hash_hmac('sha256', $encoded, $secret, true));
        if (!hash_equals($expected, $sig)) {
            return null;
        }

        $raw = self::b64Decode($encoded);
        if ($raw === null) {
            return null;
        }

        $data = json_decode($raw, true);
        if (!is_array($data) || !isset($data['k'], $data['exp']) || !is_string($data['k']) || !is_int($data['exp'])) {
            return null;
        }

        if ($data['exp'] < ($now ?? time())) {
            return null;
        }

        $tid = isset($data['tid']) && is_int($data['tid']) ? $data['tid'] : null;

        return [
            'key'       => $data['k'],
            'tenant_id' => $tid,
            'exp'       => $data['exp'],
        ];
    }

    private static function assertSecret(string $secret): void
    {
        if (strlen($secret) < 16) {
            throw new \InvalidArgumentException('Signing secret must be at least 16 bytes.');
        }
    }

    private static function b64Encode(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    private static function b64Decode(string $encoded): ?string
    {
        $pad = strlen($encoded) % 4;
        if ($pad > 0) {
            $encoded .= str_repeat('=', 4 - $pad);
        }
        $decoded = base64_decode(strtr($encoded, '-_', '+/'), true);
        return $decoded === false ? null : $decoded;
    }
}
