# Changelog

## [Unreleased]

## v0.1.0 - Initial Private Storage & Signed Downloads (2026-11-28)

### Added
- `BitsHost\UpmvcFiles\StorageDriverInterface` & `LocalStorageDriver` (atomic writes, strict key validation, path-traversal protection).
- `BitsHost\UpmvcFiles\FilePolicy` (real byte MIME allowlist, size limit, executable extension blocklist).
- `BitsHost\UpmvcFiles\FileVault` (`storeBytes`, `storeUpload`, `read`, `delete`, optional `t_<tenantId>/` isolation, `App\Etc\Events` emissions `files.stored` / `files.deleted`).
- `BitsHost\UpmvcFiles\SignedDownloadToken` (HMAC-SHA256 expiring download tokens, `hash_equals`, fail-closed secret length check).
- `BitsHost\UpmvcFiles\FilesServiceProvider`, PHPUnit suite (`FilesPackTest`), PHPStan level 5, and GitHub Actions CI (`PHP 8.3/8.4`, `composer audit`).
