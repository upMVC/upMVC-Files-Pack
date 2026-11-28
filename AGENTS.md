# AGENTS.md — `bitshost/upmvc-files-pack`

## Scope & Security Guardrails
- **Universal `upMVC` pack (not SaaS-only):** depends only on `bitshost/upmvc ^2.8` and `ext-fileinfo`. Works standalone or with `upmvc-saas-pack`.
- **Never store private uploads under `public/`:** always point `LocalStorageDriver` at a private `storage/` directory above web root.
- **Never trust client MIME or filename:** `FileVault` detects MIME from real bytes (`finfo`) and generates non-guessable random keys (`YYYY/MM/<hex>.<ext>`).
- **Fail-closed:** `FilePolicy` uses explicit MIME allowlists + blocked executable extensions; `SignedDownloadToken` requires a >= 16-byte secret and verifies with `hash_equals`.
- **Tenant isolation:** when `tenantId` is passed, keys are prefixed with `t_<tenantId>/` and `read()`/`delete()` enforce that prefix.
