<?php

declare(strict_types=1);

namespace BitsHost\UpmvcFiles;

use App\Etc\Application;
use App\Etc\Router;

/**
 * Universal upMVC files pack provider (works standalone or alongside upmvc-saas-pack).
 * Exposes no HTTP routes by default — host apps control authorization and download endpoints.
 */
final class FilesServiceProvider
{
    public function register(Application $app): void
    {
        // Pure library pack; no forced HTTP routes or DB migrations in v0.1.
    }

    public function boot(Application $app, Router $router): void
    {
        // Host apps wire LocalStorageDriver + FileVault using STORAGE_PATH / APP_KEY.
    }
}
