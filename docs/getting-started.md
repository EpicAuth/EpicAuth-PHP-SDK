# Getting Started with EpicAuth PHP SDK

This guide walks you through installing `epicauth/sdk`, configuring your credentials from the EpicAuth Dashboard, and running your first authenticated session.

---

## Requirements

- **PHP 8.2 or newer**
- Standard PHP extensions: `ext-json`, `ext-curl`, `ext-sodium`
- Composer

*(Note: `ext-sodium` is bundled with PHP 8.2+ by default on most platforms. If your environment disables it, enable `extension=sodium` in `php.ini` so Ed25519 signature verification works.)*

---

## Installation

Install the SDK from Packagist via Composer:

```bash
composer require epicauth/sdk
```

---

## Obtain Your Credentials

Log in to the EpicAuth Dashboard at **[https://epicauth.cc/app](https://epicauth.cc/app)** and collect:

1. **App Name (`name`)**: Manage Applications → Application Name
2. **Owner ID (`ownerId`)**: Account Settings → OwnerID
3. **Version (`version`)**: Your application's configured version (e.g., `1.0.0`)

EpicAuth API v1.3 does **not** require an application secret.

Export them as environment variables (do not commit credentials to version control):

```bash
export EPICAUTH_APP_NAME="YourAppName"
export EPICAUTH_OWNER_ID="YourOwnerId"
export EPICAUTH_APP_VERSION="1.0.0"
export EPICAUTH_LICENSE="YOUR-LICENSE-KEY"
```

---

## Minimal License Authentication Example

```php
<?php

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use EpicAuth\Client;
use EpicAuth\Exceptions\ApiException;
use EpicAuth\Exceptions\EpicAuthException;
use EpicAuth\Exceptions\OutdatedVersionException;
use EpicAuth\Exceptions\SignatureException;
use EpicAuth\Options;

$client = new Client(new Options(
    name: $_ENV['EPICAUTH_APP_NAME'] ?? getenv('EPICAUTH_APP_NAME') ?: '',
    ownerId: $_ENV['EPICAUTH_OWNER_ID'] ?? getenv('EPICAUTH_OWNER_ID') ?: '',
    version: $_ENV['EPICAUTH_APP_VERSION'] ?? getenv('EPICAUTH_APP_VERSION') ?: '',
));

try {
    // Initialize session once at startup
    $client->init();

    // Authenticate with a license key on the same client instance
    $user = $client->license($_ENV['EPICAUTH_LICENSE'] ?? getenv('EPICAUTH_LICENSE') ?: '');

    echo "Welcome, {$user->username}!\n";
    echo "Subscription: {$user->subscription}\n";
    echo "Expires (Unix): {$user->expires}\n";
} catch (OutdatedVersionException $e) {
    fwrite(STDERR, "Update required: {$e->getMessage()}\n");
    if ($e->downloadUrl !== null) {
        fwrite(STDERR, "Download: {$e->downloadUrl}\n");
    }
    exit(1);
} catch (SignatureException $e) {
    fwrite(STDERR, "Response verification failed: {$e->getMessage()}\n");
    exit(1);
} catch (ApiException $e) {
    fwrite(STDERR, "EpicAuth API error: {$e->getMessage()}\n");
    exit(1);
} catch (EpicAuthException $e) {
    fwrite(STDERR, "EpicAuth error: {$e->getMessage()}\n");
    exit(1);
}
```

---

## Next Steps

- Read [Session Lifecycle](session-lifecycle.md) to understand the single-instance rule, state encapsulation, and debug redaction.
- Browse the [API Reference](api-reference.md) for all 22 API v1.3 methods, readonly DTOs, and exception types.
