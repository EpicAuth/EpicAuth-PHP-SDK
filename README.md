# EpicAuth PHP SDK

[![Latest Version on Packagist](https://img.shields.io/packagist/v/epicauth/sdk.svg)](https://packagist.org/packages/epicauth/sdk)
[![CI](https://github.com/EpicAuth/EpicAuth-PHP-SDK/actions/workflows/ci.yml/badge.svg)](https://github.com/EpicAuth/EpicAuth-PHP-SDK/actions/workflows/ci.yml)
[![PHP Version](https://img.shields.io/packagist/php-v/epicauth/sdk.svg)](https://packagist.org/packages/epicauth/sdk)
[![License: Elastic 2.0](https://img.shields.io/badge/License-Elastic%202.0-blue.svg)](LICENSE)

Official, idiomatic, **zero-dependency** PHP SDK for [EpicAuth](https://epicauth.cc) — licensing, user authentication, hardware ID (HWID) locking, remote variables, protected files, webhooks, and Ed25519-verified sessions.

---

## Features

- **Zero Third-Party Runtime Dependencies**: Built purely on PHP 8.2+ with standard extensions (`ext-json`, `ext-curl`, `ext-sodium`) so Composer resolution stays fast.
- **Strict Typing & Readonly DTOs**: Every file uses `declare(strict_types=1)` and returns immutable `readonly` snapshots (`UserData`, `AppData`, `Subscription`, `ChatMessage`, `TwoFactorData`).
- **Encapsulated Single-Instance Lifecycle**: Internal session state (`$sessionId`, `$initialized`, `$userData`, `$appData`) is private inside `EpicAuth\Client` — never passed manually across calls.
- **Safe Debug Output**: `__debugInfo()` and `__toString()` redact session IDs and sensitive options so `var_dump()` and logs never leak secrets.
- **Ed25519 Tamper & Anti-Replay Protection**: Verifies `x-signature-ed25519` and `x-signature-timestamp` (25-second anti-replay window) on every non-exempt API v1.3 response using PHP's built-in `ext-sodium`.
- **Typed Exception Hierarchy**: Clean subclasses of `EpicAuth\Exceptions\EpicAuthException` (`InvalidConfigException`, `NotInitializedException`, `AlreadyInitializedException`, `InvalidApplicationException`, `OutdatedVersionException`, `BlacklistedException`, `ApiException`, `SignatureException`, `ClockDesyncException`, `MissingSignatureHeadersException`, `NetworkException`).
- **Cross-Platform HWID Fingerprinting**: Windows Registry `MachineGuid` (with SID fallback), Linux `/etc/machine-id`, macOS `IOPlatformSerialNumber`, and deterministic SHA-256 fallback.

---

## Installation

Install via Composer:

```bash
composer require epicauth/sdk
```

Requires **PHP >= 8.2** with `ext-json`, `ext-curl`, and `ext-sodium` enabled.

---

## Quick Start

Retrieve your **App Name (`name`)**, **Owner ID (`ownerid`)**, and **Version (`version`)** from the EpicAuth Dashboard at **[https://epicauth.cc/app](https://epicauth.cc/app)**.

> **Documentation & AI Guides:**
> - [Getting Started](docs/getting-started.md) · [Session Lifecycle](docs/session-lifecycle.md) · [API Reference](docs/api-reference.md)
> - AI coding assistants: see [llms.txt](llms.txt) and [AGENTS.md](AGENTS.md)

### 1. License Authentication

```php
<?php

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use EpicAuth\Client;
use EpicAuth\Options;

$client = new Client(new Options(
    name: $_ENV['EPICAUTH_APP_NAME'] ?? getenv('EPICAUTH_APP_NAME') ?: '',
    ownerId: $_ENV['EPICAUTH_OWNER_ID'] ?? getenv('EPICAUTH_OWNER_ID') ?: '',
    version: $_ENV['EPICAUTH_APP_VERSION'] ?? getenv('EPICAUTH_APP_VERSION') ?: '',
));

// 1. Initialize session once at startup
$client->init();

// 2. Authenticate with a license key on the same instance
$client->license($_ENV['EPICAUTH_LICENSE'] ?? getenv('EPICAUTH_LICENSE') ?: '');

$user = $client->userData();
if ($user !== null) {
    echo "Authenticated as: {$user->username}\n";
    echo "Subscription: {$user->subscription}\n";
    echo "HWID: {$user->hwid}\n";
    echo "Expires: {$user->expires}\n";
}
```

### 2. Username & Password Login (with Optional 2FA)

```php
$client->login(
    username: $_ENV['EPICAUTH_USERNAME'] ?? getenv('EPICAUTH_USERNAME') ?: '',
    password: $_ENV['EPICAUTH_PASSWORD'] ?? getenv('EPICAUTH_PASSWORD') ?: '',
    code: $_ENV['EPICAUTH_2FA_CODE'] ?? (getenv('EPICAUTH_2FA_CODE') ?: null),
);
```

### 3. Variables, Files & Session Checks

```php
// Global dashboard variable
$configVal = $client->var('server_config');

// User-scoped variables
$client->setVar('theme', 'dark');
$theme = $client->getVar('theme');

// Protected binary file
$bytes = $client->file('protected_asset_id');

// Validate active session
$client->check();

// End session cleanly
$client->logout();
```

---

## Examples

Runnable CLI examples are included under [`examples/`](examples/):

- [`examples/console_auth.php`](examples/console_auth.php) — Interactive CLI prompt to authenticate with either a license key or username/password
- [`examples/license_auth.php`](examples/license_auth.php) — License key authentication flow
- [`examples/login_user.php`](examples/login_user.php) — Username/password login with optional 2FA and app stats

Run any example from the repository root:

```bash
export EPICAUTH_APP_NAME="YourAppName"
export EPICAUTH_OWNER_ID="YourOwnerId"
export EPICAUTH_APP_VERSION="1.0.0"

php examples/console_auth.php
```

---

## Publishing to Packagist

Packagist automatically indexes releases from GitHub tags — no manual `composer publish` step is required:

1. Submit `https://github.com/EpicAuth/EpicAuth-PHP-SDK` once on [Packagist](https://packagist.org/packages/submit).
2. Enable the **GitHub Packagist auto-update webhook** (via Packagist's GitHub integration or repository webhooks) so Packagist updates immediately on every tag push.
3. Bump `EpicAuth\Version::CURRENT` in [`src/Version.php`](src/Version.php).
4. Tag and push:

```bash
git tag v0.1.0
git push origin v0.1.0
```

[`.github/workflows/release.yml`](.github/workflows/release.yml) verifies the tag version, runs Composer validation and PHPUnit, and publishes the GitHub Release automatically.

---

## License

This project is licensed under the [Elastic License 2.0](LICENSE).
