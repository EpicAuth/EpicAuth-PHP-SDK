# AI Assistant Integration Guide (`epicauth/sdk` PHP SDK)

This document defines strict rules for AI coding assistants (Cursor, Antigravity, GitHub Copilot, Claude, ChatGPT, etc.) integrating the `epicauth/sdk` Composer package (`github.com/EpicAuth/EpicAuth-PHP-SDK`) into a user's PHP project.

---

## 1. Mandatory Rule: Ask the User for Real Credentials First

**NEVER silently hardcode fake or placeholder credentials and present the integration as ready-to-run.**

Before generating final working integration code, you **MUST ask the user** for their EpicAuth application credentials:

1. **`name`** — Application Name (`new Options(name: ...)`)
2. **`ownerid`** (`ownerId` in `Options`) — Owner ID (`new Options(ownerId: ...)`)
3. **`version`** — Application Version (e.g., `'1.0.0'`, `new Options(version: ...)`)

*(Note: EpicAuth API v1.3 used by this PHP SDK does **not** require a `secret` field.)*

If the user has not provided real credentials yet, you may show a structural skeleton reading from `$_ENV` / `getenv(...)` accompanied by an explicit note asking them to supply their real values from **https://epicauth.cc/app**, but never present it as ready-to-run without asking first.

Direct the user to obtain these values from the EpicAuth Dashboard:

> **https://epicauth.cc/app**
> - **App Name (`name`)**: Manage Applications → Application Name
> - **Owner ID (`ownerid`)**: Account Settings → OwnerID
> - **Version (`version`)**: Your application's configured version (e.g., `1.0.0`)

### Credential Storage Best Practice

- **Prefer environment variables** (`$_ENV` / `getenv(...)`) rather than committing credentials to source control:
  - App config: `EPICAUTH_APP_NAME`, `EPICAUTH_OWNER_ID`, `EPICAUTH_APP_VERSION`
  - Auth inputs: `EPICAUTH_LICENSE` (license flows), or `EPICAUTH_USERNAME` / `EPICAUTH_PASSWORD` / `EPICAUTH_2FA_CODE` (login flows)
- Ensure `.env` is listed in `.gitignore`.

---

## 2. Mandatory Rule: Single-Instance Session Lifecycle

`EpicAuth\Client` encapsulates server-side session state (`$sessionId`, `$initialized`, `$userData`, `$appData`) privately inside the client instance.

- **Construct once, `init()` once**: Create `EpicAuth\Client` once at startup via `new Client(new Options(...))`, call `$client->init()` once, and reuse that **same** instance for every subsequent call (`license`, `login`, `register`, `var`, `getVar`, `setVar`, `file`, `check`, `logout`, etc.).
- **Never recreate `EpicAuth\Client` per operation**: Constructing a new `Client` starts an uninitialized instance with no session ID. Re-running `$client->init()` unnecessarily creates duplicate server sessions and risks rate-limiting or session invalidation.
- **Multi-app exception**: The single-instance rule means **one `EpicAuth\Client` per EpicAuth application**. Only construct separate `Client` instances if the same process intentionally connects to *different* EpicAuth applications.
- **Never pass `session_id` manually**: `$sessionId` is private and automatically attached to every session-bound request.
- **Long-running PHP processes (CLI daemons, RoadRunner, Swoole, FrankenPHP)**: Bind one initialized `EpicAuth\Client` per app in your container/bootstrap and reuse it across operations.

---

## 3. Verified PHP API Quick-Check (Avoid Common Hallucinations)

Always verify your generated PHP code against these exact namespaces, classes, and signatures:

| Concept | Correct PHP API | Common Mistake to Avoid |
|---|---|---|
| Strict types | `declare(strict_types=1);` | Omitting strict types |
| Client construction | `new Client(new Options(name: ..., ownerId: ..., version: ...))` | Passing `secret:` or `ownerid:` to `Options` |
| Initialize session | `$client->init();` | Calling `$client->init()` before every call |
| License auth | `$client->license($key, code: $code)` | Passing `sessionId:` manually |
| User login + 2FA | `$client->login(username: $u, password: $p, code: $c)` | Passing `pass:` instead of `password:` |
| Reading user data | `$client->userData()` (returns `?EpicAuth\Types\UserData`) | Trying to mutate readonly DTO properties |
| Reading app stats | `$client->appData()` (returns `?EpicAuth\Types\AppData`) | Accessing private properties directly |
| Checking init state | `$client->isInitialized()` or `$client->checkInit()` | Accessing `$client->sessionId` |
| Error handling | `catch (ApiException)`, `catch (SignatureException)`, `catch (EpicAuthException)` | Catching generic `\Throwable` or matching error strings |

---

## 4. Reference Integration Template

```php
<?php

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use EpicAuth\Client;
use EpicAuth\Exceptions\ApiException;
use EpicAuth\Exceptions\EpicAuthException;
use EpicAuth\Exceptions\SignatureException;
use EpicAuth\Options;

$client = new Client(new Options(
    name: $_ENV['EPICAUTH_APP_NAME'] ?? getenv('EPICAUTH_APP_NAME') ?: '',
    ownerId: $_ENV['EPICAUTH_OWNER_ID'] ?? getenv('EPICAUTH_OWNER_ID') ?: '',
    version: $_ENV['EPICAUTH_APP_VERSION'] ?? getenv('EPICAUTH_APP_VERSION') ?: '',
));

try {
    // 1. Initialize once at startup
    $client->init();

    // 2. Authenticate on the same instance
    $user = $client->license($_ENV['EPICAUTH_LICENSE'] ?? getenv('EPICAUTH_LICENSE') ?: '');

    echo "Logged in as {$user->username} (subscription: {$user->subscription})\n";

    // 3. Reuse the same client for subsequent calls
    $client->check();
} catch (SignatureException $e) {
    fwrite(STDERR, "Signature or clock error: {$e->getMessage()}\n");
} catch (ApiException $e) {
    fwrite(STDERR, "EpicAuth API error: {$e->getMessage()}\n");
} catch (EpicAuthException $e) {
    fwrite(STDERR, "EpicAuth SDK error: {$e->getMessage()}\n");
}
```

For full details, see [docs/getting-started.md](docs/getting-started.md), [docs/session-lifecycle.md](docs/session-lifecycle.md), and [docs/api-reference.md](docs/api-reference.md).
