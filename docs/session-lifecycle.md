# Session Lifecycle & Safety Guarantees

`EpicAuth\Client` is designed around a **single-instance session lifecycle** that eliminates manual session ID plumbing, prevents accidental session leaks, and guarantees immutable snapshots of user and application state.

---

## 1. One `Client` Instance Per EpicAuth Application

Create `EpicAuth\Client` **once** at startup, call `$client->init()` **once**, and reuse that same instance for every subsequent API call:

```php
$client = new Client(new Options(
    name: $_ENV['EPICAUTH_APP_NAME'] ?? getenv('EPICAUTH_APP_NAME') ?: '',
    ownerId: $_ENV['EPICAUTH_OWNER_ID'] ?? getenv('EPICAUTH_OWNER_ID') ?: '',
    version: $_ENV['EPICAUTH_APP_VERSION'] ?? getenv('EPICAUTH_APP_VERSION') ?: '',
));

$client->init();
$client->license($licenseKey);
$client->var('announcement');
$client->check();
$client->logout();
```

### Why This Matters

- Calling `init()` on an already-initialized client throws `EpicAuth\Exceptions\AlreadyInitializedException`.
- Calling any session-bound method (`license`, `login`, `var`, `check`, etc.) before `init()` throws `EpicAuth\Exceptions\NotInitializedException`.
- Recreating a new `Client` per operation discards the active session and triggers unnecessary `init` calls, risking rate limits or session invalidation.
- Only create multiple `Client` instances when your process intentionally connects to **different** EpicAuth applications.

---

## 2. Encapsulated Private Session State

The server-issued `$sessionId`, `$initialized` flag, `$userData`, and `$appData` are `private` properties on `EpicAuth\Client`:

- Callers never read or pass `session_id` manually.
- Every session-bound request automatically attaches `sessionid`, `name`, and `ownerid`.
- Calling `$client->logout()` always clears `$sessionId`, `$userData`, and `$initialized` inside a `finally` block — even if the server returns an error or the network fails — leaving the client cleanly uninitialized until `init()` is called again.

---

## 3. Redacted Debug Output (`__debugInfo()` & `__toString()`)

Passing a `Client` or `Options` object to `var_dump()`, `print_r()`, or structured logs will never expose the private `$sessionId`, `$tokenPath`, or `$hashToCheck`:

```php
var_dump($client);
// array(7) {
//   ["name"]=> string(...)
//   ["ownerId"]=> string(...)
//   ["version"]=> string(...)
//   ["baseUrl"]=> string(28) "https://epicauth.cc/api/1.3/"
//   ["initialized"]=> bool(true)
//   ["authenticated"]=> bool(true)
//   ["sessionId"]=> string(10) "[REDACTED]"
// }
```

---

## 4. Immutable Readonly DTO Snapshots

All state getters return `final readonly` value objects:

- `$client->userData(): ?EpicAuth\Types\UserData`
- `$client->appData(): ?EpicAuth\Types\AppData`

Because `UserData`, `Subscription`, `AppData`, `ChatMessage`, and `TwoFactorData` are PHP 8.2 `readonly` classes, external code cannot mutate cached SDK state. When `changeUsername()` succeeds, the client replaces its cached `UserData` with a new immutable snapshot.

---

## 5. Ed25519 Signature & Anti-Replay Verification

Every non-exempt API v1.3 response is verified automatically before returning data to your application:

1. Confirms both `x-signature-ed25519` and `x-signature-timestamp` headers are present (`MissingSignatureHeadersException`).
2. Checks that `abs(serverTimestamp - localUtcTimestamp) <= 25` seconds (`ClockDesyncException`).
3. Verifies the detached Ed25519 signature over `timestamp . rawBody` using `ext-sodium` (`SignatureException`).

Exempt endpoints (matching the EpicAuth API v1.3 spec): `file`, `log`, `2faenable`, `2fadisable`.
