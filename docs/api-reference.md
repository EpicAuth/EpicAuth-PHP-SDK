# API Reference (`epicauth/sdk`)

All classes live under the `EpicAuth\` PSR-4 namespace and enforce `declare(strict_types=1)`.

---

## `EpicAuth\Options`

Validated, `readonly` configuration object passed to `new EpicAuth\Client(Options $options)`.

| Parameter | Type | Required | Default | Description |
|---|---|---|---|---|
| `name` | `string` | Yes | — | EpicAuth application name |
| `ownerId` | `string` | Yes | — | EpicAuth account Owner ID |
| `version` | `string` | Yes | — | Configured application version (e.g., `'1.0.0'`) |
| `hashToCheck` | `?string` | No | `null` | Optional SHA-256 binary integrity hash sent on `init()` |
| `baseUrl` | `string` | No | `'https://epicauth.cc/api/1.3/'` | EpicAuth API v1.3 endpoint URL |
| `tokenPath` | `?string` | No | `null` | Optional path to local token file read on `init()` |
| `publicKey` | `string` | No | `SignatureVerifier::DEFAULT_PUBLIC_KEY` | Hex-encoded Ed25519 public key |
| `timeout` | `int` | No | `15` | HTTP request timeout in seconds |
| `connectTimeout` | `int` | No | `5` | HTTP connect timeout in seconds |
| `transport` | `?TransportInterface` | No | `null` (`CurlTransport`) | Custom HTTP transport (useful for testing) |
| `clock` | `?callable` | No | `null` (`time()`) | Custom UTC timestamp provider `fn (): int` |

Throws `EpicAuth\Exceptions\InvalidConfigException` if required fields are empty or invalid.

---

## `EpicAuth\Client`

### State & Introspection Methods

| Method | Return Type | Description |
|---|---|---|
| `name()` | `string` | Configured application name |
| `ownerId()` | `string` | Configured Owner ID |
| `version()` | `string` | Configured application version |
| `baseUrl()` | `string` | Configured API endpoint URL |
| `hwid()` / `getHwid()` | `string` | Stable machine HWID from `HwidProvider::get()` |
| `isInitialized()` | `bool` | Whether `init()` succeeded and a session is active |
| `isAuthenticated()` | `bool` | Whether a user is currently authenticated |
| `checkInit()` | `true` | Returns `true` or throws `NotInitializedException` |
| `userData()` | `?UserData` | Immutable snapshot of the authenticated user, or `null` |
| `appData()` | `?AppData` | Immutable snapshot of cached app statistics, or `null` |

### Core API v1.3 Methods

| Method | Signature | Returns | Notes |
|---|---|---|---|
| `init` | `init(): self` | `self` | Establishes session; caches `AppData` if returned |
| `license` | `license(string $key, ?string $code = null, ?string $hwid = null): UserData` | `UserData` | Authenticates via license key + optional 2FA/HWID |
| `login` | `login(string $username, string $password, ?string $code = null, ?string $hwid = null): UserData` | `UserData` | Authenticates existing user + optional 2FA/HWID |
| `register` | `register(string $username, string $password, string $key, ?string $hwid = null): UserData` | `UserData` | Registers new user with license key |
| `upgrade` | `upgrade(string $username, string $key): string` | `string` | Extends existing user's subscription with a key |
| `check` | `check(): bool` | `bool` | Verifies active session with server |
| `checkBlacklist` | `checkBlacklist(?string $hwid = null): bool` | `bool` | Returns `false` if clean; throws `BlacklistedException` if blacklisted |
| `var` | `var(string $name): string` | `string` | Retrieves global dashboard variable |
| `getVar` | `getVar(string $name): string` | `string` | Retrieves user-scoped variable |
| `setVar` | `setVar(string $name, string $value): bool` | `bool` | Sets user-scoped variable |
| `ban` | `ban(): bool` | `bool` | Bans currently authenticated user |
| `file` | `file(string $fileId): string` | `string` | Downloads protected file bytes (signature-exempt) |
| `webhook` | `webhook(string $id, string $param = '', ?string $body = null, ?string $contentType = null): string` | `string` | Executes configured server webhook |
| `log` | `log(string $message): bool` | `bool` | Sends audit log message (signature-exempt) |
| `fetchOnline` | `fetchOnline(): ?int` | `?int` | Returns online user count, or `null` if omitted |
| `fetchStats` | `fetchStats(): AppData` | `AppData` | Fetches and caches application statistics |
| `chatGet` | `chatGet(string $channel): array` | `list<ChatMessage>` | Fetches chat messages for a channel |
| `chatSend` | `chatSend(string $channel, string $message): bool` | `bool` | Sends a chat message to a channel |
| `changeUsername` | `changeUsername(string $newUsername): bool` | `bool` | Updates username on server and cached `UserData` |
| `logout` | `logout(): bool` | `bool` | Terminates session and clears local state |
| `enable2fa` | `enable2fa(?string $code = null): ?TwoFactorData` | `?TwoFactorData` | Starts (null code) or confirms (with code) 2FA |
| `disable2fa` | `disable2fa(string $code): bool` | `bool` | Disables 2FA using verification code |

---

## Immutable Readonly Data Models (`EpicAuth\Types\`)

- **`UserData`**: `username` (`string`), `ip` (`string`), `hwid` (`string`), `expires` (`int`), `createDate` (`int`), `lastLogin` (`int`), `subscription` (`string`), `subscriptions` (`list<Subscription>`)
- **`Subscription`**: `subscription` (`string`), `key` (`string`), `expiry` (`string`), `timeLeft` (`int`), `level` (`string`)
- **`AppData`**: `numUsers` (`int`), `numKeys` (`int`), `appVersion` (`string`), `customerPanel` (`string`), `onlineUsers` (`int`)
- **`ChatMessage`**: `author` (`string`), `message` (`string`), `timestamp` (`int`)
- **`TwoFactorData`**: `secretCode` (`string`), `qrCode` (`string`)

---

## Exception Hierarchy (`EpicAuth\Exceptions\`)

```text
EpicAuthException (\RuntimeException)
├── InvalidConfigException
├── NotInitializedException
├── AlreadyInitializedException
├── InvalidApplicationException
├── NetworkException
├── ApiException (public readonly ?int $statusCode)
│   ├── OutdatedVersionException (public readonly ?string $downloadUrl)
│   └── BlacklistedException
└── SignatureException (public readonly ?int $clockDiff)
    ├── MissingSignatureHeadersException
    └── ClockDesyncException
```
