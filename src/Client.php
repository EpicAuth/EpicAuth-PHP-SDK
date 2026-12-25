<?php

declare(strict_types=1);

namespace EpicAuth;

use Closure;
use EpicAuth\Crypto\SignatureVerifier;
use EpicAuth\Device\HwidProvider;
use EpicAuth\Exceptions\AlreadyInitializedException;
use EpicAuth\Exceptions\ApiException;
use EpicAuth\Exceptions\BlacklistedException;
use EpicAuth\Exceptions\InvalidApplicationException;
use EpicAuth\Exceptions\InvalidConfigException;
use EpicAuth\Exceptions\NetworkException;
use EpicAuth\Exceptions\NotInitializedException;
use EpicAuth\Exceptions\OutdatedVersionException;
use EpicAuth\Http\CurlTransport;
use EpicAuth\Http\TransportInterface;
use EpicAuth\Types\AppData;
use EpicAuth\Types\ChatMessage;
use EpicAuth\Types\FlexParser;
use EpicAuth\Types\Subscription;
use EpicAuth\Types\TwoFactorData;
use EpicAuth\Types\UserData;
use JsonException;

/**
 * Stateful client for the EpicAuth API v1.3.
 *
 * Create one Client per EpicAuth application, call init() once at startup,
 * and reuse that same instance for all subsequent calls. Internal session state
 * (including the server-issued session ID) is encapsulated privately and never
 * passed manually by callers.
 */
final class Client
{
    private readonly string $name;
    private readonly string $ownerId;
    private readonly string $version;
    private readonly ?string $hashToCheck;
    private readonly string $baseUrl;
    private readonly ?string $tokenPath;
    private readonly string $publicKey;
    private readonly int $timeout;
    private readonly int $connectTimeout;
    private readonly TransportInterface $transport;

    /** @var (Closure(): int)|null */
    private readonly ?Closure $clock;

    private ?string $sessionId = null;
    private bool $initialized = false;
    private ?UserData $userData = null;
    private ?AppData $appData = null;

    public function __construct(Options $options)
    {
        $this->name = $options->name;
        $this->ownerId = $options->ownerId;
        $this->version = $options->version;
        $this->hashToCheck = $options->hashToCheck;
        $this->baseUrl = $options->baseUrl;
        $this->tokenPath = $options->tokenPath;
        $this->publicKey = $options->publicKey;
        $this->timeout = $options->timeout;
        $this->connectTimeout = $options->connectTimeout;
        $this->transport = $options->transport ?? new CurlTransport();
        $this->clock = $options->clock;
    }

    /**
     * Redacts sensitive internal state so var_dump() and logs never leak session IDs or tokens.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'name' => $this->name,
            'ownerId' => $this->ownerId,
            'version' => $this->version,
            'baseUrl' => $this->baseUrl,
            'initialized' => $this->isInitialized(),
            'authenticated' => $this->isAuthenticated(),
            'sessionId' => $this->sessionId !== null ? '[REDACTED]' : null,
        ];
    }

    public function __toString(): string
    {
        return sprintf(
            'EpicAuth\\Client(name=%s, ownerId=%s, version=%s, baseUrl=%s, initialized=%s, authenticated=%s)',
            $this->name,
            $this->ownerId,
            $this->version,
            $this->baseUrl,
            $this->isInitialized() ? 'true' : 'false',
            $this->isAuthenticated() ? 'true' : 'false',
        );
    }

    public function name(): string
    {
        return $this->name;
    }

    public function ownerId(): string
    {
        return $this->ownerId;
    }

    public function version(): string
    {
        return $this->version;
    }

    public function baseUrl(): string
    {
        return $this->baseUrl;
    }

    /**
     * Returns the hardware identifier (HWID) for the current machine.
     */
    public function hwid(): string
    {
        return HwidProvider::get();
    }

    /**
     * Alias for hwid().
     */
    public function getHwid(): string
    {
        return $this->hwid();
    }

    /**
     * Reports whether init() has succeeded and an active session is held.
     */
    public function isInitialized(): bool
    {
        return $this->initialized && $this->sessionId !== null && $this->sessionId !== '';
    }

    /**
     * Reports whether a user is currently authenticated on this client.
     */
    public function isAuthenticated(): bool
    {
        return $this->userData !== null;
    }

    /**
     * Verifies that the client has an active initialized session.
     *
     * @throws NotInitializedException
     */
    public function checkInit(): true
    {
        if (!$this->isInitialized()) {
            throw new NotInitializedException();
        }

        return true;
    }

    /**
     * Returns an immutable snapshot of the authenticated user's metadata, or null.
     */
    public function userData(): ?UserData
    {
        return $this->userData;
    }

    /**
     * Returns an immutable snapshot of cached application statistics, or null.
     */
    public function appData(): ?AppData
    {
        return $this->appData;
    }

    /**
     * Establishes the EpicAuth session for this client.
     *
     * Must be called once before invoking any session-bound methods.
     *
     * @throws AlreadyInitializedException
     * @throws OutdatedVersionException
     * @throws InvalidApplicationException
     * @throws InvalidConfigException
     * @throws ApiException
     */
    public function init(): self
    {
        if ($this->isInitialized()) {
            throw new AlreadyInitializedException();
        }

        $params = [
            'type' => 'init',
            'ownerid' => $this->ownerId,
            'version' => $this->version,
            'name' => $this->name,
        ];

        if ($this->hashToCheck !== null) {
            $params['hash'] = $this->hashToCheck;
        }

        if ($this->tokenPath !== null) {
            $token = $this->readTokenFile($this->tokenPath);
            $params['token'] = $token;
            $params['thash'] = SignatureVerifier::sha256Hex($token);
        }

        $resp = $this->performRequest('init', $params);

        $message = FlexParser::toString($resp['message'] ?? null);
        if ($message === 'invalidver') {
            $download = FlexParser::toString($resp['download'] ?? null);
            throw new OutdatedVersionException($download !== '' ? $download : null);
        }

        if (!$this->isResponseSuccess($resp)) {
            throw new ApiException($message !== '' ? $message : 'init failed');
        }

        $sessionId = $this->extractSessionId($resp);
        if ($sessionId === '') {
            throw new ApiException('Server response missing sessionid.');
        }

        $rawApp = $this->extractAppInfo($resp);
        $this->sessionId = $sessionId;
        $this->initialized = true;
        if ($rawApp !== null) {
            $this->appData = $this->buildAppData($rawApp);
        }

        return $this;
    }

    /**
     * Authenticates the current machine using a license key on the active session.
     */
    public function license(string $key, ?string $code = null, ?string $hwid = null): UserData
    {
        $extra = [
            'key' => $key,
            'hwid' => $this->resolveHwid($hwid),
        ];
        if ($code !== null && $code !== '') {
            $extra['code'] = $code;
        }

        $resp = $this->sessionRequest('license', $extra);
        if (!$this->isResponseSuccess($resp)) {
            throw new ApiException($this->errorMessage($resp, 'license verification failed'));
        }

        return $this->loadUserData($resp['info'] ?? null);
    }

    /**
     * Authenticates an existing user with username and password on the active session.
     */
    public function login(string $username, string $password, ?string $code = null, ?string $hwid = null): UserData
    {
        $extra = [
            'username' => $username,
            'pass' => $password,
            'hwid' => $this->resolveHwid($hwid),
        ];
        if ($code !== null && $code !== '') {
            $extra['code'] = $code;
        }

        $resp = $this->sessionRequest('login', $extra);
        if (!$this->isResponseSuccess($resp)) {
            throw new ApiException($this->errorMessage($resp, 'login failed'));
        }

        return $this->loadUserData($resp['info'] ?? null);
    }

    /**
     * Creates a new user account with a license key on the active session.
     */
    public function register(string $username, string $password, string $key, ?string $hwid = null): UserData
    {
        $extra = [
            'username' => $username,
            'pass' => $password,
            'key' => $key,
            'hwid' => $this->resolveHwid($hwid),
        ];

        $resp = $this->sessionRequest('register', $extra);
        if (!$this->isResponseSuccess($resp)) {
            throw new ApiException($this->errorMessage($resp, 'registration failed'));
        }

        return $this->loadUserData($resp['info'] ?? null);
    }

    /**
     * Applies an unused license key to extend an existing user's subscription.
     */
    public function upgrade(string $username, string $key): string
    {
        $resp = $this->sessionRequest('upgrade', [
            'username' => $username,
            'key' => $key,
        ]);

        if (!$this->isResponseSuccess($resp)) {
            throw new ApiException($this->errorMessage($resp, 'upgrade failed'));
        }

        $msg = FlexParser::toString($resp['message'] ?? null);
        return $msg !== '' ? $msg : 'Restart the application to apply the changes.';
    }

    /**
     * Verifies that the current session is still active on the EpicAuth server.
     */
    public function check(): bool
    {
        $resp = $this->sessionRequest('check');
        if (!$this->isResponseSuccess($resp)) {
            throw new ApiException($this->errorMessage($resp, 'check failed'));
        }

        return true;
    }

    /**
     * Checks whether the current machine's HWID or IP is blacklisted.
     *
     * Returns false when clean; throws BlacklistedException when blacklisted.
     *
     * @throws BlacklistedException
     */
    public function checkBlacklist(?string $hwid = null): bool
    {
        $resp = $this->sessionRequest('checkblacklist', [
            'hwid' => $this->resolveHwid($hwid),
        ]);

        // In EpicAuth backend:
        // - Blacklisted: success = true, message = "Client is blacklisted"
        // - Clean:       success = false, message = "Client is not blacklisted"
        if ($this->isResponseSuccess($resp)) {
            throw new BlacklistedException($this->errorMessage($resp, 'Client is blacklisted'));
        }

        return false;
    }

    /**
     * Retrieves a global server-side variable defined in the EpicAuth dashboard.
     */
    public function var(string $name): string
    {
        $resp = $this->sessionRequest('var', ['varid' => $name]);
        if (!$this->isResponseSuccess($resp)) {
            throw new ApiException($this->errorMessage($resp, 'var error'));
        }

        return FlexParser::toString($resp['message'] ?? null);
    }

    /**
     * Retrieves a user-scoped variable for the authenticated user.
     */
    public function getVar(string $name): string
    {
        $resp = $this->sessionRequest('getvar', ['var' => $name]);
        if (!$this->isResponseSuccess($resp)) {
            throw new ApiException($this->errorMessage($resp, 'getvar error'));
        }

        return FlexParser::toString($resp['response'] ?? null);
    }

    /**
     * Creates or updates a user-scoped variable for the authenticated user.
     */
    public function setVar(string $name, string $value): bool
    {
        $resp = $this->sessionRequest('setvar', [
            'varid' => $name,
            'data' => $value,
        ]);

        if (!$this->isResponseSuccess($resp)) {
            throw new ApiException($this->errorMessage($resp, 'setvar error'));
        }

        return true;
    }

    /**
     * Bans the currently authenticated user on the active session.
     */
    public function ban(): bool
    {
        $resp = $this->sessionRequest('ban');
        if (!$this->isResponseSuccess($resp)) {
            throw new ApiException($this->errorMessage($resp, 'ban error'));
        }

        return true;
    }

    /**
     * Downloads a protected binary file by ID from EpicAuth storage.
     */
    public function file(string $fileId): string
    {
        $resp = $this->sessionRequest('file', ['fileid' => $fileId]);
        if (!$this->isResponseSuccess($resp)) {
            throw new ApiException($this->errorMessage($resp, 'file error'));
        }

        return FlexParser::toString($resp['contents'] ?? null);
    }

    /**
     * Executes a server-configured webhook on the active session.
     */
    public function webhook(
        string $id,
        string $param = '',
        ?string $body = null,
        ?string $contentType = null,
    ): string {
        $extra = [
            'webid' => $id,
            'params' => $param,
        ];
        if ($body !== null && $body !== '') {
            $extra['body'] = $body;
        }
        if ($contentType !== null && $contentType !== '') {
            $extra['conttype'] = $contentType;
        }

        $resp = $this->sessionRequest('webhook', $extra);
        if (!$this->isResponseSuccess($resp)) {
            throw new ApiException($this->errorMessage($resp, 'webhook error'));
        }

        $responseVal = FlexParser::toString($resp['response'] ?? null);
        if ($responseVal !== '') {
            return $responseVal;
        }

        return FlexParser::toString($resp['message'] ?? null);
    }

    /**
     * Sends an audit log message to EpicAuth (or its configured webhook).
     */
    public function log(string $message): bool
    {
        $this->sessionRequest('log', [
            'message' => $message,
            'pcuser' => HwidProvider::currentUsername(),
        ]);

        return true;
    }

    /**
     * Fetches the current number of online users, if reported by the server.
     *
     * Returns null if the server did not include a valid online count.
     */
    public function fetchOnline(): ?int
    {
        $resp = $this->sessionRequest('fetchOnline');
        if (!$this->isResponseSuccess($resp) || !array_key_exists('users', $resp)) {
            return null;
        }

        $users = $resp['users'];
        if (is_int($users)) {
            return $users >= 0 ? $users : null;
        }

        if (is_string($users)) {
            $trimmed = trim($users);
            if (preg_match('/^\d+$/', $trimmed) === 1) {
                return (int) $trimmed;
            }
            return null;
        }

        if (is_array($users)) {
            return count($users);
        }

        return null;
    }

    /**
     * Retrieves and caches aggregate application statistics.
     */
    public function fetchStats(): AppData
    {
        $resp = $this->sessionRequest('fetchStats');
        $rawApp = $this->extractAppInfo($resp);

        if ($this->isResponseSuccess($resp) && $rawApp !== null) {
            $this->appData = $this->buildAppData($rawApp);
            return $this->appData;
        }

        throw new ApiException($this->errorMessage($resp, 'failed to fetch stats'));
    }

    /**
     * Retrieves chat messages from the specified channel.
     *
     * @return list<ChatMessage>
     */
    public function chatGet(string $channel): array
    {
        $resp = $this->sessionRequest('chatget', ['channel' => $channel]);
        if (!$this->isResponseSuccess($resp)) {
            throw new ApiException($this->errorMessage($resp, 'chatget failed'));
        }

        $rawMessages = $resp['messages'] ?? null;
        if (!is_array($rawMessages)) {
            return [];
        }

        $messages = [];
        foreach ($rawMessages as $item) {
            if (!is_array($item)) {
                continue;
            }
            $messages[] = new ChatMessage(
                author: FlexParser::toString($item['author'] ?? null),
                message: FlexParser::toString($item['message'] ?? null),
                timestamp: FlexParser::toInt($item['timestamp'] ?? null),
            );
        }

        return $messages;
    }

    /**
     * Sends a message to the specified chat channel.
     */
    public function chatSend(string $channel, string $message): bool
    {
        $resp = $this->sessionRequest('chatsend', [
            'channel' => $channel,
            'message' => $message,
        ]);

        return $this->isResponseSuccess($resp);
    }

    /**
     * Changes the authenticated user's username on the server and in cached UserData.
     */
    public function changeUsername(string $newUsername): bool
    {
        $resp = $this->sessionRequest('changeUsername', [
            'newUsername' => $newUsername,
        ]);

        $ok = $this->isResponseSuccess($resp);
        if ($ok && $this->userData !== null) {
            $this->userData = $this->userData->withUsername($newUsername);
        }

        return $ok;
    }

    /**
     * Terminates the active session on the server and clears local session state.
     *
     * After logout() completes, the client becomes uninitialized until init() is called again.
     */
    public function logout(): bool
    {
        try {
            $resp = $this->sessionRequest('logout');
        } finally {
            $this->sessionId = null;
            $this->userData = null;
            $this->initialized = false;
        }

        if (!$this->isResponseSuccess($resp)) {
            throw new ApiException($this->errorMessage($resp, 'logout failed'));
        }

        return true;
    }

    /**
     * Initiates (when $code is null/empty) or confirms (when $code is provided) 2FA.
     */
    public function enable2fa(?string $code = null): ?TwoFactorData
    {
        $extra = [];
        if ($code !== null && $code !== '') {
            $extra['code'] = $code;
        }

        $resp = $this->sessionRequest('2faenable', $extra);
        if (!$this->isResponseSuccess($resp)) {
            throw new ApiException($this->errorMessage($resp, '2faenable failed'));
        }

        $rawTf = $resp['2fa'] ?? $resp['twoFactor'] ?? null;
        if (!is_array($rawTf)) {
            return null;
        }

        return new TwoFactorData(
            secretCode: FlexParser::toString($rawTf['secret_code'] ?? null),
            qrCode: FlexParser::toString($rawTf['QRCode'] ?? null),
        );
    }

    /**
     * Deactivates 2FA using a valid verification code.
     */
    public function disable2fa(string $code): bool
    {
        $resp = $this->sessionRequest('2fadisable', ['code' => $code]);
        if (!$this->isResponseSuccess($resp)) {
            throw new ApiException($this->errorMessage($resp, '2fadisable failed'));
        }

        return true;
    }

    /**
     * @throws NotInitializedException
     */
    private function activeSessionId(): string
    {
        if (!$this->isInitialized() || $this->sessionId === null) {
            throw new NotInitializedException();
        }

        return $this->sessionId;
    }

    /**
     * @param array<string, string> $extra
     * @return array<string, mixed>
     */
    private function sessionRequest(string $requestType, array $extra = []): array
    {
        $params = [
            'type' => $requestType,
            'name' => $this->name,
            'ownerid' => $this->ownerId,
            'sessionid' => $this->activeSessionId(),
        ];

        foreach ($extra as $key => $value) {
            $params[$key] = $value;
        }

        return $this->performRequest($requestType, $params);
    }

    /**
     * @param array<string, string> $params
     * @return array<string, mixed>
     */
    private function performRequest(string $requestType, array $params): array
    {
        $encodedBody = http_build_query($params, '', '&');
        $response = $this->transport->postForm(
            $this->baseUrl,
            $encodedBody,
            $this->timeout,
            $this->connectTimeout,
        );

        if ($response->body === 'EpicAuth_Invalid') {
            throw new InvalidApplicationException();
        }

        if ($response->statusCode < 200 || $response->statusCode >= 300) {
            throw new ApiException(
                sprintf('HTTP %d', $response->statusCode),
                statusCode: $response->statusCode,
            );
        }

        try {
            $parsed = json_decode($response->body, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new NetworkException('Failed to decode response JSON: ' . $e->getMessage(), 0, $e);
        }

        if (!is_array($parsed)) {
            throw new NetworkException('Unexpected JSON response root type.');
        }

        SignatureVerifier::verifyResponse(
            requestType: $requestType,
            headers: $response->headers,
            rawBody: $response->body,
            publicKeyHex: $this->publicKey,
            clock: $this->clock,
        );

        /** @var array<string, mixed> $parsed */
        return $parsed;
    }

    private function loadUserData(mixed $info): UserData
    {
        if (!is_array($info) || !isset($info['subscriptions']) || !is_array($info['subscriptions']) || $info['subscriptions'] === []) {
            throw new ApiException('Missing or invalid user subscriptions in server response.');
        }

        $subscriptions = [];
        foreach ($info['subscriptions'] as $rawSub) {
            if (!is_array($rawSub)) {
                continue;
            }
            $subscriptions[] = new Subscription(
                subscription: FlexParser::toString($rawSub['subscription'] ?? null),
                key: FlexParser::toString($rawSub['key'] ?? null),
                expiry: FlexParser::toString($rawSub['expiry'] ?? null),
                timeLeft: FlexParser::toInt($rawSub['timeleft'] ?? null),
                level: FlexParser::toString($rawSub['level'] ?? null),
            );
        }

        if ($subscriptions === []) {
            throw new ApiException('Missing or invalid user subscriptions in server response.');
        }

        $first = $subscriptions[0];
        $hwidVal = array_key_exists('hwid', $info) && $info['hwid'] !== null
            ? FlexParser::toString($info['hwid'])
            : 'N/A';

        $snapshot = new UserData(
            username: FlexParser::toString($info['username'] ?? null),
            ip: FlexParser::toString($info['ip'] ?? null),
            hwid: $hwidVal,
            expires: FlexParser::toInt($first->expiry),
            createDate: FlexParser::toInt($info['createdate'] ?? null),
            lastLogin: FlexParser::toInt($info['lastlogin'] ?? null),
            subscription: $first->subscription,
            subscriptions: $subscriptions,
        );

        $this->userData = $snapshot;

        return $snapshot;
    }

    /**
     * @param array<string, mixed> $rawApp
     */
    private function buildAppData(array $rawApp): AppData
    {
        return new AppData(
            numUsers: FlexParser::toNonNegativeInt($rawApp['numUsers'] ?? null),
            numKeys: FlexParser::toNonNegativeInt($rawApp['numKeys'] ?? null),
            appVersion: FlexParser::toString($rawApp['version'] ?? null),
            customerPanel: FlexParser::toString($rawApp['customerPanelLink'] ?? null),
            onlineUsers: FlexParser::toNonNegativeInt($rawApp['numOnlineUsers'] ?? null),
        );
    }

    private function readTokenFile(string $path): string
    {
        if (!is_readable($path)) {
            throw new InvalidConfigException(sprintf('Failed to read tokenPath "%s".', $path));
        }

        $contents = @file_get_contents($path);
        if (!is_string($contents)) {
            throw new InvalidConfigException(sprintf('Failed to read tokenPath "%s".', $path));
        }

        return trim($contents);
    }

    private function resolveHwid(?string $customHwid): string
    {
        return $customHwid !== null && $customHwid !== '' ? $customHwid : $this->hwid();
    }

    /**
     * @param array<string, mixed> $resp
     */
    private function isResponseSuccess(array $resp): bool
    {
        if (array_key_exists('success', $resp)) {
            return $resp['success'] === true;
        }
        // Handle occasional legacy server typo ("sucess").
        if (array_key_exists('sucess', $resp)) {
            return $resp['sucess'] === true;
        }

        return false;
    }

    /**
     * @param array<string, mixed> $resp
     */
    private function extractSessionId(array $resp): string
    {
        $sid = FlexParser::toString($resp['sessionid'] ?? null);
        if ($sid === '') {
            $sid = FlexParser::toString($resp['sessionId'] ?? null);
        }

        return trim($sid);
    }

    /**
     * @param array<string, mixed> $resp
     * @return array<string, mixed>|null
     */
    private function extractAppInfo(array $resp): ?array
    {
        $info = $resp['appinfo'] ?? $resp['appInfo'] ?? null;
        return is_array($info) ? $info : null;
    }

    /**
     * @param array<string, mixed> $resp
     */
    private function errorMessage(array $resp, string $fallback): string
    {
        $msg = FlexParser::toString($resp['message'] ?? null);
        return $msg !== '' ? $msg : $fallback;
    }
}
