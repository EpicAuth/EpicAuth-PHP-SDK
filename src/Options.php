<?php

declare(strict_types=1);

namespace EpicAuth;

use Closure;
use EpicAuth\Crypto\SignatureVerifier;
use EpicAuth\Exceptions\InvalidConfigException;
use EpicAuth\Http\TransportInterface;

/**
 * Validated configuration options for constructing an EpicAuth\Client.
 *
 * Obtain `name`, `ownerId`, and `version` from https://epicauth.cc/app.
 */
final readonly class Options
{
    public const DEFAULT_BASE_URL = 'https://epicauth.cc/api/1.3/';

    public const DEFAULT_TIMEOUT = 15;

    public const DEFAULT_CONNECT_TIMEOUT = 5;

    public string $name;
    public string $ownerId;
    public string $version;
    public ?string $hashToCheck;
    public string $baseUrl;
    public ?string $tokenPath;
    public string $publicKey;
    public int $timeout;
    public int $connectTimeout;
    public ?TransportInterface $transport;

    /** @var (Closure(): int)|null */
    public ?Closure $clock;

    /**
     * @param (callable(): int)|null $clock Optional UTC Unix timestamp provider (used in tests).
     *
     * @throws InvalidConfigException
     */
    public function __construct(
        string $name,
        string $ownerId,
        string $version,
        ?string $hashToCheck = null,
        string $baseUrl = self::DEFAULT_BASE_URL,
        ?string $tokenPath = null,
        string $publicKey = SignatureVerifier::DEFAULT_PUBLIC_KEY,
        int $timeout = self::DEFAULT_TIMEOUT,
        int $connectTimeout = self::DEFAULT_CONNECT_TIMEOUT,
        ?TransportInterface $transport = null,
        ?callable $clock = null,
    ) {
        $trimmedName = trim($name);
        if ($trimmedName === '') {
            throw new InvalidConfigException('EpicAuth configuration error: "name" is required.');
        }

        $trimmedOwnerId = trim($ownerId);
        if ($trimmedOwnerId === '') {
            throw new InvalidConfigException('EpicAuth configuration error: "ownerId" is required.');
        }

        $trimmedVersion = trim($version);
        if ($trimmedVersion === '') {
            throw new InvalidConfigException('EpicAuth configuration error: "version" is required.');
        }

        $trimmedBaseUrl = trim($baseUrl);
        if ($trimmedBaseUrl === '') {
            $trimmedBaseUrl = self::DEFAULT_BASE_URL;
        }
        $parsedUrl = parse_url($trimmedBaseUrl);
        $scheme = is_array($parsedUrl) ? strtolower((string) ($parsedUrl['scheme'] ?? '')) : '';
        $host = is_array($parsedUrl) ? (string) ($parsedUrl['host'] ?? '') : '';
        if (!in_array($scheme, ['http', 'https'], true) || $host === '') {
            throw new InvalidConfigException(sprintf('EpicAuth configuration error: invalid baseUrl "%s".', $baseUrl));
        }

        $trimmedPublicKey = trim($publicKey);
        if ($trimmedPublicKey === '') {
            $trimmedPublicKey = SignatureVerifier::DEFAULT_PUBLIC_KEY;
        }

        if ($timeout <= 0) {
            throw new InvalidConfigException('EpicAuth configuration error: "timeout" must be a positive integer.');
        }

        if ($connectTimeout <= 0) {
            throw new InvalidConfigException('EpicAuth configuration error: "connectTimeout" must be a positive integer.');
        }

        $this->name = $trimmedName;
        $this->ownerId = $trimmedOwnerId;
        $this->version = $trimmedVersion;
        $this->hashToCheck = $hashToCheck !== null && trim($hashToCheck) !== '' ? trim($hashToCheck) : null;
        $this->baseUrl = $trimmedBaseUrl;
        $this->tokenPath = $tokenPath !== null && trim($tokenPath) !== '' ? trim($tokenPath) : null;
        $this->publicKey = $trimmedPublicKey;
        $this->timeout = $timeout;
        $this->connectTimeout = $connectTimeout;
        $this->transport = $transport;
        $this->clock = $clock !== null ? Closure::fromCallable($clock) : null;
    }

    /**
     * Redacts sensitive configuration fields in var_dump() and debug output.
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
            'hashToCheck' => $this->hashToCheck !== null ? '[REDACTED]' : null,
            'tokenPath' => $this->tokenPath !== null ? '[REDACTED]' : null,
            'timeout' => $this->timeout,
            'connectTimeout' => $this->connectTimeout,
        ];
    }
}
