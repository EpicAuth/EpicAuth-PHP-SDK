<?php

declare(strict_types=1);

namespace EpicAuth\Crypto;

use EpicAuth\Exceptions\ClockDesyncException;
use EpicAuth\Exceptions\MissingSignatureHeadersException;
use EpicAuth\Exceptions\SignatureException;

/**
 * Ed25519 response signature and anti-replay timestamp verifier.
 *
 * Uses PHP's built-in libsodium extension (ext-sodium).
 */
final class SignatureVerifier
{
    public const DEFAULT_PUBLIC_KEY = '95b38710f40927b16528a073b87d942e03bd4578d49963a19ebae177945f89ac';

    public const MAX_CLOCK_DRIFT_SECONDS = 25;

    /** @var list<string> */
    private const SIGNATURE_EXEMPT_TYPES = [
        'file',
        'log',
        '2faenable',
        '2fadisable',
    ];

    public static function isExempt(string $requestType): bool
    {
        return in_array($requestType, self::SIGNATURE_EXEMPT_TYPES, true);
    }

    public static function sha256Hex(string $data): string
    {
        return hash('sha256', $data);
    }

    /**
     * Verifies Ed25519 signature headers and anti-replay timestamp window on an API response.
     *
     * @param array<string, string> $headers Case-insensitive HTTP response headers.
     * @param (callable(): int)|null $clock Optional UTC Unix timestamp provider for testing.
     *
     * @throws MissingSignatureHeadersException
     * @throws ClockDesyncException
     * @throws SignatureException
     */
    public static function verifyResponse(
        string $requestType,
        array $headers,
        string $rawBody,
        string $publicKeyHex = self::DEFAULT_PUBLIC_KEY,
        ?callable $clock = null,
    ): void {
        if (self::isExempt($requestType)) {
            return;
        }

        $normalized = [];
        foreach ($headers as $name => $value) {
            $normalized[strtolower($name)] = trim($value);
        }

        $sigHeader = $normalized['x-signature-ed25519'] ?? '';
        $timeHeader = $normalized['x-signature-timestamp'] ?? '';

        if ($sigHeader === '' || $timeHeader === '') {
            throw new MissingSignatureHeadersException();
        }

        if (preg_match('/^-?\d+$/', $timeHeader) === 1) {
            $serverTs = (int) $timeHeader;
            $nowTs = $clock !== null ? (int) $clock() : time();
            $diff = abs($serverTs - $nowTs);

            if ($diff > self::MAX_CLOCK_DRIFT_SECONDS) {
                throw new ClockDesyncException($diff);
            }
        }

        $message = $timeHeader . $rawBody;
        if (!self::verifyDetached($publicKeyHex, $sigHeader, $message)) {
            throw new SignatureException('Signature verification failed.');
        }
    }

    /**
     * Verifies a detached hex-encoded Ed25519 signature over the given raw message bytes.
     *
     * @throws SignatureException If ext-sodium is unavailable or key/signature hex is malformed.
     */
    public static function verifyDetached(
        string $publicKeyHex,
        string $signatureHex,
        string $message,
    ): bool {
        if (!function_exists('sodium_crypto_sign_verify_detached')) {
            throw new SignatureException('PHP ext-sodium is required for Ed25519 signature verification.');
        }

        $pubBytes = self::decodeHex($publicKeyHex, 'public key');
        if (strlen($pubBytes) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
            throw new SignatureException(sprintf(
                'Invalid public key length: got %d, expected %d.',
                strlen($pubBytes),
                SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES,
            ));
        }

        $sigBytes = self::decodeHex($signatureHex, 'signature');
        if (strlen($sigBytes) !== SODIUM_CRYPTO_SIGN_BYTES) {
            throw new SignatureException(sprintf(
                'Invalid signature length: got %d, expected %d.',
                strlen($sigBytes),
                SODIUM_CRYPTO_SIGN_BYTES,
            ));
        }

        return sodium_crypto_sign_verify_detached($sigBytes, $message, $pubBytes);
    }

    /**
     * @throws SignatureException
     */
    private static function decodeHex(string $hex, string $label): string
    {
        $trimmed = trim($hex);
        if ($trimmed === '' || (strlen($trimmed) % 2) !== 0 || !ctype_xdigit($trimmed)) {
            throw new SignatureException(sprintf('Failed to decode %s hex.', $label));
        }

        $decoded = hex2bin($trimmed);
        if ($decoded === false) {
            throw new SignatureException(sprintf('Failed to decode %s hex.', $label));
        }

        return $decoded;
    }
}
