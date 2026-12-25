<?php

declare(strict_types=1);

namespace EpicAuth\Tests\Support;

use EpicAuth\Http\HttpResponse;
use EpicAuth\Http\TransportInterface;
use RuntimeException;

/**
 * In-memory stub transport with Ed25519 response signing for deterministic unit tests.
 */
final class FakeTransport implements TransportInterface
{
    public readonly string $publicKeyHex;
    private readonly string $secretKey;

    /** @var list<array{url: string, params: array<string, string>, rawBody: string}> */
    public array $requests = [];

    /** @var list<HttpResponse> */
    private array $queue = [];

    public int $clockTimestamp;

    public function __construct(int $clockTimestamp = 1_700_000_000)
    {
        $keypair = sodium_crypto_sign_keypair();
        $this->publicKeyHex = bin2hex(sodium_crypto_sign_publickey($keypair));
        $this->secretKey = sodium_crypto_sign_secretkey($keypair);
        $this->clockTimestamp = $clockTimestamp;
    }

    /**
     * Enqueues a JSON response signed with the test Ed25519 keypair.
     *
     * @param array<string, mixed> $payload
     */
    public function enqueueSignedJson(
        array $payload,
        int $statusCode = 200,
        ?int $timestamp = null,
    ): void {
        $body = json_encode($payload, JSON_THROW_ON_ERROR);
        $ts = (string) ($timestamp ?? $this->clockTimestamp);
        $sig = bin2hex(sodium_crypto_sign_detached($ts . $body, $this->secretKey));

        $this->queue[] = new HttpResponse(
            statusCode: $statusCode,
            headers: [
                'x-signature-ed25519' => $sig,
                'x-signature-timestamp' => $ts,
            ],
            body: $body,
        );
    }

    /**
     * Enqueues an unsigned JSON response (useful for exempt endpoints or negative tests).
     *
     * @param array<string, mixed> $payload
     * @param array<string, string> $headers
     */
    public function enqueueRawJson(
        array $payload,
        int $statusCode = 200,
        array $headers = [],
    ): void {
        $this->queue[] = new HttpResponse(
            statusCode: $statusCode,
            headers: $headers,
            body: json_encode($payload, JSON_THROW_ON_ERROR),
        );
    }

    /**
     * Enqueues an arbitrary raw HTTP response.
     *
     * @param array<string, string> $headers
     */
    public function enqueueRaw(string $body, int $statusCode = 200, array $headers = []): void
    {
        $this->queue[] = new HttpResponse($statusCode, $headers, $body);
    }

    public function postForm(
        string $url,
        string $encodedBody,
        int $timeoutSeconds,
        int $connectTimeoutSeconds,
    ): HttpResponse {
        $params = [];
        parse_str($encodedBody, $parsed);
        foreach ($parsed as $k => $v) {
            $params[(string) $k] = is_string($v) ? $v : '';
        }

        $this->requests[] = [
            'url' => $url,
            'params' => $params,
            'rawBody' => $encodedBody,
        ];

        if ($this->queue === []) {
            throw new RuntimeException('FakeTransport queue is empty.');
        }

        return array_shift($this->queue);
    }
}
