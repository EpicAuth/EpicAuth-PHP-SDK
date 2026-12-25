<?php

declare(strict_types=1);

namespace EpicAuth\Http;

/**
 * Immutable HTTP response returned by a TransportInterface implementation.
 */
final readonly class HttpResponse
{
    /**
     * @param array<string, string> $headers Lowercase header map.
     */
    public function __construct(
        public int $statusCode,
        public array $headers,
        public string $body,
    ) {
    }
}
