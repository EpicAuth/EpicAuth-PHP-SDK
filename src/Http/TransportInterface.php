<?php

declare(strict_types=1);

namespace EpicAuth\Http;

use EpicAuth\Exceptions\NetworkException;

/**
 * Pluggable HTTP transport abstraction for sending EpicAuth API v1.3 form POST requests.
 */
interface TransportInterface
{
    /**
     * Sends an application/x-www-form-urlencoded POST request.
     *
     * @throws NetworkException On transport failure.
     */
    public function postForm(
        string $url,
        string $encodedBody,
        int $timeoutSeconds,
        int $connectTimeoutSeconds,
    ): HttpResponse;
}
