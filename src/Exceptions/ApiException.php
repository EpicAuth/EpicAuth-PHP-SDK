<?php

declare(strict_types=1);

namespace EpicAuth\Exceptions;

use Throwable;

/**
 * Thrown when the EpicAuth API returns an error or a non-2xx HTTP status.
 */
class ApiException extends EpicAuthException
{
    public function __construct(
        string $message = 'EpicAuth API error',
        public readonly ?int $statusCode = null,
        int $code = 0,
        ?Throwable $previous = null,
    ) {
        parent::__construct($message, $code, $previous);
    }
}
