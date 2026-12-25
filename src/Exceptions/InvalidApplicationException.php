<?php

declare(strict_types=1);

namespace EpicAuth\Exceptions;

/**
 * Thrown when the server reports "EpicAuth_Invalid" for the configured application.
 */
final class InvalidApplicationException extends EpicAuthException
{
    public function __construct(string $message = 'This application does not exist (EpicAuth_Invalid).')
    {
        parent::__construct($message);
    }
}
