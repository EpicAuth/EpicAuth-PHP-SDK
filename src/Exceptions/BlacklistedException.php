<?php

declare(strict_types=1);

namespace EpicAuth\Exceptions;

/**
 * Thrown by Client::checkBlacklist() when the client's HWID or IP is blacklisted.
 */
final class BlacklistedException extends ApiException
{
    public function __construct(string $message = 'Client is blacklisted')
    {
        parent::__construct($message);
    }
}
