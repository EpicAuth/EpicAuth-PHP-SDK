<?php

declare(strict_types=1);

namespace EpicAuth\Exceptions;

/**
 * Thrown when the server timestamp differs from local UTC time by more than the allowed window.
 */
final class ClockDesyncException extends SignatureException
{
    public function __construct(int $clockDiff)
    {
        parent::__construct(
            sprintf('Time difference is too large (%ds); sync your system clock.', $clockDiff),
            clockDiff: $clockDiff,
        );
    }
}
