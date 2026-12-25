<?php

declare(strict_types=1);

namespace EpicAuth\Types;

/**
 * Immutable snapshot of a single subscription entry attached to a user.
 */
final readonly class Subscription
{
    public function __construct(
        public string $subscription,
        public string $key,
        public string $expiry,
        public int $timeLeft,
        public string $level,
    ) {
    }
}
