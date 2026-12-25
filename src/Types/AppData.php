<?php

declare(strict_types=1);

namespace EpicAuth\Types;

/**
 * Immutable snapshot of aggregate application statistics returned by init() or fetchStats().
 */
final readonly class AppData
{
    public function __construct(
        public int $numUsers,
        public int $numKeys,
        public string $appVersion,
        public string $customerPanel,
        public int $onlineUsers,
    ) {
    }
}
