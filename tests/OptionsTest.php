<?php

declare(strict_types=1);

namespace EpicAuth\Tests;

use EpicAuth\Exceptions\InvalidConfigException;
use EpicAuth\Options;
use PHPUnit\Framework\TestCase;

final class OptionsTest extends TestCase
{
    public function testRequiresName(): void
    {
        $this->expectException(InvalidConfigException::class);
        new Options(name: '   ', ownerId: 'owner123', version: '1.0.0');
    }

    public function testRequiresOwnerId(): void
    {
        $this->expectException(InvalidConfigException::class);
        new Options(name: 'MyApp', ownerId: '', version: '1.0.0');
    }

    public function testRequiresVersion(): void
    {
        $this->expectException(InvalidConfigException::class);
        new Options(name: 'MyApp', ownerId: 'owner123', version: '');
    }

    public function testRejectsInvalidBaseUrl(): void
    {
        $this->expectException(InvalidConfigException::class);
        new Options(name: 'MyApp', ownerId: 'owner123', version: '1.0.0', baseUrl: 'not-a-url');
    }

    public function testRejectsNonPositiveTimeouts(): void
    {
        $this->expectException(InvalidConfigException::class);
        new Options(name: 'MyApp', ownerId: 'owner123', version: '1.0.0', timeout: 0);
    }

    public function testDebugInfoRedactsSensitiveFields(): void
    {
        $options = new Options(
            name: 'MyApp',
            ownerId: 'owner123',
            version: '1.0.0',
            hashToCheck: 'secret-hash-value',
            tokenPath: '/etc/secret-token.txt',
        );

        $debug = $options->__debugInfo();
        self::assertSame('[REDACTED]', $debug['hashToCheck']);
        self::assertSame('[REDACTED]', $debug['tokenPath']);
        self::assertSame('MyApp', $debug['name']);
    }
}
