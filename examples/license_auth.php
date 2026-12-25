<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use EpicAuth\Client;
use EpicAuth\Exceptions\EpicAuthException;
use EpicAuth\Options;

$env = static function (string $key): string {
    $val = $_ENV[$key] ?? getenv($key);
    return is_string($val) ? trim($val) : '';
};

try {
    $client = new Client(new Options(
        name: $env('EPICAUTH_APP_NAME'),
        ownerId: $env('EPICAUTH_OWNER_ID'),
        version: $env('EPICAUTH_APP_VERSION'),
    ));

    // Initialize once at startup
    $client->init();

    $licenseKey = $env('EPICAUTH_LICENSE');
    if ($licenseKey === '') {
        echo 'Enter license key: ';
        $licenseKey = trim((string) fgets(STDIN));
    }

    $user = $client->license($licenseKey);

    echo "Authenticated as: {$user->username}\n";
    echo "Subscription:     {$user->subscription}\n";
    echo "HWID:             {$user->hwid}\n";
    echo "Expires:          {$user->expires}\n";

    $client->check();
    $client->logout();
} catch (EpicAuthException $e) {
    fwrite(STDERR, "EpicAuth error: {$e->getMessage()}\n");
    exit(1);
}
