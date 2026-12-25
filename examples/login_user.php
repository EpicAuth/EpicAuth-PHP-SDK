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

    $client->init();

    $username = $env('EPICAUTH_USERNAME');
    if ($username === '') {
        echo 'Username: ';
        $username = trim((string) fgets(STDIN));
    }

    $password = $env('EPICAUTH_PASSWORD');
    if ($password === '') {
        echo 'Password: ';
        $password = trim((string) fgets(STDIN));
    }

    $code = $env('EPICAUTH_2FA_CODE');
    $user = $client->login($username, $password, code: $code !== '' ? $code : null);

    echo "Logged in as: {$user->username}\n";
    echo "Subscription: {$user->subscription}\n";

    $stats = $client->fetchStats();
    echo "App Stats -> Users: {$stats->numUsers}, Online: {$stats->onlineUsers}, Keys: {$stats->numKeys}\n";

    $client->logout();
} catch (EpicAuthException $e) {
    fwrite(STDERR, "EpicAuth error: {$e->getMessage()}\n");
    exit(1);
}
