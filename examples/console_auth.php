<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use EpicAuth\Client;
use EpicAuth\Exceptions\ApiException;
use EpicAuth\Exceptions\EpicAuthException;
use EpicAuth\Exceptions\OutdatedVersionException;
use EpicAuth\Exceptions\SignatureException;
use EpicAuth\Options;

function envValue(string $key): string
{
    $val = $_ENV[$key] ?? getenv($key);
    return is_string($val) ? trim($val) : '';
}

function promptLine(string $label): string
{
    echo $label;
    $line = fgets(STDIN);
    return is_string($line) ? trim($line) : '';
}

try {
    $client = new Client(new Options(
        name: envValue('EPICAUTH_APP_NAME'),
        ownerId: envValue('EPICAUTH_OWNER_ID'),
        version: envValue('EPICAUTH_APP_VERSION'),
    ));

    echo "Initializing EpicAuth session...\n";
    $client->init();

    echo "\nChoose authentication method:\n";
    echo "  1) License Key\n";
    echo "  2) Username & Password\n";
    $choice = promptLine('Enter choice [1/2]: ');

    if ($choice === '1') {
        $key = promptLine('License Key: ');
        $code = promptLine('2FA Code (optional, press Enter to skip): ');
        $user = $client->license($key, code: $code !== '' ? $code : null);
    } elseif ($choice === '2') {
        $username = promptLine('Username: ');
        $password = promptLine('Password: ');
        $code = promptLine('2FA Code (optional, press Enter to skip): ');
        $user = $client->login($username, $password, code: $code !== '' ? $code : null);
    } else {
        fwrite(STDERR, "Invalid selection.\n");
        exit(1);
    }

    echo "\nAuthenticated successfully!\n";
    echo "  Username:     {$user->username}\n";
    echo "  Subscription: {$user->subscription}\n";
    echo "  HWID:         {$user->hwid}\n";
    echo "  Expires:      {$user->expires}\n";

    $client->logout();
    echo "Session closed.\n";
} catch (OutdatedVersionException $e) {
    fwrite(STDERR, "Outdated version: {$e->getMessage()}\n");
    exit(1);
} catch (SignatureException $e) {
    fwrite(STDERR, "Signature error: {$e->getMessage()}\n");
    exit(1);
} catch (ApiException $e) {
    fwrite(STDERR, "API error: {$e->getMessage()}\n");
    exit(1);
} catch (EpicAuthException $e) {
    fwrite(STDERR, "SDK error: {$e->getMessage()}\n");
    exit(1);
}
