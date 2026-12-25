<?php

declare(strict_types=1);

namespace EpicAuth\Device;

/**
 * Cross-platform hardware identifier (HWID) provider.
 *
 * - Windows: HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid (with user SID fallback)
 * - Linux: /etc/machine-id or /var/lib/dbus/machine-id
 * - macOS: IOPlatformSerialNumber via ioreg
 * - Fallback: deterministic 32-character SHA-256 fingerprint of hostname, user, and arch
 */
final class HwidProvider
{
    public static function get(): string
    {
        $platformId = self::platformHwid();
        if ($platformId !== null && $platformId !== '') {
            return $platformId;
        }

        return self::fallbackHwid();
    }

    public static function currentUsername(): string
    {
        foreach (['USERNAME', 'USER'] as $envKey) {
            $value = $_ENV[$envKey] ?? getenv($envKey);
            if (is_string($value) && trim($value) !== '') {
                return trim($value);
            }
        }

        $current = get_current_user();
        if ($current !== '') {
            return $current;
        }

        return 'unknown_user';
    }

    private static function platformHwid(): ?string
    {
        return match (PHP_OS_FAMILY) {
            'Windows' => self::windowsHwid(),
            'Linux' => self::linuxHwid(),
            'Darwin' => self::darwinHwid(),
            default => null,
        };
    }

    private static function windowsHwid(): ?string
    {
        $regOutput = self::runCommand('reg query "HKLM\\SOFTWARE\\Microsoft\\Cryptography" /v MachineGuid');
        if ($regOutput !== null) {
            foreach (preg_split('/\r?\n/', $regOutput) ?: [] as $line) {
                if (str_contains($line, 'MachineGuid')) {
                    $parts = preg_split('/\s+/', trim($line));
                    if (is_array($parts) && count($parts) >= 3 && $parts[2] !== '') {
                        return $parts[2];
                    }
                }
            }
        }

        $user = self::currentUsername();
        if ($user !== 'unknown_user' && preg_match('/^[A-Za-z0-9._ -]+$/', $user) === 1) {
            $wmicOutput = self::runCommand(sprintf('wmic useraccount where name="%s" get sid', $user));
            if ($wmicOutput !== null) {
                $lines = array_values(array_filter(
                    array_map('trim', preg_split('/\r?\n/', $wmicOutput) ?: []),
                    static fn (string $line): bool => $line !== '',
                ));
                if (count($lines) >= 2 && strlen($lines[1]) > 10) {
                    return $lines[1];
                }
            }
        }

        return null;
    }

    private static function linuxHwid(): ?string
    {
        foreach (['/etc/machine-id', '/var/lib/dbus/machine-id'] as $path) {
            if (is_readable($path)) {
                $contents = @file_get_contents($path);
                if (is_string($contents)) {
                    $trimmed = trim($contents);
                    if (strlen($trimmed) > 10) {
                        return $trimmed;
                    }
                }
            }
        }

        return null;
    }

    private static function darwinHwid(): ?string
    {
        $output = self::runCommand('ioreg -rd1 -c IOPlatformExpertDevice');
        if ($output === null) {
            return null;
        }

        foreach (preg_split('/\r?\n/', $output) ?: [] as $line) {
            if (str_contains($line, 'IOPlatformSerialNumber')) {
                $pos = strpos($line, '=');
                if ($pos !== false) {
                    $serial = trim(str_replace('"', '', substr($line, $pos + 1)));
                    if ($serial !== '') {
                        return $serial;
                    }
                }
            }
        }

        return null;
    }

    private static function fallbackHwid(): string
    {
        $hostname = gethostname();
        if (!is_string($hostname) || $hostname === '') {
            $envHost = $_ENV['COMPUTERNAME'] ?? getenv('COMPUTERNAME') ?: ($_ENV['HOSTNAME'] ?? getenv('HOSTNAME'));
            $hostname = is_string($envHost) && $envHost !== '' ? $envHost : 'unknown_host';
        }

        $payload = $hostname . '|' . self::currentUsername() . '|' . php_uname('m');
        return substr(hash('sha256', $payload), 0, 32);
    }

    private static function runCommand(string $command): ?string
    {
        if (!function_exists('proc_open')) {
            return null;
        }

        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];

        $process = @proc_open($command, $descriptors, $pipes);
        if (!is_resource($process)) {
            return null;
        }

        fclose($pipes[0]);
        $stdout = stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        fclose($pipes[2]);

        $exitCode = proc_close($process);
        if ($exitCode !== 0 || !is_string($stdout)) {
            return null;
        }

        return $stdout;
    }
}
