<?php
declare(strict_types=1);

/**
 * Database & Environment Configuration
 * Loads .env variables and initializes a reusable PDO connection.
 */

if (!defined('BASE_PATH')) {
    define('BASE_PATH', dirname(__DIR__));
}

if (!function_exists('load_env_file')) {
    /**
     * Parse key=value pairs from a .env file into $_ENV and getenv().
     */
    function load_env_file(string $envPath): void
    {
        static $loaded = false;
        if ($loaded || !is_file($envPath) || !is_readable($envPath)) {
            $loaded = true;
            return;
        }
        $loaded = true;

        $lines = file($envPath, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($lines === false) {
            return;
        }

        foreach ($lines as $line) {
            $trimmed = trim($line);
            if ($trimmed === '' || str_starts_with($trimmed, '#')) {
                continue;
            }
            $pos = strpos($trimmed, '=');
            if ($pos === false) {
                continue;
            }
            $name = trim(substr($trimmed, 0, $pos));
            $value = trim(substr($trimmed, $pos + 1));

            if (
                (str_starts_with($value, '"') && str_ends_with($value, '"')) ||
                (str_starts_with($value, "'") && str_ends_with($value, "'"))
            ) {
                $value = substr($value, 1, -1);
            }

            if ($name !== '' && !array_key_exists($name, $_ENV)) {
                $_ENV[$name] = $value;
                $_SERVER[$name] = $value;
                putenv($name . '=' . $value);
            }
        }
    }
}

if (!function_exists('env_val')) {
    /**
     * Read an environment configuration value with a fallback default.
     */
    function env_val(string $key, string $default = ''): string
    {
        if (isset($_ENV[$key]) && $_ENV[$key] !== '') {
            return (string) $_ENV[$key];
        }
        $val = getenv($key);
        if ($val !== false && $val !== '') {
            return (string) $val;
        }
        return $default;
    }
}

load_env_file(BASE_PATH . DIRECTORY_SEPARATOR . '.env');

// Enforce consistent application timezone (Asia/Kolkata by default)
$appTimezone = env_val('APP_TIMEZONE', 'Asia/Kolkata');
if (!@date_default_timezone_set($appTimezone)) {
    date_default_timezone_set('Asia/Kolkata');
}

// Configurable security policy constants
if (!defined('APP_NAME')) {
    define('APP_NAME', env_val('APP_NAME', 'SecureVault'));
}
if (!defined('APP_ENV')) {
    define('APP_ENV', strtolower(env_val('APP_ENV', 'development')));
}
if (!defined('PASSWORD_EXPIRY_DAYS')) {
    define('PASSWORD_EXPIRY_DAYS', max(1, (int) env_val('PASSWORD_EXPIRY_DAYS', '180')));
}
if (!defined('PASSWORD_HISTORY_LIMIT')) {
    define('PASSWORD_HISTORY_LIMIT', max(1, (int) env_val('PASSWORD_HISTORY_LIMIT', '5')));
}
if (!defined('MAX_LOGIN_ATTEMPTS')) {
    define('MAX_LOGIN_ATTEMPTS', max(1, (int) env_val('MAX_LOGIN_ATTEMPTS', '3')));
}
if (!defined('OTP_EXPIRY_MINUTES')) {
    define('OTP_EXPIRY_MINUTES', max(1, (int) env_val('OTP_EXPIRY_MINUTES', '10')));
}
if (!defined('OTP_MAX_ATTEMPTS')) {
    define('OTP_MAX_ATTEMPTS', max(1, (int) env_val('OTP_MAX_ATTEMPTS', '5')));
}
if (!defined('OTP_RESEND_COOLDOWN_SECONDS')) {
    define('OTP_RESEND_COOLDOWN_SECONDS', max(10, (int) env_val('OTP_RESEND_COOLDOWN_SECONDS', '60')));
}

/**
 * Return a singleton PDO connection to securevault_db.
 */
function get_db_connection(): PDO
{
    static $pdo = null;
    if ($pdo instanceof PDO) {
        return $pdo;
    }

    $host = env_val('DB_HOST', '127.0.0.1');
    $port = env_val('DB_PORT', '3306');
    $dbName = env_val('DB_NAME', 'securevault_db');
    $user = env_val('DB_USER', 'root');
    $pass = env_val('DB_PASS', '');

    $dsn = sprintf('mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4', $host, $port, $dbName);

    $options = [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
    ];

    $pdo = new PDO($dsn, $user, $pass, $options);
    // Align MySQL session timezone with Asia/Kolkata (+05:30)
    $pdo->exec("SET time_zone = '+05:30'");

    return $pdo;
}
