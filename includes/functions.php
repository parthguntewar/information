<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/config/session.php';

/**
 * Compute base URL path cleanly for both XAMPP subdirectories and built-in PHP server.
 */
function app_base_url(): string
{
    static $base = null;
    if ($base !== null) {
        return $base;
    }

    $docRoot = isset($_SERVER['DOCUMENT_ROOT']) ? realpath((string) $_SERVER['DOCUMENT_ROOT']) : false;
    $appRoot = realpath(BASE_PATH);

    if ($docRoot !== false && $appRoot !== false) {
        $normDoc = str_replace('\\', '/', rtrim($docRoot, '\\/'));
        $normApp = str_replace('\\', '/', rtrim($appRoot, '\\/'));
        if (str_starts_with(strtolower($normApp), strtolower($normDoc))) {
            $rel = substr($normApp, strlen($normDoc));
            $trimmed = trim($rel, '/');
            $base = $trimmed === '' ? '' : '/' . $trimmed;
            return $base;
        }
    }

    $scriptName = str_replace('\\', '/', (string) ($_SERVER['SCRIPT_NAME'] ?? ''));
    foreach (['/auth/', '/dashboard/'] as $marker) {
        $pos = strpos($scriptName, $marker);
        if ($pos !== false) {
            $base = substr($scriptName, 0, $pos);
            return $base;
        }
    }

    $dir = str_replace('\\', '/', dirname($scriptName));
    $base = ($dir === '/' || $dir === '.') ? '' : rtrim($dir, '/');
    return $base;
}

/**
 * Build an application-relative URL.
 */
function app_url(string $path = ''): string
{
    $clean = ltrim($path, '/');
    $base = app_base_url();
    return $clean === '' ? ($base === '' ? '/' : $base . '/') : ($base . '/' . $clean);
}

/**
 * Escape text safely for HTML output (XSS protection).
 */
function e(?string $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/**
 * Redirect and exit immediately.
 */
function redirect_to(string $relativePath): never
{
    header('Location: ' . app_url($relativePath));
    exit;
}

/**
 * Store a flash message in the session.
 */
function set_flash(string $type, string $message): void
{
    $_SESSION['flash_messages'][] = [
        'type' => $type,
        'message' => $message,
    ];
}

/**
 * Retrieve and clear flash messages.
 *
 * @return array<int, array{type: string, message: string}>
 */
function consume_flashes(): array
{
    $messages = $_SESSION['flash_messages'] ?? [];
    unset($_SESSION['flash_messages']);
    return is_array($messages) ? $messages : [];
}

/**
 * Get client IP address safely.
 */
function get_client_ip(): string
{
    $ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '0.0.0.0';
}

/**
 * Get truncated user agent string for audit logging.
 */
function get_user_agent(): string
{
    return substr((string) ($_SERVER['HTTP_USER_AGENT'] ?? 'Unknown'), 0, 255);
}

/**
 * Hash password using Argon2id when available, otherwise PASSWORD_DEFAULT.
 */
function hash_password(string $password): string
{
    $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_DEFAULT;
    return password_hash($password, $algo);
}

/**
 * Validate password complexity against all security rules.
 *
 * @return string[]
 */
function validate_password_policy(string $password, string $confirmPassword = '', string $username = '', bool $requireConfirmMatch = true): array
{
    $errors = [];

    if (strlen($password) < 12) {
        $errors[] = 'Password must be at least 12 characters long.';
    }
    if (strlen($password) > 128) {
        $errors[] = 'Password must not exceed 128 characters.';
    }
    if (preg_match('/\s/', $password)) {
        $errors[] = 'Password must not contain spaces or whitespace.';
    }
    if (!preg_match('/[A-Z]/', $password)) {
        $errors[] = 'Password must contain at least one uppercase letter (A-Z).';
    }
    if (!preg_match('/[a-z]/', $password)) {
        $errors[] = 'Password must contain at least one lowercase letter (a-z).';
    }
    if (!preg_match('/[0-9]/', $password)) {
        $errors[] = 'Password must contain at least one numeric digit (0-9).';
    }
    if (!preg_match('/[^A-Za-z0-9\s]/', $password)) {
        $errors[] = 'Password must contain at least one special character (e.g. !@#$%^&*).';
    }
    if ($username !== '' && stripos($password, $username) !== false) {
        $errors[] = 'Password must not contain your username.';
    }
    if ($requireConfirmMatch && !hash_equals($password, $confirmPassword)) {
        $errors[] = 'Password and confirmation password do not match.';
    }

    return $errors;
}

/**
 * Compute password expiry Unix timestamp.
 */
function get_password_expiry_timestamp(string $passwordChangedAt): int
{
    $changedTs = strtotime($passwordChangedAt);
    if ($changedTs === false) {
        return 0;
    }
    return strtotime('+' . PASSWORD_EXPIRY_DAYS . ' days', $changedTs) ?: 0;
}

/**
 * Determine whether the user's password has expired.
 */
function is_password_expired(array $user): bool
{
    $expiryTs = get_password_expiry_timestamp((string) ($user['password_changed_at'] ?? ''));
    return $expiryTs <= time();
}

/**
 * Format remaining days until password expiry.
 */
function get_days_until_expiry(array $user): int
{
    $expiryTs = get_password_expiry_timestamp((string) ($user['password_changed_at'] ?? ''));
    $diff = $expiryTs - time();
    if ($diff <= 0) {
        return 0;
    }
    return (int) ceil($diff / 86400);
}

/**
 * Format remaining lockout time cleanly.
 */
function format_remaining_lockout(string $lockedUntil): string
{
    $untilTs = strtotime($lockedUntil);
    if ($untilTs === false || $untilTs <= time()) {
        return '0 minutes';
    }

    $remaining = $untilTs - time();
    $hours = intdiv($remaining, 3600);
    $minutes = intdiv($remaining % 3600, 60);
    $seconds = $remaining % 60;

    $parts = [];
    if ($hours > 0) {
        $parts[] = $hours . 'h';
    }
    if ($minutes > 0 || $hours > 0) {
        $parts[] = $minutes . 'm';
    }
    $parts[] = $seconds . 's';

    return implode(' ', $parts) . ' (until ' . date('d M Y, h:i A', $untilTs) . ' IST)';
}

/* ============================================================================
 * Server-Side Data Masking Helpers (Never expose raw PII in HTML/JS)
 * ============================================================================ */

/**
 * Mask phone number like 98XXXXXX21.
 */
function mask_phone(string $phone): string
{
    $digits = preg_replace('/\D+/', '', $phone) ?? '';
    $len = strlen($digits);
    if ($len <= 4) {
        return str_repeat('X', max(6, $len));
    }
    return substr($digits, 0, 2) . str_repeat('X', $len - 4) . substr($digits, -2);
}

/**
 * Mask Aadhaar number like XXXX XXXX 1234.
 */
function mask_aadhaar(string $aadhaar): string
{
    $digits = preg_replace('/\D+/', '', $aadhaar) ?? '';
    if (strlen($digits) < 4) {
        return 'XXXX XXXX XXXX';
    }
    return 'XXXX XXXX ' . substr($digits, -4);
}

/**
 * Mask bank account number like XXXXXXXXXX1234.
 */
function mask_bank_account(string $accountNumber): string
{
    $digits = preg_replace('/\D+/', '', $accountNumber) ?? '';
    $len = strlen($digits);
    if ($len <= 4) {
        return str_repeat('X', max(8, $len));
    }
    return str_repeat('X', $len - 4) . substr($digits, -4);
}

/**
 * Mask email address like pa****@gmail.com.
 */
function mask_email(string $email): string
{
    if (!str_contains($email, '@')) {
        return '****';
    }
    [$local, $domain] = explode('@', $email, 2);
    $visibleCount = strlen($local) >= 3 ? 2 : 1;
    $maskedLocal = substr($local, 0, $visibleCount) . str_repeat('*', max(4, strlen($local) - $visibleCount));
    return $maskedLocal . '@' . $domain;
}

/**
 * Format datetime string nicely in IST.
 */
function format_ist_datetime(?string $datetime): string
{
    if ($datetime === null || trim($datetime) === '') {
        return 'Never';
    }
    $ts = strtotime($datetime);
    return $ts === false ? 'N/A' : date('d M Y, h:i A', $ts) . ' IST';
}
