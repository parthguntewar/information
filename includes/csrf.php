<?php
declare(strict_types=1);

/**
 * CSRF Token Generation and Verification
 */

/**
 * Get or create the per-session CSRF token.
 */
function csrf_token(): string
{
    if (empty($_SESSION['csrf_token']) || !is_string($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

/**
 * Render a hidden HTML CSRF input field.
 */
function csrf_field(): string
{
    return '<input type="hidden" name="csrf_token" value="' . e(csrf_token()) . '">';
}

/**
 * Verify a submitted CSRF token against the session token.
 */
function verify_csrf_token(?string $submittedToken): bool
{
    if (empty($_SESSION['csrf_token']) || !is_string($submittedToken)) {
        return false;
    }
    return hash_equals($_SESSION['csrf_token'], $submittedToken);
}

/**
 * Enforce CSRF validation for POST requests.
 */
function require_valid_csrf(): void
{
    $submitted = $_POST['csrf_token'] ?? null;
    if (!verify_csrf_token(is_string($submitted) ? $submitted : null)) {
        http_response_code(403);
        set_flash('error', 'Security verification failed (invalid or expired form token). Please try again.');
        $target = $_SERVER['REQUEST_URI'] ?? app_url('auth/login.php');
        header('Location: ' . $target);
        exit;
    }
}
