<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/includes/auth.php';

send_security_headers(true);
start_secure_session();

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    if (!empty($_SESSION['user_id'])) {
        redirect_to('dashboard/index.php');
    }
    redirect_to('auth/login.php');
}

require_valid_csrf();

try {
    $sid = session_id();
    if ($sid !== '') {
        $pdo = get_db_connection();
        revoke_session_by_id($pdo, $sid);
    }
} catch (Throwable $e) {
    error_log('Logout DB cleanup error: ' . $e->getMessage());
}

destroy_php_session();
start_secure_session();
set_flash('success', 'You have been logged out and your session has been terminated.');
redirect_to('auth/login.php');
