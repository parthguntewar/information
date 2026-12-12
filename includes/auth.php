<?php
declare(strict_types=1);

require_once __DIR__ . '/functions.php';
require_once __DIR__ . '/csrf.php';
require_once dirname(__DIR__) . '/config/email.php';

/**
 * Core Authentication, Session Tracking, Lockout, and Password History Logic
 */

/**
 * Record an authentication attempt in login_attempts.
 */
function log_login_attempt(
    PDO $pdo,
    ?int $userId,
    string $attemptedUsername,
    bool $wasSuccessful,
    ?string $failureReason = null,
    bool $emailNotified = false
): int {
    $stmt = $pdo->prepare(
        'INSERT INTO login_attempts (user_id, attempted_username, ip_address, user_agent, was_successful, failure_reason, email_notified, attempted_at)
         VALUES (:user_id, :username, :ip, :ua, :success, :reason, :notified, NOW())'
    );
    $stmt->execute([
        ':user_id' => $userId,
        ':username' => substr($attemptedUsername, 0, 50),
        ':ip' => get_client_ip(),
        ':ua' => get_user_agent(),
        ':success' => $wasSuccessful ? 1 : 0,
        ':reason' => $failureReason,
        ':notified' => $emailNotified ? 1 : 0,
    ]);

    return (int) $pdo->lastInsertId();
}

/**
 * Check if a candidate password matches any of the last N password hashes for a user.
 */
function is_password_reused(PDO $pdo, int $userId, string $candidatePassword, ?string $currentHash = null): bool
{
    if ($currentHash !== null && password_verify($candidatePassword, $currentHash)) {
        return true;
    }

    $limit = PASSWORD_HISTORY_LIMIT;
    $stmt = $pdo->prepare(
        "SELECT password_hash
         FROM password_history
         WHERE user_id = :user_id
         ORDER BY created_at DESC, id DESC
         LIMIT {$limit}"
    );
    $stmt->execute([':user_id' => $userId]);
    $rows = $stmt->fetchAll();

    foreach ($rows as $row) {
        if (password_verify($candidatePassword, (string) $row['password_hash'])) {
            return true;
        }
    }

    return false;
}

/**
 * Save a password hash to password_history.
 */
function add_password_history(PDO $pdo, int $userId, string $passwordHash): void
{
    $stmt = $pdo->prepare(
        'INSERT INTO password_history (user_id, password_hash, created_at)
         VALUES (:user_id, :password_hash, NOW())'
    );
    $stmt->execute([
        ':user_id' => $userId,
        ':password_hash' => $passwordHash,
    ]);
}

/**
 * Create a tracked server-side session record in user_sessions after login.
 */
function establish_user_session(PDO $pdo, array $user, bool $passwordExpired): void
{
    session_regenerate_id(true);
    $sessionId = session_id();

    $_SESSION['user_id'] = (int) $user['id'];
    $_SESSION['username'] = (string) $user['username'];
    $_SESSION['last_activity'] = time();
    $_SESSION['password_expired'] = $passwordExpired;
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));

    $stmt = $pdo->prepare(
        'INSERT INTO user_sessions (user_id, session_id, ip_address, user_agent, is_active, last_activity_at, created_at)
         VALUES (:user_id, :session_id, :ip, :ua, 1, NOW(), NOW())
         ON DUPLICATE KEY UPDATE
            user_id = VALUES(user_id),
            ip_address = VALUES(ip_address),
            user_agent = VALUES(user_agent),
            is_active = 1,
            last_activity_at = NOW(),
            revoked_at = NULL'
    );
    $stmt->execute([
        ':user_id' => (int) $user['id'],
        ':session_id' => $sessionId,
        ':ip' => get_client_ip(),
        ':ua' => get_user_agent(),
    ]);
}

/**
 * Revoke a single session ID in user_sessions.
 */
function revoke_session_by_id(PDO $pdo, string $sessionId): void
{
    if ($sessionId === '') {
        return;
    }
    $stmt = $pdo->prepare(
        'UPDATE user_sessions
         SET is_active = 0, revoked_at = NOW()
         WHERE session_id = :session_id AND is_active = 1'
    );
    $stmt->execute([':session_id' => $sessionId]);
}

/**
 * Revoke all active sessions for a user (used after password reset).
 */
function revoke_all_user_sessions(PDO $pdo, int $userId, ?string $exceptSessionId = null): void
{
    if ($exceptSessionId !== null && $exceptSessionId !== '') {
        $stmt = $pdo->prepare(
            'UPDATE user_sessions
             SET is_active = 0, revoked_at = NOW()
             WHERE user_id = :user_id AND is_active = 1 AND session_id <> :except_sid'
        );
        $stmt->execute([
            ':user_id' => $userId,
            ':except_sid' => $exceptSessionId,
        ]);
        return;
    }

    $stmt = $pdo->prepare(
        'UPDATE user_sessions
         SET is_active = 0, revoked_at = NOW()
         WHERE user_id = :user_id AND is_active = 1'
    );
    $stmt->execute([':user_id' => $userId]);
}

/**
 * Fetch and validate the currently authenticated user, checking:
 * - PHP session presence
 * - 15-minute inactivity timeout
 * - Database user_sessions active state (prevents use of revoked sessions)
 * - Account status
 */
function current_authenticated_user(bool $allowExpiredPassword = false): ?array
{
    if (empty($_SESSION['user_id'])) {
        return null;
    }

    $lastActivity = (int) ($_SESSION['last_activity'] ?? 0);
    if ($lastActivity <= 0 || (time() - $lastActivity) > SESSION_TIMEOUT_SECONDS) {
        try {
            $pdo = get_db_connection();
            revoke_session_by_id($pdo, session_id());
        } catch (Throwable $e) {
            error_log('Session timeout cleanup failed: ' . $e->getMessage());
        }
        destroy_php_session();
        start_secure_session();
        set_flash('warning', 'Your session timed out after ' . (int) (SESSION_TIMEOUT_SECONDS / 60) . ' minutes of inactivity. Please sign in again.');
        return null;
    }

    try {
        $pdo = get_db_connection();
        $stmt = $pdo->prepare(
            'SELECT u.*, us.is_active AS session_active
             FROM users u
             INNER JOIN user_sessions us ON us.user_id = u.id
             WHERE u.id = :user_id AND us.session_id = :session_id AND us.is_active = 1
             LIMIT 1'
        );
        $stmt->execute([
            ':user_id' => (int) $_SESSION['user_id'],
            ':session_id' => session_id(),
        ]);
        $user = $stmt->fetch();
    } catch (Throwable $e) {
        error_log('Session validation error: ' . $e->getMessage());
        return null;
    }

    if (!$user || $user['account_status'] === 'disabled') {
        destroy_php_session();
        start_secure_session();
        set_flash('warning', 'Your session is no longer valid. Please sign in again.');
        return null;
    }

    $_SESSION['last_activity'] = time();
    $upd = $pdo->prepare('UPDATE user_sessions SET last_activity_at = NOW() WHERE session_id = :sid');
    $upd->execute([':sid' => session_id()]);

    if (!$allowExpiredPassword && (!empty($_SESSION['password_expired']) || is_password_expired($user))) {
        $_SESSION['password_expired'] = true;
        set_flash('warning', 'Your password has reached the ' . PASSWORD_EXPIRY_DAYS . '-day expiry limit. Please update your password to access your account.');
        redirect_to('auth/change_password.php');
    }

    return $user;
}

/**
 * Require a fully authenticated, non-expired user for protected dashboard routes.
 */
function require_authenticated_user(bool $allowExpiredPassword = false): array
{
    $user = current_authenticated_user($allowExpiredPassword);
    if ($user === null) {
        set_flash('warning', 'Authentication is required to access that page.');
        redirect_to('auth/login.php');
    }
    return $user;
}

/**
 * Clear expired daily lockouts automatically when midnight has passed.
 */
function clear_stale_lockout_if_expired(PDO $pdo, array $user): array
{
    if (!empty($user['locked_until']) && strtotime((string) $user['locked_until']) <= time()) {
        $stmt = $pdo->prepare(
            'UPDATE users
             SET failed_attempts = 0, locked_until = NULL, account_status = CASE WHEN account_status = "locked" THEN "active" ELSE account_status END
             WHERE id = :id'
        );
        $stmt->execute([':id' => (int) $user['id']]);
        $user['failed_attempts'] = 0;
        $user['locked_until'] = null;
        if ($user['account_status'] === 'locked') {
            $user['account_status'] = 'active';
        }
    }
    return $user;
}

/**
 * Generate, store (hashed), and email a 6-digit OTP for password recovery.
 * Enforces resend cooldown and avoids revealing whether an email is registered.
 *
 * @return array{ok: bool, cooldown: bool, remaining: int, error: ?string}
 */
function issue_password_reset_otp(PDO $pdo, string $email): array
{
    $normalizedEmail = strtolower(trim($email));
    $cooldownUntil = (int) ($_SESSION['otp_cooldown_until'] ?? 0);
    if ($cooldownUntil > time()) {
        $remaining = $cooldownUntil - time();
        return [
            'ok' => false,
            'cooldown' => true,
            'remaining' => $remaining,
            'error' => "Please wait {$remaining} seconds before requesting another verification code.",
        ];
    }

    if (!ensure_phpmailer_loaded() || !is_smtp_configured()) {
        $msg = !ensure_phpmailer_loaded()
            ? 'PHPMailer is not installed. Run "composer install" in the project root before sending OTP emails.'
            : 'SMTP is not configured. Copy .env.example to .env and configure Gmail SMTP credentials before requesting an OTP.';
        return [
            'ok' => false,
            'cooldown' => false,
            'remaining' => 0,
            'error' => APP_ENV === 'development' ? $msg : 'Email delivery is currently unavailable.',
        ];
    }

    $stmt = $pdo->prepare('SELECT id, full_name, email FROM users WHERE LOWER(email) = LOWER(:email) LIMIT 1');
    $stmt->execute([':email' => $normalizedEmail]);
    $user = $stmt->fetch();

    if ($user) {
        $userId = (int) $user['id'];

        $recentStmt = $pdo->prepare(
            'SELECT created_at FROM password_reset_tokens
             WHERE user_id = :uid
             ORDER BY created_at DESC, id DESC
             LIMIT 1'
        );
        $recentStmt->execute([':uid' => $userId]);
        $recent = $recentStmt->fetch();

        $dbCooldownActive = $recent && (time() - strtotime((string) $recent['created_at'])) < OTP_RESEND_COOLDOWN_SECONDS;

        if (!$dbCooldownActive) {
            $otp = str_pad((string) random_int(0, 999999), 6, '0', STR_PAD_LEFT);
            $otpHash = hash_password($otp);
            $expiresAt = date('Y-m-d H:i:s', time() + (OTP_EXPIRY_MINUTES * 60));

            $pdo->beginTransaction();
            try {
                $invStmt = $pdo->prepare(
                    'UPDATE password_reset_tokens SET used_at = NOW() WHERE user_id = :uid AND used_at IS NULL'
                );
                $invStmt->execute([':uid' => $userId]);

                $insStmt = $pdo->prepare(
                    'INSERT INTO password_reset_tokens (user_id, otp_hash, attempts, max_attempts, expires_at, created_at)
                     VALUES (:uid, :otp_hash, 0, :max_attempts, :expires_at, NOW())'
                );
                $insStmt->execute([
                    ':uid' => $userId,
                    ':otp_hash' => $otpHash,
                    ':max_attempts' => OTP_MAX_ATTEMPTS,
                    ':expires_at' => $expiresAt,
                ]);
                $pdo->commit();
            } catch (Throwable $e) {
                if ($pdo->inTransaction()) {
                    $pdo->rollBack();
                }
                throw $e;
            }

            $mailResult = send_otp_email((string) $user['email'], (string) $user['full_name'], $otp);
            if (!$mailResult['ok']) {
                return [
                    'ok' => false,
                    'cooldown' => false,
                    'remaining' => 0,
                    'error' => $mailResult['error'] ?? 'Failed to send OTP email.',
                ];
            }
        }
    }

    $_SESSION['otp_email'] = $normalizedEmail;
    $_SESSION['otp_cooldown_until'] = time() + OTP_RESEND_COOLDOWN_SECONDS;

    return [
        'ok' => true,
        'cooldown' => false,
        'remaining' => 0,
        'error' => null,
    ];
}
