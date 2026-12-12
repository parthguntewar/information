<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/includes/auth.php';

send_security_headers(true);
start_secure_session();

if (current_authenticated_user(true) !== null) {
    redirect_to('dashboard/index.php');
}

$resetToken = (string) ($_SESSION['password_reset_token'] ?? '');
$resetUserId = (int) ($_SESSION['password_reset_user_id'] ?? 0);
$resetTokenId = (int) ($_SESSION['password_reset_token_id'] ?? 0);

if ($resetToken === '' || $resetUserId <= 0 || $resetTokenId <= 0) {
    set_flash('warning', 'Please verify an email OTP before resetting your password.');
    redirect_to('auth/forgot_password.php');
}

$errors = [];
$user = null;

try {
    $pdo = get_db_connection();
    $stmt = $pdo->prepare(
        'SELECT prt.id AS token_id, prt.reset_token_hash, prt.expires_at, prt.verified_at, prt.used_at,
                u.id AS user_id, u.username, u.full_name, u.email, u.password_hash
         FROM password_reset_tokens prt
         INNER JOIN users u ON u.id = prt.user_id
         WHERE prt.id = :tid AND prt.user_id = :uid
         LIMIT 1'
    );
    $stmt->execute([
        ':tid' => $resetTokenId,
        ':uid' => $resetUserId,
    ]);
    $record = $stmt->fetch();

    $validToken = $record
        && $record['verified_at'] !== null
        && $record['used_at'] === null
        && strtotime((string) $record['expires_at']) > time()
        && !empty($record['reset_token_hash'])
        && hash_equals((string) $record['reset_token_hash'], hash('sha256', $resetToken));

    if (!$validToken) {
        unset($_SESSION['password_reset_token'], $_SESSION['password_reset_user_id'], $_SESSION['password_reset_token_id']);
        set_flash('error', 'Your password reset session is invalid or has expired. Please request a new OTP.');
        redirect_to('auth/forgot_password.php');
    }

    $user = $record;
} catch (Throwable $e) {
    error_log('Reset password lookup error: ' . $e->getMessage());
    set_flash('error', 'Unable to validate reset session.');
    redirect_to('auth/forgot_password.php');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    require_valid_csrf();

    $newPassword = (string) ($_POST['new_password'] ?? '');
    $confirmPassword = (string) ($_POST['confirm_password'] ?? '');

    $errors = validate_password_policy($newPassword, $confirmPassword, (string) $user['username'], true);

    if (empty($errors) && is_password_reused($pdo, $resetUserId, $newPassword, (string) $user['password_hash'])) {
        $errors[] = 'You cannot reuse your current password or any of your previous ' . PASSWORD_HISTORY_LIMIT . ' passwords.';
    }

    if (empty($errors)) {
        try {
            $newHash = hash_password($newPassword);

            $pdo->beginTransaction();

            $updUser = $pdo->prepare(
                'UPDATE users
                 SET password_hash = :hash,
                     password_changed_at = NOW(),
                     failed_attempts = 0,
                     locked_until = NULL,
                     account_status = "active"
                 WHERE id = :uid'
            );
            $updUser->execute([
                ':hash' => $newHash,
                ':uid' => $resetUserId,
            ]);

            add_password_history($pdo, $resetUserId, $newHash);

            $markUsed = $pdo->prepare(
                'UPDATE password_reset_tokens SET used_at = NOW() WHERE id = :tid'
            );
            $markUsed->execute([':tid' => $resetTokenId]);

            // Invalidate all existing sessions across every browser/device
            revoke_all_user_sessions($pdo, $resetUserId);

            $pdo->commit();

            $mailRes = send_password_reset_confirmation(
                (string) $user['email'],
                (string) $user['full_name'],
                date('d M Y, h:i:s A')
            );

            unset($_SESSION['password_reset_token'], $_SESSION['password_reset_user_id'], $_SESSION['password_reset_token_id']);

            if (!$mailRes['ok'] && APP_ENV === 'development' && $mailRes['error'] !== null) {
                set_flash('warning', 'Password updated, but confirmation email failed: ' . $mailRes['error']);
            } else {
                set_flash('success', 'Your password has been reset and all prior sessions were signed out. Please sign in with your new password.');
            }

            redirect_to('auth/login.php');
        } catch (Throwable $e) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            error_log('Password reset save error: ' . $e->getMessage());
            $errors[] = APP_ENV === 'development'
                ? 'Reset failed: ' . $e->getMessage()
                : 'Unable to reset password right now. Please try again.';
        }
    }
}

$pageTitle = 'Reset Password';
require_once dirname(__DIR__) . '/includes/header.php';
?>

<section class="auth-layout">
    <div class="auth-card">
        <div class="card-header">
            <span class="badge badge-navy">Create New Password</span>
            <h1>Reset Password</h1>
            <p class="muted">Choose a strong password for <strong><?php echo e((string) $user['username']); ?></strong> that has not been used in your last <?php echo PASSWORD_HISTORY_LIMIT; ?> passwords.</p>
        </div>

        <?php if (!empty($errors)): ?>
            <div class="alert alert-error" role="alert">
                <div>
                    <ul class="error-list">
                        <?php foreach ($errors as $err): ?>
                            <li><?php echo e($err); ?></li>
                        <?php endforeach; ?>
                    </ul>
                </div>
            </div>
        <?php endif; ?>

        <form method="post" action="<?php echo e(app_url('auth/reset_password.php')); ?>" class="auth-form" id="resetPasswordForm" novalidate>
            <?php echo csrf_field(); ?>

            <div class="form-group">
                <label for="new_password">New Password</label>
                <div class="password-field">
                    <input type="password" id="new_password" name="new_password" required minlength="12" maxlength="128"
                           autocomplete="new-password" data-password-strength
                           data-username-literal="<?php echo e((string) $user['username']); ?>"
                           placeholder="Minimum 12 characters">
                    <button type="button" class="toggle-password" data-target="new_password" aria-label="Show password">Show</button>
                </div>
            </div>

            <div class="form-group">
                <label for="confirm_password">Confirm New Password</label>
                <div class="password-field">
                    <input type="password" id="confirm_password" name="confirm_password" required minlength="12" maxlength="128"
                           autocomplete="new-password" placeholder="Re-enter new password">
                    <button type="button" class="toggle-password" data-target="confirm_password" aria-label="Show confirm password">Show</button>
                </div>
                <small class="field-feedback" id="confirmMatchFeedback"></small>
            </div>

            <div class="strength-panel" id="passwordStrengthPanel">
                <div class="strength-header">
                    <span>Password Strength:</span>
                    <strong id="strengthLabel">Not entered</strong>
                </div>
                <div class="strength-bar">
                    <div class="strength-bar-fill" id="strengthBarFill"></div>
                </div>
                <ul class="checklist" id="passwordChecklist">
                    <li data-rule="length">At least 12 characters</li>
                    <li data-rule="upper">At least one uppercase letter (A-Z)</li>
                    <li data-rule="lower">At least one lowercase letter (a-z)</li>
                    <li data-rule="digit">At least one number (0-9)</li>
                    <li data-rule="special">At least one special character (!@#$%^&amp;*)</li>
                    <li data-rule="nospace">No spaces</li>
                    <li data-rule="nouser">Does not contain username</li>
                </ul>
            </div>

            <button type="submit" class="btn btn-primary btn-block btn-lg">Update Password</button>
        </form>
    </div>
</section>

<?php require_once dirname(__DIR__) . '/includes/footer.php'; ?>
