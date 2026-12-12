<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/includes/auth.php';

send_security_headers(true);
start_secure_session();

// Allow access even if password has expired so the user can rotate it
$activeUser = require_authenticated_user(true);
$isExpiredMode = !empty($_SESSION['password_expired']) || is_password_expired($activeUser);
$errors = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    require_valid_csrf();

    $currentPassword = (string) ($_POST['current_password'] ?? '');
    $newPassword = (string) ($_POST['new_password'] ?? '');
    $confirmPassword = (string) ($_POST['confirm_password'] ?? '');

    if ($currentPassword === '') {
        $errors[] = 'Please enter your current password.';
    } elseif (!password_verify($currentPassword, (string) $activeUser['password_hash'])) {
        $errors[] = 'Current password is incorrect.';
    }

    $policyErrors = validate_password_policy($newPassword, $confirmPassword, (string) $activeUser['username'], true);
    $errors = array_merge($errors, $policyErrors);

    if (empty($errors)) {
        try {
            $pdo = get_db_connection();
            $userId = (int) $activeUser['id'];

            if (is_password_reused($pdo, $userId, $newPassword, (string) $activeUser['password_hash'])) {
                $errors[] = 'You cannot reuse your current password or any of your last ' . PASSWORD_HISTORY_LIMIT . ' passwords.';
            } else {
                $newHash = hash_password($newPassword);

                $pdo->beginTransaction();

                $upd = $pdo->prepare(
                    'UPDATE users SET password_hash = :hash, password_changed_at = NOW() WHERE id = :id'
                );
                $upd->execute([
                    ':hash' => $newHash,
                    ':id' => $userId,
                ]);

                add_password_history($pdo, $userId, $newHash);
                $pdo->commit();

                // Revoke all other sessions and regenerate current session ID cleanly
                $oldSid = session_id();
                revoke_all_user_sessions($pdo, $userId, $oldSid);
                establish_user_session($pdo, $activeUser, false);
                if ($oldSid !== '' && $oldSid !== session_id()) {
                    revoke_session_by_id($pdo, $oldSid);
                }

                $_SESSION['password_expired'] = false;
                set_flash('success', 'Your password has been updated. Your next rotation is due in ' . PASSWORD_EXPIRY_DAYS . ' days.');
                redirect_to('dashboard/index.php');
            }
        } catch (Throwable $e) {
            if (isset($pdo) && $pdo instanceof PDO && $pdo->inTransaction()) {
                $pdo->rollBack();
            }
            error_log('Change password error: ' . $e->getMessage());
            $errors[] = APP_ENV === 'development'
                ? 'Password update failed: ' . $e->getMessage()
                : 'Unable to update password right now. Please try again.';
        }
    }
}

$pageTitle = $isExpiredMode ? 'Password Expired - Update Required' : 'Change Password';
$hideNavActions = $isExpiredMode;
require_once dirname(__DIR__) . '/includes/header.php';
?>

<section class="auth-layout">
    <div class="auth-card">
        <div class="card-header">
            <span class="badge <?php echo $isExpiredMode ? 'badge-warning' : 'badge-navy'; ?>">
                <?php echo $isExpiredMode ? 'Mandatory Password Rotation' : 'Password Security'; ?>
            </span>
            <h1><?php echo $isExpiredMode ? 'Update Expired Password' : 'Change Password'; ?></h1>
            <p class="muted">
                <?php if ($isExpiredMode): ?>
                    Your password has exceeded the <?php echo PASSWORD_EXPIRY_DAYS; ?>-day security policy. Set a new password before accessing your dashboard.
                <?php else: ?>
                    Choose a strong password that differs from your last <?php echo PASSWORD_HISTORY_LIMIT; ?> passwords.
                <?php endif; ?>
            </p>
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

        <form method="post" action="<?php echo e(app_url('auth/change_password.php')); ?>" class="auth-form" id="changePasswordForm" novalidate>
            <?php echo csrf_field(); ?>

            <div class="form-group">
                <label for="current_password">Current Password</label>
                <div class="password-field">
                    <input type="password" id="current_password" name="current_password" required autocomplete="current-password" placeholder="Enter current password">
                    <button type="button" class="toggle-password" data-target="current_password" aria-label="Show current password">Show</button>
                </div>
            </div>

            <div class="form-group">
                <label for="new_password">New Password</label>
                <div class="password-field">
                    <input type="password" id="new_password" name="new_password" required minlength="12" maxlength="128"
                           autocomplete="new-password" data-password-strength
                           data-username-literal="<?php echo e((string) $activeUser['username']); ?>"
                           placeholder="Minimum 12 characters">
                    <button type="button" class="toggle-password" data-target="new_password" aria-label="Show new password">Show</button>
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

            <button type="submit" class="btn btn-primary btn-block btn-lg">Save New Password</button>
        </form>

        <div class="card-footer-links">
            <?php if (!$isExpiredMode): ?>
                <a href="<?php echo e(app_url('dashboard/index.php')); ?>">Return to Dashboard</a>
            <?php else: ?>
                <form class="inline-form" method="post" action="<?php echo e(app_url('auth/logout.php')); ?>">
                    <?php echo csrf_field(); ?>
                    <button type="submit" class="btn-link">Sign Out Instead</button>
                </form>
            <?php endif; ?>
        </div>
    </div>
</section>

<?php require_once dirname(__DIR__) . '/includes/footer.php'; ?>
