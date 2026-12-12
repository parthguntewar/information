<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/includes/auth.php';

send_security_headers(true);
start_secure_session();

if (current_authenticated_user(true) !== null) {
    redirect_to('dashboard/index.php');
}

$errors = [];
$emailValue = strtolower(trim((string) ($_SESSION['otp_email'] ?? '')));
$cooldownRemaining = max(0, (int) ($_SESSION['otp_cooldown_until'] ?? 0) - time());

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    require_valid_csrf();

    $action = (string) ($_POST['action'] ?? 'verify');
    $emailValue = strtolower(trim((string) ($_POST['email'] ?? $emailValue)));

    if (!filter_var($emailValue, FILTER_VALIDATE_EMAIL)) {
        $errors[] = 'Please enter a valid email address.';
    } elseif ($action === 'resend') {
        try {
            $pdo = get_db_connection();
            $res = issue_password_reset_otp($pdo, $emailValue);
            if ($res['ok']) {
                set_flash('info', 'If an account matching that email exists, a new 6-digit verification code has been sent.');
                redirect_to('auth/verify_otp.php');
            } else {
                $errors[] = $res['error'] ?? 'Unable to resend verification code.';
            }
        } catch (Throwable $e) {
            error_log('OTP resend error: ' . $e->getMessage());
            $errors[] = APP_ENV === 'development'
                ? 'Resend error: ' . $e->getMessage()
                : 'Unable to resend verification code right now.';
        }
    } else {
        $otp = preg_replace('/\D+/', '', (string) ($_POST['otp'] ?? '')) ?? '';
        if (!preg_match('/^[0-9]{6}$/', $otp)) {
            $errors[] = 'Please enter the 6-digit numeric verification code.';
        } else {
            try {
                $pdo = get_db_connection();
                $userStmt = $pdo->prepare('SELECT id, email FROM users WHERE LOWER(email) = LOWER(:email) LIMIT 1');
                $userStmt->execute([':email' => $emailValue]);
                $user = $userStmt->fetch();

                if (!$user) {
                    $errors[] = 'Invalid or expired verification code.';
                } else {
                    $userId = (int) $user['id'];
                    $tokStmt = $pdo->prepare(
                        'SELECT * FROM password_reset_tokens
                         WHERE user_id = :uid AND used_at IS NULL AND verified_at IS NULL
                         ORDER BY created_at DESC, id DESC
                         LIMIT 1'
                    );
                    $tokStmt->execute([':uid' => $userId]);
                    $tokenRow = $tokStmt->fetch();

                    if (!$tokenRow) {
                        $errors[] = 'No active verification code was found. Please request a new code.';
                    } elseif (strtotime((string) $tokenRow['expires_at']) <= time()) {
                        $markUsed = $pdo->prepare('UPDATE password_reset_tokens SET used_at = NOW() WHERE id = :id');
                        $markUsed->execute([':id' => (int) $tokenRow['id']]);
                        $errors[] = 'This verification code has expired. Please request a new code.';
                    } elseif ((int) $tokenRow['attempts'] >= (int) $tokenRow['max_attempts']) {
                        $markUsed = $pdo->prepare('UPDATE password_reset_tokens SET used_at = NOW() WHERE id = :id');
                        $markUsed->execute([':id' => (int) $tokenRow['id']]);
                        $errors[] = 'Maximum OTP verification attempts reached. Please request a new verification code.';
                    } elseif (!password_verify($otp, (string) $tokenRow['otp_hash'])) {
                        $newAttempts = (int) $tokenRow['attempts'] + 1;
                        $exhausted = $newAttempts >= (int) $tokenRow['max_attempts'];
                        $sql = $exhausted
                            ? 'UPDATE password_reset_tokens SET attempts = :attempts, used_at = NOW() WHERE id = :id'
                            : 'UPDATE password_reset_tokens SET attempts = :attempts WHERE id = :id';
                        $upd = $pdo->prepare($sql);
                        $upd->execute([
                            ':attempts' => $newAttempts,
                            ':id' => (int) $tokenRow['id'],
                        ]);

                        if ($exhausted) {
                            $errors[] = 'Incorrect verification code. Maximum attempts reached; please request a new code.';
                        } else {
                            $left = (int) $tokenRow['max_attempts'] - $newAttempts;
                            $errors[] = "Invalid verification code. {$left} attempt(s) remaining.";
                        }
                    } else {
                        // Valid OTP: issue short-lived reset authorization token bound to session
                        $resetToken = bin2hex(random_bytes(32));
                        $resetTokenHash = hash('sha256', $resetToken);

                        $upd = $pdo->prepare(
                            'UPDATE password_reset_tokens
                             SET verified_at = NOW(), reset_token_hash = :rhash
                             WHERE id = :id'
                        );
                        $upd->execute([
                            ':rhash' => $resetTokenHash,
                            ':id' => (int) $tokenRow['id'],
                        ]);

                        $_SESSION['password_reset_token'] = $resetToken;
                        $_SESSION['password_reset_user_id'] = $userId;
                        $_SESSION['password_reset_token_id'] = (int) $tokenRow['id'];
                        unset($_SESSION['otp_email'], $_SESSION['otp_cooldown_until']);

                        set_flash('success', 'Verification code confirmed. Please create your new password.');
                        redirect_to('auth/reset_password.php');
                    }
                }
            } catch (Throwable $e) {
                error_log('OTP verify error: ' . $e->getMessage());
                $errors[] = APP_ENV === 'development'
                    ? 'Verification error: ' . $e->getMessage()
                    : 'Unable to verify code right now. Please try again.';
            }
        }
    }

    $cooldownRemaining = max(0, (int) ($_SESSION['otp_cooldown_until'] ?? 0) - time());
}

$pageTitle = 'Verify OTP';
require_once dirname(__DIR__) . '/includes/header.php';
?>

<section class="auth-layout">
    <div class="auth-card">
        <div class="card-header">
            <span class="badge badge-navy">Two-Step Recovery</span>
            <h1>Verify Email Code</h1>
            <p class="muted">Enter the 6-digit code sent to your email address. Valid for <?php echo OTP_EXPIRY_MINUTES; ?> minutes.</p>
        </div>

        <?php if (!empty($errors)): ?>
            <div class="alert alert-error" role="alert">
                <div>
                    <?php foreach ($errors as $err): ?>
                        <p><?php echo e($err); ?></p>
                    <?php endforeach; ?>
                </div>
            </div>
        <?php endif; ?>

        <form method="post" action="<?php echo e(app_url('auth/verify_otp.php')); ?>" class="auth-form" novalidate>
            <?php echo csrf_field(); ?>
            <input type="hidden" name="action" value="verify">

            <div class="form-group">
                <label for="email">Email Address</label>
                <input type="email" id="email" name="email" value="<?php echo e($emailValue); ?>"
                       required autocomplete="email" placeholder="you@example.com">
            </div>

            <div class="form-group">
                <label for="otp">6-Digit Verification Code</label>
                <input type="text" id="otp" name="otp" required pattern="[0-9]{6}" maxlength="6"
                       inputmode="numeric" autocomplete="one-time-code" class="otp-input" placeholder="000000">
            </div>

            <button type="submit" class="btn btn-primary btn-block btn-lg">Verify Code</button>
        </form>

        <form method="post" action="<?php echo e(app_url('auth/verify_otp.php')); ?>" class="resend-form">
            <?php echo csrf_field(); ?>
            <input type="hidden" name="action" value="resend">
            <input type="hidden" name="email" id="resendEmailHidden" value="<?php echo e($emailValue); ?>">
            <button type="submit" class="btn btn-outline btn-block" id="resendOtpBtn"
                    data-cooldown="<?php echo (int) $cooldownRemaining; ?>"
                    <?php echo $cooldownRemaining > 0 ? 'disabled' : ''; ?>>
                <?php echo $cooldownRemaining > 0 ? "Resend Code ({$cooldownRemaining}s)" : 'Resend Verification Code'; ?>
            </button>
        </form>

        <div class="card-footer-links">
            <a href="<?php echo e(app_url('auth/forgot_password.php')); ?>">Change Email</a>
            <span>&middot;</span>
            <a href="<?php echo e(app_url('auth/login.php')); ?>">Back to Sign In</a>
        </div>
    </div>
</section>

<?php require_once dirname(__DIR__) . '/includes/footer.php'; ?>
