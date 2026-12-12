<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/includes/auth.php';

send_security_headers(true);
start_secure_session();

if (current_authenticated_user(true) !== null) {
    redirect_to('dashboard/index.php');
}

$errors = [];
$emailValue = (string) ($_SESSION['otp_email'] ?? '');

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    require_valid_csrf();

    $emailValue = strtolower(trim((string) ($_POST['email'] ?? '')));

    if (!filter_var($emailValue, FILTER_VALIDATE_EMAIL)) {
        $errors[] = 'Please enter a valid email address.';
    } else {
        try {
            $pdo = get_db_connection();
            $result = issue_password_reset_otp($pdo, $emailValue);

            if ($result['ok']) {
                set_flash('info', 'If an account matching that email exists, a 6-digit verification code has been sent. It expires in ' . OTP_EXPIRY_MINUTES . ' minutes.');
                redirect_to('auth/verify_otp.php');
            } else {
                $errors[] = $result['error'] ?? 'Unable to send verification code.';
            }
        } catch (Throwable $e) {
            error_log('Forgot password error: ' . $e->getMessage());
            $errors[] = APP_ENV === 'development'
                ? 'Error: ' . $e->getMessage()
                : 'Unable to process password reset request right now.';
        }
    }
}

$pageTitle = 'Forgot Password';
require_once dirname(__DIR__) . '/includes/header.php';
?>

<section class="auth-layout">
    <div class="auth-card">
        <div class="card-header">
            <span class="badge badge-navy">Account Recovery</span>
            <h1>Forgot Your Password?</h1>
            <p class="muted">Enter your registered email address to receive a one-time 6-digit verification code.</p>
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

        <form method="post" action="<?php echo e(app_url('auth/forgot_password.php')); ?>" class="auth-form" novalidate>
            <?php echo csrf_field(); ?>

            <div class="form-group">
                <label for="email">Registered Email Address</label>
                <input type="email" id="email" name="email" value="<?php echo e($emailValue); ?>"
                       required autocomplete="email" placeholder="you@example.com">
            </div>

            <button type="submit" class="btn btn-primary btn-block btn-lg">Send Verification Code</button>
        </form>

        <div class="card-footer-links">
            <a href="<?php echo e(app_url('auth/login.php')); ?>">Back to Sign In</a>
            <span>&middot;</span>
            <a href="<?php echo e(app_url('auth/verify_otp.php')); ?>">Already have a code?</a>
        </div>
    </div>
</section>

<?php require_once dirname(__DIR__) . '/includes/footer.php'; ?>
