<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/includes/auth.php';

send_security_headers(true);
start_secure_session();

$activeUser = current_authenticated_user(true);
if ($activeUser !== null) {
    if (!empty($_SESSION['password_expired']) || is_password_expired($activeUser)) {
        redirect_to('auth/change_password.php');
    }
    redirect_to('dashboard/index.php');
}

$errors = [];
$usernameValue = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    require_valid_csrf();

    $usernameValue = trim((string) ($_POST['username'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');

    if ($usernameValue === '' || $password === '') {
        $errors[] = 'Please enter both username and password.';
    } else {
        try {
            $pdo = get_db_connection();
            $stmt = $pdo->prepare('SELECT * FROM users WHERE LOWER(username) = LOWER(:username) LIMIT 1');
            $stmt->execute([':username' => $usernameValue]);
            $user = $stmt->fetch();

            if ($user) {
                $user = clear_stale_lockout_if_expired($pdo, $user);

                if ($user['account_status'] === 'disabled') {
                    log_login_attempt($pdo, (int) $user['id'], $usernameValue, false, 'account_disabled', false);
                    $errors[] = 'This account has been disabled. Please contact an administrator.';
                } elseif (!empty($user['locked_until']) && strtotime((string) $user['locked_until']) > time()) {
                    log_login_attempt($pdo, (int) $user['id'], $usernameValue, false, 'account_locked', false);
                    $remaining = format_remaining_lockout((string) $user['locked_until']);
                    $errors[] = 'Your account is temporarily locked due to multiple unsuccessful login attempts. Remaining lockout period: ' . $remaining . '.';
                } elseif (password_verify($password, (string) $user['password_hash'])) {
                    // Successful authentication
                    $resetStmt = $pdo->prepare(
                        'UPDATE users
                         SET failed_attempts = 0, locked_until = NULL, account_status = "active", last_login_at = NOW()
                         WHERE id = :id'
                    );
                    $resetStmt->execute([':id' => (int) $user['id']]);

                    log_login_attempt($pdo, (int) $user['id'], (string) $user['username'], true, null, false);

                    $expired = is_password_expired($user);
                    establish_user_session($pdo, $user, $expired);

                    if ($expired) {
                        set_flash('warning', 'Your password has expired (' . PASSWORD_EXPIRY_DAYS . '-day policy). Please set a new password to continue.');
                        redirect_to('auth/change_password.php');
                    }

                    set_flash('success', 'Welcome back, ' . $user['full_name'] . '.');
                    redirect_to('dashboard/index.php');
                } else {
                    // Wrong password for an existing user: increment counter, lock on 3rd attempt, email on every failure
                    $newAttempts = (int) $user['failed_attempts'] + 1;
                    $shouldLock = $newAttempts >= MAX_LOGIN_ATTEMPTS;
                    $lockedUntil = $shouldLock ? date('Y-m-d 23:59:59') : null;
                    $newStatus = $shouldLock ? 'locked' : 'active';

                    $upd = $pdo->prepare(
                        'UPDATE users
                         SET failed_attempts = :attempts, locked_until = :locked_until, account_status = :status
                         WHERE id = :id'
                    );
                    $upd->execute([
                        ':attempts' => $newAttempts,
                        ':locked_until' => $lockedUntil,
                        ':status' => $newStatus,
                        ':id' => (int) $user['id'],
                    ]);

                    $timestampIst = date('d M Y, h:i:s A');
                    $mailResult = send_failed_login_alert(
                        (string) $user['email'],
                        (string) $user['full_name'],
                        (string) $user['username'],
                        $timestampIst,
                        get_client_ip(),
                        $newAttempts,
                        $shouldLock
                    );

                    log_login_attempt(
                        $pdo,
                        (int) $user['id'],
                        $usernameValue,
                        false,
                        $shouldLock ? 'invalid_password_locked' : 'invalid_password',
                        $mailResult['ok']
                    );

                    if ($shouldLock && $lockedUntil !== null) {
                        $errors[] = 'Maximum unsuccessful login attempts (' . MAX_LOGIN_ATTEMPTS . ') reached. Your account is locked for the rest of today. Remaining lockout period: ' . format_remaining_lockout($lockedUntil) . '.';
                    } else {
                        $errors[] = 'Invalid username or password.';
                    }

                    if (!$mailResult['ok'] && APP_ENV === 'development' && $mailResult['error'] !== null) {
                        set_flash('warning', 'Security email notification was not sent: ' . $mailResult['error']);
                    }
                }
            } else {
                // Unknown username: log attempt and return generic error
                log_login_attempt($pdo, null, $usernameValue, false, 'invalid_credentials', false);
                $errors[] = 'Invalid username or password.';

                if (APP_ENV === 'development' && (!ensure_phpmailer_loaded() || !is_smtp_configured())) {
                    set_flash('warning', 'Development note: SMTP / PHPMailer is not yet configured for security alert emails.');
                }
            }
        } catch (Throwable $e) {
            error_log('Login error: ' . $e->getMessage());
            $errors[] = APP_ENV === 'development'
                ? 'Authentication error: ' . $e->getMessage()
                : 'Unable to sign in right now. Please try again.';
        }
    }
}

$pageTitle = 'Sign In';
require_once dirname(__DIR__) . '/includes/header.php';
?>

<section class="auth-layout">
    <div class="auth-card">
        <div class="card-header">
            <span class="badge badge-navy">Account Sign In</span>
            <h1>Sign In to <?php echo e(APP_NAME); ?></h1>
            <p class="muted">Enter your username and password to access your protected dashboard.</p>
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

        <form method="post" action="<?php echo e(app_url('auth/login.php')); ?>" class="auth-form" id="loginForm" novalidate>
            <?php echo csrf_field(); ?>

            <div class="form-group">
                <label for="username">Username</label>
                <input type="text" id="username" name="username" value="<?php echo e($usernameValue); ?>"
                       required autocomplete="username" placeholder="Enter your username">
            </div>

            <div class="form-group">
                <div class="label-row">
                    <label for="password">Password</label>
                    <a class="inline-link" href="<?php echo e(app_url('auth/forgot_password.php')); ?>">Forgot Password?</a>
                </div>
                <div class="password-field">
                    <input type="password" id="password" name="password" required autocomplete="current-password" placeholder="Enter your password">
                    <button type="button" class="toggle-password" data-target="password" aria-label="Show password">Show</button>
                </div>
            </div>

            <button type="submit" class="btn btn-primary btn-block btn-lg">Sign In</button>
        </form>

        <div class="divider"><span>New to <?php echo e(APP_NAME); ?>?</span></div>

        <a class="btn btn-outline btn-block" href="<?php echo e(app_url('auth/register.php')); ?>">Create a New Account</a>
    </div>
</section>

<?php require_once dirname(__DIR__) . '/includes/footer.php'; ?>
