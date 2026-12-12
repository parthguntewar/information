<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/auth.php';

send_security_headers(true);
start_secure_session();

$activeUser = current_authenticated_user(true);
if ($activeUser !== null) {
    if (!empty($_SESSION['password_expired']) || is_password_expired($activeUser)) {
        redirect_to('auth/change_password.php');
    }
    redirect_to('dashboard/index.php');
}

$pageTitle = 'Welcome';
require_once __DIR__ . '/includes/header.php';
?>

<section class="hero-card">
    <div class="hero-content">
        <span class="badge badge-navy">Financial-Grade Authentication Portal</span>
        <h1>Protect Your Identity &amp; Account Data with <?php echo e(APP_NAME); ?></h1>
        <p class="lead">
            <?php echo e(APP_NAME); ?> safeguards sensitive identity records using Argon2id/Bcrypt password hashing,
            180-day password rotation, server-side lockout enforcement, email OTP verification, and masked data rendering.
        </p>

        <div class="hero-actions">
            <a class="btn btn-primary btn-lg" href="<?php echo e(app_url('auth/register.php')); ?>">Create New Account</a>
            <a class="btn btn-outline btn-lg" href="<?php echo e(app_url('auth/login.php')); ?>">Sign In to Existing Account</a>
        </div>

        <p class="helper-note">
            All personal, Aadhaar, and bank account records remain completely locked and inaccessible until you authenticate.
        </p>
    </div>

    <div class="hero-features">
        <div class="feature-item">
            <h3>Strict Access Control</h3>
            <p>Zero personal data is exposed before login. Sessions expire automatically after <?php echo (int) (SESSION_TIMEOUT_SECONDS / 60); ?> minutes of inactivity.</p>
        </div>
        <div class="feature-item">
            <h3>Brute-Force Protection</h3>
            <p>Accounts lock until midnight IST after <?php echo MAX_LOGIN_ATTEMPTS; ?> failed attempts, with real-time security alert emails.</p>
        </div>
        <div class="feature-item">
            <h3>Password Lifecycle Policy</h3>
            <p>12+ character policy with <?php echo PASSWORD_EXPIRY_DAYS; ?>-day expiration and <?php echo PASSWORD_HISTORY_LIMIT; ?>-password reuse prevention.</p>
        </div>
        <div class="feature-item">
            <h3>Server-Side Data Masking</h3>
            <p>Aadhaar, phone, email, and account numbers are masked on the server before reaching the browser.</p>
        </div>
    </div>
</section>

<?php require_once __DIR__ . '/includes/footer.php'; ?>
