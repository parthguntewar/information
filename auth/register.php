<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/includes/auth.php';

send_security_headers(true);
start_secure_session();

if (current_authenticated_user(true) !== null) {
    redirect_to('dashboard/index.php');
}

$errors = [];
$form = [
    'full_name' => '',
    'username' => '',
    'email' => '',
    'phone' => '',
    'aadhaar_number' => '',
    'bank_account_number' => '',
];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    require_valid_csrf();

    $form['full_name'] = trim((string) ($_POST['full_name'] ?? ''));
    $form['username'] = trim((string) ($_POST['username'] ?? ''));
    $form['email'] = strtolower(trim((string) ($_POST['email'] ?? '')));
    $form['phone'] = preg_replace('/\D+/', '', (string) ($_POST['phone'] ?? '')) ?? '';
    $form['aadhaar_number'] = preg_replace('/\D+/', '', (string) ($_POST['aadhaar_number'] ?? '')) ?? '';
    $form['bank_account_number'] = preg_replace('/\D+/', '', (string) ($_POST['bank_account_number'] ?? '')) ?? '';

    $password = (string) ($_POST['password'] ?? '');
    $confirmPassword = (string) ($_POST['confirm_password'] ?? '');

    if ($form['full_name'] === '' || strlen($form['full_name']) < 2 || strlen($form['full_name']) > 120) {
        $errors[] = 'Full name must be between 2 and 120 characters.';
    } elseif (!preg_match("/^[A-Za-z][A-Za-z\s.'-]{1,119}$/", $form['full_name'])) {
        $errors[] = 'Full name may only contain letters, spaces, periods, hyphens, and apostrophes.';
    }

    if (!preg_match('/^[A-Za-z0-9_]{4,30}$/', $form['username'])) {
        $errors[] = 'Username must be 4 to 30 characters and contain only letters, numbers, or underscores.';
    }

    if (!filter_var($form['email'], FILTER_VALIDATE_EMAIL) || strlen($form['email']) > 191) {
        $errors[] = 'Please enter a valid email address.';
    }

    if (!preg_match('/^[0-9]{10}$/', $form['phone'])) {
        $errors[] = 'Phone number must be a valid 10-digit number.';
    }

    if (!preg_match('/^[0-9]{12}$/', $form['aadhaar_number'])) {
        $errors[] = 'Aadhaar number must be exactly 12 digits (synthetic demonstration data only).';
    }

    if (!preg_match('/^[0-9]{9,18}$/', $form['bank_account_number'])) {
        $errors[] = 'Bank account number must be between 9 and 18 digits (synthetic demonstration data only).';
    }

    $passwordErrors = validate_password_policy($password, $confirmPassword, $form['username'], true);
    $errors = array_merge($errors, $passwordErrors);

    if (empty($errors)) {
        try {
            $pdo = get_db_connection();

            $dupStmt = $pdo->prepare(
                'SELECT username, email FROM users WHERE LOWER(username) = LOWER(:username) OR LOWER(email) = LOWER(:email) LIMIT 1'
            );
            $dupStmt->execute([
                ':username' => $form['username'],
                ':email' => $form['email'],
            ]);
            $existing = $dupStmt->fetch();

            if ($existing) {
                if (strcasecmp((string) $existing['username'], $form['username']) === 0) {
                    $errors[] = 'That username is already taken. Please choose another.';
                }
                if (strcasecmp((string) $existing['email'], $form['email']) === 0) {
                    $errors[] = 'An account with this email address is already registered.';
                }
            } else {
                $hash = hash_password($password);

                $pdo->beginTransaction();
                $insertUser = $pdo->prepare(
                    'INSERT INTO users (
                        full_name, username, email, phone, aadhaar_number, bank_account_number,
                        password_hash, password_changed_at, account_status, created_at
                     ) VALUES (
                        :full_name, :username, :email, :phone, :aadhaar, :bank_account,
                        :password_hash, NOW(), "active", NOW()
                     )'
                );
                $insertUser->execute([
                    ':full_name' => $form['full_name'],
                    ':username' => $form['username'],
                    ':email' => $form['email'],
                    ':phone' => $form['phone'],
                    ':aadhaar' => $form['aadhaar_number'],
                    ':bank_account' => $form['bank_account_number'],
                    ':password_hash' => $hash,
                ]);

                $newUserId = (int) $pdo->lastInsertId();
                add_password_history($pdo, $newUserId, $hash);
                $pdo->commit();

                set_flash('success', 'Account created successfully! Please sign in with your username and password.');
                redirect_to('auth/login.php');
            }
        } catch (Throwable $e) {
            if (isset($pdo) && $pdo instanceof PDO && $pdo->inTransaction()) {
                $pdo->rollBack();
            }
            error_log('Registration error: ' . $e->getMessage());
            $errors[] = APP_ENV === 'development'
                ? 'Registration failed: ' . $e->getMessage()
                : 'Unable to complete registration right now. Please try again.';
        }
    }
}

$pageTitle = 'Create Account';
require_once dirname(__DIR__) . '/includes/header.php';
?>

<section class="auth-layout">
    <div class="auth-card auth-card-wide">
        <div class="card-header">
            <span class="badge badge-navy">New Account Setup</span>
            <h1>Create Your <?php echo e(APP_NAME); ?> Account</h1>
            <p class="muted">Use fictional/synthetic Aadhaar and bank account numbers for demonstration purposes.</p>
        </div>

        <?php if (!empty($errors)): ?>
            <div class="alert alert-error" role="alert">
                <div>
                    <strong>Please correct the following errors:</strong>
                    <ul class="error-list">
                        <?php foreach ($errors as $err): ?>
                            <li><?php echo e($err); ?></li>
                        <?php endforeach; ?>
                    </ul>
                </div>
            </div>
        <?php endif; ?>

        <form method="post" action="<?php echo e(app_url('auth/register.php')); ?>" class="auth-form" id="registerForm" novalidate>
            <?php echo csrf_field(); ?>

            <div class="form-grid">
                <div class="form-group">
                    <label for="full_name">Full Name</label>
                    <input type="text" id="full_name" name="full_name" value="<?php echo e($form['full_name']); ?>"
                           required minlength="2" maxlength="120" autocomplete="name" placeholder="e.g., Aarav Sharma">
                </div>

                <div class="form-group">
                    <label for="username">Username</label>
                    <input type="text" id="username" name="username" value="<?php echo e($form['username']); ?>"
                           required minlength="4" maxlength="30" pattern="[A-Za-z0-9_]{4,30}"
                           autocomplete="username" placeholder="4-30 chars (letters, numbers, _)">
                </div>

                <div class="form-group">
                    <label for="email">Email Address</label>
                    <input type="email" id="email" name="email" value="<?php echo e($form['email']); ?>"
                           required maxlength="191" autocomplete="email" placeholder="you@example.com">
                </div>

                <div class="form-group">
                    <label for="phone">Phone Number (10 digits)</label>
                    <input type="tel" id="phone" name="phone" value="<?php echo e($form['phone']); ?>"
                           required pattern="[0-9]{10}" maxlength="10" autocomplete="tel" placeholder="9876543210">
                </div>

                <div class="form-group">
                    <label for="aadhaar_number">Aadhaar Number <span class="label-hint">(Synthetic 12 digits)</span></label>
                    <input type="text" id="aadhaar_number" name="aadhaar_number" value="<?php echo e($form['aadhaar_number']); ?>"
                           required pattern="[0-9]{12}" maxlength="12" inputmode="numeric" placeholder="234567890123">
                </div>

                <div class="form-group">
                    <label for="bank_account_number">Bank Account Number <span class="label-hint">(Synthetic 9-18 digits)</span></label>
                    <input type="text" id="bank_account_number" name="bank_account_number" value="<?php echo e($form['bank_account_number']); ?>"
                           required pattern="[0-9]{9,18}" maxlength="18" inputmode="numeric" placeholder="12345678901234">
                </div>
            </div>

            <div class="form-grid">
                <div class="form-group">
                    <label for="password">Password</label>
                    <div class="password-field">
                        <input type="password" id="password" name="password" required minlength="12" maxlength="128"
                               autocomplete="new-password" data-password-strength data-username-source="#username"
                               placeholder="Minimum 12 characters">
                        <button type="button" class="toggle-password" data-target="password" aria-label="Show password">Show</button>
                    </div>
                </div>

                <div class="form-group">
                    <label for="confirm_password">Confirm Password</label>
                    <div class="password-field">
                        <input type="password" id="confirm_password" name="confirm_password" required minlength="12" maxlength="128"
                               autocomplete="new-password" placeholder="Re-enter password">
                        <button type="button" class="toggle-password" data-target="confirm_password" aria-label="Show confirm password">Show</button>
                    </div>
                    <small class="field-feedback" id="confirmMatchFeedback"></small>
                </div>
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

            <button type="submit" class="btn btn-primary btn-block btn-lg">Create Secure Account</button>
        </form>

        <div class="card-footer-links">
            <span>Already have an account?</span>
            <a href="<?php echo e(app_url('auth/login.php')); ?>">Sign In Here</a>
        </div>
    </div>
</section>

<?php require_once dirname(__DIR__) . '/includes/footer.php'; ?>
