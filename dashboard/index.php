<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/includes/auth.php';

send_security_headers(true);
start_secure_session();

$activeUser = require_authenticated_user(false);

$maskedEmail = mask_email((string) $activeUser['email']);
$maskedPhone = mask_phone((string) $activeUser['phone']);
$maskedAadhaar = mask_aadhaar((string) $activeUser['aadhaar_number']);
$maskedBankAccount = mask_bank_account((string) $activeUser['bank_account_number']);

$passwordChangedAt = (string) $activeUser['password_changed_at'];
$expiryTimestamp = get_password_expiry_timestamp($passwordChangedAt);
$expiryFormatted = date('d M Y, h:i A', $expiryTimestamp) . ' IST';
$daysRemaining = get_days_until_expiry($activeUser);

$recentAttempts = [];
try {
    $pdo = get_db_connection();
    $histStmt = $pdo->prepare(
        'SELECT attempted_at, ip_address, was_successful, failure_reason
         FROM login_attempts
         WHERE user_id = :uid
         ORDER BY attempted_at DESC, id DESC
         LIMIT 5'
    );
    $histStmt->execute([':uid' => (int) $activeUser['id']]);
    $recentAttempts = $histStmt->fetchAll();
} catch (Throwable $e) {
    error_log('Dashboard audit query error: ' . $e->getMessage());
}

$pageTitle = 'Account Dashboard';
require_once dirname(__DIR__) . '/includes/header.php';
?>

<section class="dashboard-header">
    <div>
        <span class="badge badge-success">Authenticated Session</span>
        <h1>Welcome, <?php echo e((string) $activeUser['full_name']); ?></h1>
        <p class="muted">
            Your identity and financial account details are protected with server-side masking.
            Full Aadhaar, phone, and bank numbers are never exposed in page output.
        </p>
    </div>
    <div class="dashboard-actions">
        <a class="btn btn-outline" href="<?php echo e(app_url('auth/change_password.php')); ?>">Change Password</a>
        <form class="inline-form" method="post" action="<?php echo e(app_url('auth/logout.php')); ?>">
            <?php echo csrf_field(); ?>
            <button type="submit" class="btn btn-danger">Logout</button>
        </form>
    </div>
</section>

<section class="dashboard-grid">
    <article class="panel">
        <div class="panel-header">
            <h2>Account Details (Masked)</h2>
            <span class="pill pill-navy">Server-Side Protected</span>
        </div>

        <dl class="detail-list">
            <div class="detail-row">
                <dt>Full Name</dt>
                <dd><?php echo e((string) $activeUser['full_name']); ?></dd>
            </div>
            <div class="detail-row">
                <dt>Username</dt>
                <dd class="mono"><?php echo e((string) $activeUser['username']); ?></dd>
            </div>
            <div class="detail-row">
                <dt>Email Address</dt>
                <dd class="mono masked-value"><?php echo e($maskedEmail); ?></dd>
            </div>
            <div class="detail-row">
                <dt>Phone Number</dt>
                <dd class="mono masked-value"><?php echo e($maskedPhone); ?></dd>
            </div>
            <div class="detail-row">
                <dt>Aadhaar Number <small>(Demo)</small></dt>
                <dd class="mono masked-value"><?php echo e($maskedAadhaar); ?></dd>
            </div>
            <div class="detail-row">
                <dt>Bank Account Number <small>(Demo)</small></dt>
                <dd class="mono masked-value"><?php echo e($maskedBankAccount); ?></dd>
            </div>
            <div class="detail-row">
                <dt>Account Creation Date</dt>
                <dd><?php echo e(format_ist_datetime((string) $activeUser['created_at'])); ?></dd>
            </div>
        </dl>
    </article>

    <article class="panel">
        <div class="panel-header">
            <h2>Security Status</h2>
            <span class="pill <?php echo $daysRemaining <= 15 ? 'pill-warning' : 'pill-success'; ?>">
                <?php echo e(ucfirst((string) $activeUser['account_status'])); ?>
            </span>
        </div>

        <dl class="detail-list">
            <div class="detail-row">
                <dt>Account Status</dt>
                <dd><strong class="status-text status-active"><?php echo e(ucfirst((string) $activeUser['account_status'])); ?></strong></dd>
            </div>
            <div class="detail-row">
                <dt>Last Successful Login</dt>
                <dd><?php echo e(format_ist_datetime($activeUser['last_login_at'] !== null ? (string) $activeUser['last_login_at'] : null)); ?></dd>
            </div>
            <div class="detail-row">
                <dt>Password Last Changed</dt>
                <dd><?php echo e(format_ist_datetime($passwordChangedAt)); ?></dd>
            </div>
            <div class="detail-row">
                <dt>Password Expiry Date</dt>
                <dd>
                    <?php echo e($expiryFormatted); ?>
                    <span class="sub-badge">(<?php echo $daysRemaining; ?> day<?php echo $daysRemaining === 1 ? '' : 's'; ?> left)</span>
                </dd>
            </div>
            <div class="detail-row">
                <dt>Session Policy</dt>
                <dd>Auto-logout after <?php echo (int) (SESSION_TIMEOUT_SECONDS / 60); ?> minutes of inactivity</dd>
            </div>
            <div class="detail-row">
                <dt>Password History Guard</dt>
                <dd>Last <?php echo PASSWORD_HISTORY_LIMIT; ?> passwords blocked from reuse</dd>
            </div>
        </dl>
    </article>
</section>

<section class="panel audit-panel">
    <div class="panel-header">
        <h2>Recent Sign-In Activity</h2>
        <span class="pill pill-muted">Latest 5 Events</span>
    </div>

    <?php if (empty($recentAttempts)): ?>
        <p class="muted">No sign-in activity recorded yet.</p>
    <?php else: ?>
        <div class="table-responsive">
            <table class="data-table">
                <thead>
                    <tr>
                        <th>Date &amp; Time (IST)</th>
                        <th>IP Address</th>
                        <th>Outcome</th>
                        <th>Details</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($recentAttempts as $attempt): ?>
                        <tr>
                            <td><?php echo e(format_ist_datetime((string) $attempt['attempted_at'])); ?></td>
                            <td class="mono"><?php echo e((string) $attempt['ip_address']); ?></td>
                            <td>
                                <?php if ((int) $attempt['was_successful'] === 1): ?>
                                    <span class="pill pill-success">Success</span>
                                <?php else: ?>
                                    <span class="pill pill-danger">Failed</span>
                                <?php endif; ?>
                            </td>
                            <td><?php echo e((int) $attempt['was_successful'] === 1 ? 'Authenticated' : (string) ($attempt['failure_reason'] ?? 'Rejected')); ?></td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>
</section>

<?php require_once dirname(__DIR__) . '/includes/footer.php'; ?>
