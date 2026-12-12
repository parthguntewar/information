<?php
declare(strict_types=1);

/**
 * Shared HTML Header Layout
 * Expected variables:
 *   $pageTitle (string)
 *   $activeUser (?array) - set on authenticated views only
 *   $hideNavActions (bool) - optional
 */
$pageTitle = $pageTitle ?? APP_NAME;
$activeUser = $activeUser ?? null;
$hideNavActions = $hideNavActions ?? false;
$flashes = consume_flashes();
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?php echo e($pageTitle . ' | ' . APP_NAME); ?></title>
    <link rel="stylesheet" href="<?php echo e(app_url('assets/css/style.css')); ?>">
</head>
<body>
    <header class="topbar">
        <div class="container topbar-inner">
            <a class="brand" href="<?php echo e($activeUser ? app_url('dashboard/index.php') : app_url('index.php')); ?>">
                <span class="brand-mark" aria-hidden="true">SV</span>
                <span class="brand-text">
                    <strong><?php echo e(APP_NAME); ?></strong>
                    <small>Security &amp; Identity Portal</small>
                </span>
            </a>

            <?php if (!$hideNavActions): ?>
                <nav class="topbar-nav" aria-label="Primary Navigation">
                    <?php if ($activeUser !== null): ?>
                        <span class="nav-user">Signed in as <strong><?php echo e($activeUser['username']); ?></strong></span>
                        <a class="btn btn-outline btn-sm" href="<?php echo e(app_url('dashboard/index.php')); ?>">Dashboard</a>
                        <a class="btn btn-outline btn-sm" href="<?php echo e(app_url('auth/change_password.php')); ?>">Change Password</a>
                        <form class="inline-form" method="post" action="<?php echo e(app_url('auth/logout.php')); ?>">
                            <?php echo csrf_field(); ?>
                            <button type="submit" class="btn btn-danger btn-sm">Logout</button>
                        </form>
                    <?php else: ?>
                        <a class="btn btn-outline btn-sm" href="<?php echo e(app_url('auth/login.php')); ?>">Sign In</a>
                        <a class="btn btn-primary btn-sm" href="<?php echo e(app_url('auth/register.php')); ?>">Create Account</a>
                    <?php endif; ?>
                </nav>
            <?php endif; ?>
        </div>
    </header>

    <main class="main-content">
        <div class="container">
            <?php if (!empty($flashes)): ?>
                <div class="toast-stack" id="toastStack" aria-live="polite">
                    <?php foreach ($flashes as $flash): ?>
                        <?php
                            $type = in_array($flash['type'], ['success', 'error', 'warning', 'info'], true)
                                ? $flash['type']
                                : 'info';
                        ?>
                        <div class="alert alert-<?php echo e($type); ?> toast-item" role="alert">
                            <span><?php echo e($flash['message']); ?></span>
                            <button type="button" class="toast-close" aria-label="Dismiss notification">&times;</button>
                        </div>
                    <?php endforeach; ?>
                </div>
            <?php endif; ?>
