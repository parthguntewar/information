<?php
declare(strict_types=1);

require_once __DIR__ . '/database.php';

/**
 * Email / SMTP Configuration and PHPMailer Wrapper
 */

/**
 * Check whether SMTP credentials appear configured.
 */
function is_smtp_configured(): bool
{
    $host = env_val('SMTP_HOST', '');
    $user = env_val('SMTP_USERNAME', '');
    $pass = env_val('SMTP_PASSWORD', '');

    if ($host === '' || $user === '' || $pass === '') {
        return false;
    }
    if (str_contains($user, 'your-email@') || str_contains($pass, 'your-16-char-app-password')) {
        return false;
    }

    return true;
}

/**
 * Load Composer autoloader for PHPMailer if installed.
 */
function ensure_phpmailer_loaded(): bool
{
    if (class_exists(\PHPMailer\PHPMailer\PHPMailer::class)) {
        return true;
    }

    $autoloadPath = BASE_PATH . DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR . 'autoload.php';
    if (is_file($autoloadPath)) {
        require_once $autoloadPath;
    }

    return class_exists(\PHPMailer\PHPMailer\PHPMailer::class);
}

/**
 * Send an HTML + Plaintext email using PHPMailer and SMTP.
 *
 * @return array{ok: bool, error: ?string}
 */
function send_security_email(string $toEmail, string $toName, string $subject, string $htmlBody, string $altBody): array
{
    if (!ensure_phpmailer_loaded()) {
        $msg = 'PHPMailer is not installed. Run "composer install" in the project root to install dependencies.';
        error_log('[SecureVault Email Error] ' . $msg);
        return [
            'ok' => false,
            'error' => APP_ENV === 'development' ? $msg : 'Email service is temporarily unavailable.',
        ];
    }

    if (!is_smtp_configured()) {
        $msg = 'SMTP is not configured. Copy .env.example to .env and set valid SMTP_HOST, SMTP_USERNAME, and SMTP_PASSWORD (Gmail App Password).';
        error_log('[SecureVault Email Error] ' . $msg);
        return [
            'ok' => false,
            'error' => APP_ENV === 'development' ? $msg : 'Email service is temporarily unavailable.',
        ];
    }

    $mail = new \PHPMailer\PHPMailer\PHPMailer(true);

    try {
        $mail->isSMTP();
        $mail->Host = env_val('SMTP_HOST', 'smtp.gmail.com');
        $mail->SMTPAuth = true;
        $mail->Username = env_val('SMTP_USERNAME');
        $mail->Password = env_val('SMTP_PASSWORD');

        $encryption = strtolower(env_val('SMTP_ENCRYPTION', 'tls'));
        if ($encryption === 'ssl' || $encryption === 'smtps') {
            $mail->SMTPSecure = \PHPMailer\PHPMailer\PHPMailer::ENCRYPTION_SMTPS;
            $mail->Port = (int) env_val('SMTP_PORT', '465');
        } else {
            $mail->SMTPSecure = \PHPMailer\PHPMailer\PHPMailer::ENCRYPTION_STARTTLS;
            $mail->Port = (int) env_val('SMTP_PORT', '587');
        }

        $mail->CharSet = 'UTF-8';
        $fromEmail = env_val('SMTP_FROM_EMAIL', env_val('SMTP_USERNAME'));
        $fromName = env_val('SMTP_FROM_NAME', APP_NAME . ' Security');

        $mail->setFrom($fromEmail, $fromName);
        $mail->addAddress($toEmail, $toName);

        $mail->isHTML(true);
        $mail->Subject = $subject;
        $mail->Body = $htmlBody;
        $mail->AltBody = $altBody;

        $mail->send();
        return ['ok' => true, 'error' => null];
    } catch (\PHPMailer\PHPMailer\Exception $e) {
        error_log('[SecureVault SMTP Failure] ' . $e->getMessage());
        return [
            'ok' => false,
            'error' => APP_ENV === 'development'
                ? 'SMTP send failed: ' . $e->getMessage()
                : 'Unable to send security email at this time.',
        ];
    }
}

/**
 * Send failed login alert email.
 *
 * @return array{ok: bool, error: ?string}
 */
function send_failed_login_alert(string $toEmail, string $toName, string $username, string $timestamp, string $ipAddress, int $attemptCount, bool $isLocked): array
{
    $safeName = htmlspecialchars($toName, ENT_QUOTES, 'UTF-8');
    $safeUser = htmlspecialchars($username, ENT_QUOTES, 'UTF-8');
    $safeTime = htmlspecialchars($timestamp, ENT_QUOTES, 'UTF-8');
    $safeIp = htmlspecialchars($ipAddress, ENT_QUOTES, 'UTF-8');

    $lockNotice = $isLocked
        ? '<p style="color:#b91c1c;font-weight:600;">Your account has been temporarily locked until 11:59 PM IST today due to 3 unsuccessful login attempts.</p>'
        : "<p>Failed attempt count today: <strong>{$attemptCount} of " . MAX_LOGIN_ATTEMPTS . '</strong>.</p>';

    $subject = '[' . APP_NAME . '] Unsuccessful Login Attempt Alert';
    $html = <<<HTML
<div style="font-family:Segoe UI,Arial,sans-serif;max-width:560px;margin:0 auto;border:1px solid #dbe2ea;border-radius:8px;overflow:hidden;">
  <div style="background:#0f2744;color:#ffffff;padding:18px 24px;">
    <h2 style="margin:0;font-size:18px;">SecureVault Security Alert</h2>
  </div>
  <div style="padding:24px;color:#1e293b;line-height:1.6;">
    <p>Hello {$safeName},</p>
    <p>An unsuccessful login attempt was detected on your SecureVault account.</p>
    <table style="width:100%;border-collapse:collapse;margin:16px 0;background:#f8fafc;">
      <tr><td style="padding:8px 12px;border:1px solid #e2e8f0;font-weight:600;">Attempted Username</td><td style="padding:8px 12px;border:1px solid #e2e8f0;">{$safeUser}</td></tr>
      <tr><td style="padding:8px 12px;border:1px solid #e2e8f0;font-weight:600;">Date &amp; Time (IST)</td><td style="padding:8px 12px;border:1px solid #e2e8f0;">{$safeTime}</td></tr>
      <tr><td style="padding:8px 12px;border:1px solid #e2e8f0;font-weight:600;">IP Address</td><td style="padding:8px 12px;border:1px solid #e2e8f0;">{$safeIp}</td></tr>
    </table>
    {$lockNotice}
    <p>If this was not you, please reset your password immediately and review your account security.</p>
  </div>
</div>
HTML;

    $alt = "SecureVault Security Alert\n\n"
        . "Hello {$toName},\n"
        . "An unsuccessful login attempt was recorded.\n"
        . "Attempted Username: {$username}\n"
        . "Date & Time (IST): {$timestamp}\n"
        . "IP Address: {$ipAddress}\n"
        . ($isLocked ? "Your account has been locked until midnight today.\n" : "Attempt {$attemptCount} of " . MAX_LOGIN_ATTEMPTS . ".\n")
        . "If this was not you, please change your password immediately to secure your account.";

    return send_security_email($toEmail, $toName, $subject, $html, $alt);
}

/**
 * Send 6-digit password reset OTP email.
 *
 * @return array{ok: bool, error: ?string}
 */
function send_otp_email(string $toEmail, string $toName, string $otp): array
{
    $safeName = htmlspecialchars($toName, ENT_QUOTES, 'UTF-8');
    $safeOtp = htmlspecialchars($otp, ENT_QUOTES, 'UTF-8');
    $minutes = OTP_EXPIRY_MINUTES;

    $subject = '[' . APP_NAME . '] Password Reset Verification Code';
    $html = <<<HTML
<div style="font-family:Segoe UI,Arial,sans-serif;max-width:560px;margin:0 auto;border:1px solid #dbe2ea;border-radius:8px;overflow:hidden;">
  <div style="background:#0f2744;color:#ffffff;padding:18px 24px;">
    <h2 style="margin:0;font-size:18px;">SecureVault Password Reset</h2>
  </div>
  <div style="padding:24px;color:#1e293b;line-height:1.6;">
    <p>Hello {$safeName},</p>
    <p>Use the one-time verification code below to reset your password:</p>
    <div style="text-align:center;margin:20px 0;padding:16px;background:#f1f5f9;border:1px dashed #0f2744;border-radius:6px;">
      <span style="font-size:28px;font-weight:700;letter-spacing:6px;color:#0f2744;">{$safeOtp}</span>
    </div>
    <p>This code expires in <strong>{$minutes} minutes</strong> and can only be used once.</p>
    <p>If you did not request a password reset, you can safely ignore this email and ensure your account remains secure.</p>
  </div>
</div>
HTML;

    $alt = "SecureVault Password Reset\n\nHello {$toName},\nYour verification code is: {$otp}\nThis code expires in {$minutes} minutes.\nIf you did not request this, ignore this email.";

    return send_security_email($toEmail, $toName, $subject, $html, $alt);
}

/**
 * Send password-reset confirmation email.
 *
 * @return array{ok: bool, error: ?string}
 */
function send_password_reset_confirmation(string $toEmail, string $toName, string $timestamp): array
{
    $safeName = htmlspecialchars($toName, ENT_QUOTES, 'UTF-8');
    $safeTime = htmlspecialchars($timestamp, ENT_QUOTES, 'UTF-8');

    $subject = '[' . APP_NAME . '] Password Changed Successfully';
    $html = <<<HTML
<div style="font-family:Segoe UI,Arial,sans-serif;max-width:560px;margin:0 auto;border:1px solid #dbe2ea;border-radius:8px;overflow:hidden;">
  <div style="background:#0f2744;color:#ffffff;padding:18px 24px;">
    <h2 style="margin:0;font-size:18px;">SecureVault Password Updated</h2>
  </div>
  <div style="padding:24px;color:#1e293b;line-height:1.6;">
    <p>Hello {$safeName},</p>
    <p>Your SecureVault account password was successfully reset on <strong>{$safeTime} (IST)</strong>.</p>
    <p>All previously active sessions have been signed out for your security.</p>
    <p>If you did not perform this change, contact support immediately.</p>
  </div>
</div>
HTML;

    $alt = "SecureVault Password Updated\n\nHello {$toName},\nYour password was reset on {$timestamp} (IST). All previous sessions have been invalidated.";

    return send_security_email($toEmail, $toName, $subject, $html, $alt);
}
