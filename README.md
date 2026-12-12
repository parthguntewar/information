# SecureVault — Secure User Authentication & Account Management System

SecureVault is a security-focused PHP 8.2+ and MySQL web application built for local XAMPP deployment. It implements strong password hashing, password expiry and history enforcement, daily account lockout with email security alerts, SMTP OTP-based password recovery, server-side session tracking, and strict server-side masking of sensitive identity and banking details.

---

## Key Features

- **Account Registration (`auth/register.php`)**:
  - Validates full name, unique username, unique email, 10-digit phone number, synthetic 12-digit Aadhaar number, and synthetic 9–18 digit bank account number.
  - Hashes passwords using `PASSWORD_ARGON2ID` (with automatic fallback to `PASSWORD_DEFAULT`).
  - Records the initial password hash in `password_history`.
- **Strong Password Validation (`includes/functions.php`, `assets/js/validation.js`)**:
  - Minimum 12 characters, no spaces, at least one uppercase letter, lowercase letter, digit, and special character, and must not contain the username.
  - Live client-side password strength indicator and requirement checklist.
- **Login & Daily Account Lockout (`auth/login.php`)**:
  - Tracks unsuccessful login attempts server-side in MySQL (`users` & `login_attempts`).
  - Locks the account until the end of the current calendar day (`23:59:59 IST`) after 3 failed attempts and displays the remaining lockout duration.
  - Sends an email security alert via PHPMailer for every unsuccessful login attempt.
  - Uses generic authentication errors so attackers cannot tell whether the username or password was wrong.
- **Password Expiry & Password History (`auth/change_password.php`, `auth/reset_password.php`)**:
  - Configurable password expiry (`PASSWORD_EXPIRY_DAYS=180` in `.env`, changeable to `90` or any value).
  - Redirects users with expired passwords to `auth/change_password.php` and blocks dashboard access until updated.
  - Enforces a 5-password history check (`PASSWORD_HISTORY_LIMIT=5`) across both voluntary changes and OTP resets.
- **Forgot Password via Email OTP (`auth/forgot_password.php`, `auth/verify_otp.php`, `auth/reset_password.php`)**:
  - Generates a cryptographically secure 6-digit OTP (`random_int()`), hashes it before storing in `password_reset_tokens`, and sends it via PHPMailer SMTP.
  - 10-minute OTP expiration, 5-attempt verification limit, 60-second resend cooldown, and single-use enforcement.
  - Invalidates all active sessions in `user_sessions` and sends a confirmation email upon reset.
- **Protected Masked Dashboard (`dashboard/index.php`)**:
  - Inaccessible without active authentication and a valid non-expired session.
  - Masks sensitive data server-side before HTML rendering:
    - Phone: `98XXXXXX21`
    - Aadhaar: `XXXX XXXX 1234`
    - Bank Account: `XXXXXXXXXX1234`
    - Email: `pa****@gmail.com`
  - Prevents cached back-button exposure with `Cache-Control: no-store`.

---

## Technology Stack

- **Backend**: PHP 8.2+ (PDO MySQL, native sessions)
- **Database**: MySQL / MariaDB (`securevault_db`)
- **Frontend**: HTML5, CSS3, Vanilla JavaScript
- **Email**: PHPMailer (`^6.9`) over SMTP
- **Dependency Management**: Composer

---

## Installation & XAMPP Setup

### 1. Place Project in XAMPP `htdocs`
Copy or move this project folder into your XAMPP web root, for example:
```text
C:\xampp\htdocs\securevault\
```

### 2. Install Composer Dependencies (PHPMailer)
Open a terminal in the project root and run:
```bash
composer install
```
This creates the `vendor/` directory and installs `phpmailer/phpmailer`.

### 3. Start Apache & MySQL in XAMPP
Open **XAMPP Control Panel** and start:
- **Apache**
- **MySQL**

### 4. Create the MySQL Database & Tables
1. Open phpMyAdmin at `http://localhost/phpmyadmin` (or use the MySQL CLI).
2. Import [`database/database.sql`](database/database.sql):
   - Via phpMyAdmin: **Import** &rarr; choose `database/database.sql` &rarr; **Go**.
   - Via CLI:
     ```bash
     mysql -u root < database/database.sql
     ```
This creates `securevault_db` and the five tables: `users`, `login_attempts`, `password_history`, `password_reset_tokens`, and `user_sessions`.

### 5. Configure Environment Variables (`.env`)
Copy `.env.example` to `.env`:
```bash
copy .env.example .env
```
Update `.env` with your MySQL and Gmail SMTP settings:
```dotenv
APP_ENV=development
APP_TIMEZONE=Asia/Kolkata
PASSWORD_EXPIRY_DAYS=180

DB_HOST=127.0.0.1
DB_PORT=3306
DB_NAME=securevault_db
DB_USER=root
DB_PASS=

SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_ENCRYPTION=tls
SMTP_USERNAME=your-email@gmail.com
SMTP_PASSWORD=your-16-char-app-password
SMTP_FROM_EMAIL=your-email@gmail.com
SMTP_FROM_NAME="SecureVault Security"
```

#### Gmail App Password Setup
1. Enable **2-Step Verification** on your Google Account.
2. Go to **Google Account &rarr; Security &rarr; App Passwords**.
3. Generate a 16-character App Password for **Mail**.
4. Paste that 16-character password into `SMTP_PASSWORD` in `.env` (never use your regular Gmail password, and never commit `.env` to Git).

### 6. Run the Application
Visit:
```text
http://localhost/securevault/
```
*(Or if running with PHP's built-in server from the project root: `php -S localhost:8000` and visit `http://localhost:8000/`.)*

---

## Project Structure

```text
securevault/
├── config/
│   ├── database.php          # .env loader, timezone, policy constants, PDO singleton
│   ├── email.php             # PHPMailer SMTP wrapper and security email templates
│   └── session.php           # Hardened PHP session settings and security headers
├── includes/
│   ├── auth.php              # Session validation, lockout, OTP issuance, password history
│   ├── csrf.php              # CSRF token generation and verification
│   ├── functions.php         # URL helpers, password policy, masking helpers, flash messages
│   ├── header.php            # Shared navigation bar and toast notifications
│   └── footer.php            # Shared footer and JS loader
├── assets/
│   ├── css/style.css         # Navy & white banking-style responsive stylesheet
│   └── js/validation.js      # Password visibility toggles, strength meter, OTP cooldown
├── auth/
│   ├── register.php          # Account creation with synthetic Aadhaar & bank validation
│   ├── login.php             # Username/password login, 3-attempt lockout, alert emails
│   ├── logout.php            # CSRF-protected POST logout & session revocation
│   ├── forgot_password.php   # Email OTP request with generic responses
│   ├── verify_otp.php        # 6-digit OTP verification, attempt cap & resend timer
│   ├── reset_password.php    # Password reset with 5-password history & session revocation
│   └── change_password.php   # Voluntary and forced-expiry password rotation
├── dashboard/
│   └── index.php             # Protected dashboard displaying masked PII & audit logs
├── database/
│   └── database.sql          # Full MySQL schema (5 tables with FKs and indexes)
├── .env.example
├── .gitignore
├── .htaccess
├── composer.json
├── index.php
└── README.md
```

---

## Security Mechanisms Explained

1. **Password Hashing**: Uses `PASSWORD_ARGON2ID` (if compiled into PHP) or `PASSWORD_DEFAULT` (Bcrypt) via `password_hash()`. Plaintext passwords are never stored.
2. **SQL Injection Prevention**: Every query uses PDO prepared statements with `ATTR_EMULATE_PREPARES => false`.
3. **XSS & Clickjacking Prevention**: All dynamic output is escaped with `htmlspecialchars(..., ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')`. Responses include `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and a strict `Content-Security-Policy`.
4. **CSRF Protection**: All state-changing forms (`register`, `login`, `logout`, `forgot_password`, `verify_otp`, `reset_password`, `change_password`) validate a `random_bytes(32)` per-session CSRF token via `hash_equals()`.
5. **Session Hardening & Invalidation**: Uses `HttpOnly`, `SameSite=Lax`, strict mode, `session_regenerate_id(true)` on login/password change, 15-minute inactivity timeout, `Cache-Control: no-store` on pages, and a `user_sessions` table so password resets immediately revoke all existing sessions.
6. **Account Lockout & Email Alerting**: Lockouts are tracked in MySQL (`Asia/Kolkata`) and persist across browser refreshes until midnight (`23:59:59`). Every failed attempt on a valid account triggers an SMTP alert email.
7. **OTP Security**: 6-digit OTPs are generated via `random_int()`, hashed before storage, expire in 10 minutes, enforce a 5-attempt cap and 60-second resend cooldown, and are invalidated immediately after use.
8. **Server-Side Data Masking**: Raw Aadhaar, phone, email, and bank account numbers are masked in PHP before generating HTML; unmasked values are never placed in DOM attributes or JavaScript variables.

---

## Demonstration Notice

Only enter **synthetic/fictional** Aadhaar and bank account numbers when creating test accounts (e.g., Aadhaar `234567890123`, Bank Account `12345678901234`, Phone `9876543210`).
