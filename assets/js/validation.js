(function () {
    'use strict';

    // Password visibility toggle buttons
    document.querySelectorAll('.toggle-password').forEach(function (btn) {
        btn.addEventListener('click', function () {
            var targetId = btn.getAttribute('data-target');
            var input = targetId ? document.getElementById(targetId) : null;
            if (!input) {
                return;
            }
            var showing = input.type === 'text';
            input.type = showing ? 'password' : 'text';
            btn.textContent = showing ? 'Show' : 'Hide';
            btn.setAttribute('aria-label', showing ? 'Show password' : 'Hide password');
        });
    });

    // Toast dismiss & auto-hide
    document.querySelectorAll('.toast-item').forEach(function (toast) {
        var closeBtn = toast.querySelector('.toast-close');
        if (closeBtn) {
            closeBtn.addEventListener('click', function () {
                toast.remove();
            });
        }
        window.setTimeout(function () {
            if (toast.parentNode) {
                toast.remove();
            }
        }, 7000);
    });

    // Evaluate 7-rule password policy
    function evaluatePassword(password, username) {
        var trimmedUser = (username || '').trim();
        var rules = {
            length: password.length >= 12 && password.length <= 128,
            upper: /[A-Z]/.test(password),
            lower: /[a-z]/.test(password),
            digit: /[0-9]/.test(password),
            special: /[^A-Za-z0-9\s]/.test(password),
            nospace: password.length > 0 && !/\s/.test(password),
            nouser: password.length > 0 && (trimmedUser === '' || password.toLowerCase().indexOf(trimmedUser.toLowerCase()) === -1)
        };
        return rules;
    }

    // Live password strength indicator + checklist
    var strengthInput = document.querySelector('[data-password-strength]');
    var confirmInput = document.getElementById('confirm_password');
    var confirmFeedback = document.getElementById('confirmMatchFeedback');
    var checklist = document.getElementById('passwordChecklist');
    var strengthFill = document.getElementById('strengthBarFill');
    var strengthLabel = document.getElementById('strengthLabel');

    function getTrackedUsername() {
        if (!strengthInput) {
            return '';
        }
        var literal = strengthInput.getAttribute('data-username-literal');
        if (literal !== null) {
            return literal;
        }
        var selector = strengthInput.getAttribute('data-username-source');
        if (selector) {
            var el = document.querySelector(selector);
            return el ? el.value : '';
        }
        return '';
    }

    function updateStrengthUi() {
        if (!strengthInput || !checklist || !strengthFill || !strengthLabel) {
            return;
        }
        var pwd = strengthInput.value;
        var username = getTrackedUsername();
        var rules = evaluatePassword(pwd, username);

        var passed = 0;
        var total = 7;
        Object.keys(rules).forEach(function (ruleKey) {
            var item = checklist.querySelector('[data-rule="' + ruleKey + '"]');
            if (item) {
                if (rules[ruleKey]) {
                    item.classList.add('met');
                    passed += 1;
                } else {
                    item.classList.remove('met');
                }
            }
        });

        if (pwd.length === 0) {
            strengthFill.style.width = '0%';
            strengthFill.style.backgroundColor = '#dc2626';
            strengthLabel.textContent = 'Not entered';
        } else {
            var pct = Math.round((passed / total) * 100);
            strengthFill.style.width = pct + '%';

            if (passed <= 3) {
                strengthFill.style.backgroundColor = '#dc2626';
                strengthLabel.textContent = 'Weak';
            } else if (passed <= 5) {
                strengthFill.style.backgroundColor = '#d97706';
                strengthLabel.textContent = 'Moderate';
            } else if (passed === 6) {
                strengthFill.style.backgroundColor = '#2563eb';
                strengthLabel.textContent = 'Almost Strong';
            } else {
                strengthFill.style.backgroundColor = '#059669';
                strengthLabel.textContent = 'Strong';
            }
        }

        updateConfirmMatch();
    }

    function updateConfirmMatch() {
        if (!strengthInput || !confirmInput || !confirmFeedback) {
            return;
        }
        var pwd = strengthInput.value;
        var conf = confirmInput.value;
        if (conf.length === 0) {
            confirmFeedback.textContent = '';
            confirmFeedback.className = 'field-feedback';
            return;
        }
        if (pwd === conf) {
            confirmFeedback.textContent = 'Passwords match.';
            confirmFeedback.className = 'field-feedback ok';
        } else {
            confirmFeedback.textContent = 'Passwords do not match.';
            confirmFeedback.className = 'field-feedback bad';
        }
    }

    if (strengthInput) {
        strengthInput.addEventListener('input', updateStrengthUi);
        var usernameSelector = strengthInput.getAttribute('data-username-source');
        if (usernameSelector) {
            var userEl = document.querySelector(usernameSelector);
            if (userEl) {
                userEl.addEventListener('input', updateStrengthUi);
            }
        }
    }

    if (confirmInput) {
        confirmInput.addEventListener('input', updateConfirmMatch);
    }

    // Client-side pre-submit validation on registration / reset / change password
    function attachPasswordFormValidation(formId) {
        var form = document.getElementById(formId);
        if (!form || !strengthInput || !confirmInput) {
            return;
        }
        form.addEventListener('submit', function (event) {
            var pwd = strengthInput.value;
            var conf = confirmInput.value;
            var rules = evaluatePassword(pwd, getTrackedUsername());
            var allMet = Object.keys(rules).every(function (k) {
                return rules[k];
            });

            if (!allMet) {
                event.preventDefault();
                updateStrengthUi();
                strengthInput.focus();
                return;
            }
            if (pwd !== conf) {
                event.preventDefault();
                updateConfirmMatch();
                confirmInput.focus();
            }
        });
    }

    attachPasswordFormValidation('registerForm');
    attachPasswordFormValidation('resetPasswordForm');
    attachPasswordFormValidation('changePasswordForm');

    // Sync email field into resend form & manage cooldown timer on verify_otp.php
    var emailInput = document.getElementById('email');
    var resendEmailHidden = document.getElementById('resendEmailHidden');
    if (emailInput && resendEmailHidden) {
        emailInput.addEventListener('input', function () {
            resendEmailHidden.value = emailInput.value.trim();
        });
    }

    var resendBtn = document.getElementById('resendOtpBtn');
    if (resendBtn) {
        var remaining = parseInt(resendBtn.getAttribute('data-cooldown') || '0', 10);
        if (remaining > 0) {
            var timer = window.setInterval(function () {
                remaining -= 1;
                if (remaining <= 0) {
                    window.clearInterval(timer);
                    resendBtn.disabled = false;
                    resendBtn.textContent = 'Resend Verification Code';
                } else {
                    resendBtn.textContent = 'Resend Code (' + remaining + 's)';
                }
            }, 1000);
        }
    }
})();
