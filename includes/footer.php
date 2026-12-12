        </div>
    </main>

    <footer class="site-footer">
        <div class="container footer-inner">
            <p>&copy; <?php echo date('Y'); ?> <?php echo e(APP_NAME); ?>. Protected with Argon2id/Bcrypt hashing, PDO prepared statements, and strict session controls.</p>
            <p class="footer-note">Demonstration environment &mdash; synthetic identity and banking records only.</p>
        </div>
    </footer>

    <script src="<?php echo e(app_url('assets/js/validation.js')); ?>"></script>
</body>
</html>
