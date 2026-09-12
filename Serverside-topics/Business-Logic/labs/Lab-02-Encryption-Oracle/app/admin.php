<?php
require __DIR__ . '/common.php';

$user = authenticated_user();
page_start('Admin panel');
?>
<section class="panel">
    <h1>Admin panel</h1>
    <?php nav(); ?>

    <?php if ($user !== 'administrator'): ?>
        <div class="notice error">
            Access denied. Administrator authentication required.
        </div>
    <?php else: ?>
        <div class="notice success">Logged in as administrator.</div>
        <p><a href="/delete.php?username=carlos">Delete user carlos</a></p>
    <?php endif; ?>
</section>
<?php page_end(); ?>
