<?php
require __DIR__ . '/common.php';

$user = current_user();
page_start('Admin panel');
?>
<section class="panel">
    <h1>Admin panel</h1>
    <?php header_links(); ?>

    <?php if (!$user || $user['role'] !== 'admin'): ?>
        <div class="notice error">
            Access denied. This area is for administrators only.
        </div>
    <?php else: ?>
        <?php $users = read_json(DATA_FILE); ?>
        <div class="notice success">
            Logged in as administrator: <?= e($user['username']) ?>
        </div>

        <table class="data-table">
            <tr>
                <th>Username</th>
                <th>Email</th>
                <th>Action</th>
            </tr>
            <?php foreach ($users as $item): ?>
                <tr>
                    <td><?= e($item['username']) ?></td>
                    <td><?= e($item['email']) ?></td>
                    <td>
                        <?php if ($item['username'] === 'carlos'): ?>
                            <a href="/delete.php?username=carlos">Delete user</a>
                        <?php else: ?>
                            -
                        <?php endif; ?>
                    </td>
                </tr>
            <?php endforeach; ?>
        </table>
    <?php endif; ?>
</section>
<?php page_end(); ?>
