<?php
require __DIR__ . '/common.php';

$user = current_user();
$target = (string) ($_GET['username'] ?? '');
$users = read_json(DATA_FILE);
$deleted = false;

if (
    $user
    && $user['role'] === 'admin'
    && $target === 'carlos'
    && isset($users[$target])
) {
    unset($users[$target]);
    write_json(DATA_FILE, $users);
    file_put_contents(SOLVED_FILE, 'solved');
    $deleted = true;
}

page_start('Delete user');
?>
<section class="panel">
    <h1><?= $deleted ? 'Lab solved' : 'Request rejected' ?></h1>
    <?php header_links(); ?>
    <div class="notice <?= $deleted ? 'success' : 'error' ?>">
        <?= $deleted
            ? 'The carlos account has been deleted.'
            : 'You are not authorized to delete this user.' ?>
    </div>
</section>
<?php page_end(); ?>
