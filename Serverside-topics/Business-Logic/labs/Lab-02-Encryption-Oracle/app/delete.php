<?php
require __DIR__ . '/common.php';

$user = authenticated_user();
$solved = $user === 'administrator'
    && ($_GET['username'] ?? '') === 'carlos';

if ($solved) {
    file_put_contents(SOLVED_FILE, 'solved');
}

page_start('Delete user');
?>
<section class="panel">
    <h1><?= $solved ? 'Lab solved' : 'Request rejected' ?></h1>
    <?php nav(); ?>
    <div class="notice <?= $solved ? 'success' : 'error' ?>">
        <?= $solved
            ? 'The carlos account has been deleted.'
            : 'You are not authorized to delete this user.' ?>
    </div>
</section>
<?php page_end(); ?>
