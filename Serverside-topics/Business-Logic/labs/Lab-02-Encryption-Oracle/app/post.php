<?php
require __DIR__ . '/common.php';

$notification = null;

if (isset($_COOKIE['notification'])) {
    $plain = decrypt_value((string) $_COOKIE['notification']);

    if ($plain !== false) {
        $notification = $plain;
    }
}

page_start('Blog post');
?>
<section class="panel">
    <h1>Limited edition product review</h1>
    <?php nav(); ?>
    <p class="muted">Leave a comment to tell us what you think.</p>

    <?php if ($notification !== null): ?>
        <div class="notice error"><?= e($notification) ?></div>
    <?php endif; ?>

    <form method="post" action="/comment.php">
        <div class="field">
            <label for="email">Email</label>
            <input id="email" name="email" value="invalid-email" required>
        </div>
        <div class="field">
            <label for="comment">Comment</label>
            <input id="comment" name="comment" value="Nice product">
        </div>
        <button class="logic-btn" type="submit">Post comment</button>
    </form>
</section>
<?php page_end(); ?>
