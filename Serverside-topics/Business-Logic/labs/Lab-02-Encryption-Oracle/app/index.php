<?php
require __DIR__ . '/common.php';

page_start('Business Logic - Encryption oracle');
?>
<section class="panel">
    <h1>We Like To Shop Blog</h1>
    <p class="muted">
        Business Logic training lab: encrypted state is reused across unrelated
        features.
    </p>

    <?php nav(); ?>

    <?php if (lab_solved()): ?>
        <div class="solved-banner">Lab solved - Carlos has been deleted.</div>
    <?php endif; ?>

    <h2>Scenario</h2>
    <p>
        Log in as <span class="code-note">wiener:peter</span>, post a comment,
        and inspect the encrypted cookies. Objective: reach the admin panel and
        delete <strong>carlos</strong>.
    </p>
    <p>
        <a class="logic-btn" href="/post.php?postId=1">Open blog post</a>
    </p>
</section>
<?php page_end(); ?>
