<?php
require __DIR__ . '/common.php';

page_start('Performing CSRF exploits over GraphQL');
?>
<section class="gql-card">
    <h1>We Like To Shop</h1>
    <p class="gql-muted">GraphQL CSRF training lab.</p>
    <?php nav(); ?>

    <?php if (solved()): ?>
        <div class="gql-solved">
            ✓ Lab solved - the victim email was changed.
        </div>
    <?php endif; ?>

    <h2>Scenario</h2>
    <p>
        The user-management GraphQL endpoint accepts URL-encoded form requests
        without a CSRF token. Log in, create a CSRF HTML exploit, and deliver
        it through the local Exploit Server.
    </p>
    <p><a class="gql-button" href="/login.php">Log in</a></p>
</section>
<?php page_end(); ?>
