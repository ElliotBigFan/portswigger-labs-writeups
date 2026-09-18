<?php
require __DIR__ . '/common.php';

page_start('Finding a hidden GraphQL endpoint');
?>
<section class="gql-card">
    <h1>We Like To Shop</h1>
    <p class="gql-muted">GraphQL API vulnerability training lab.</p>

    <?php nav(); ?>

    <?php if (solved()): ?>
        <div class="gql-solved">✓ Lab solved - Carlos has been deleted.</div>
    <?php endif; ?>

    <h2>Scenario</h2>
    <p>
        The user-management API is not linked from the visible application.
        Find the hidden GraphQL endpoint, bypass its introspection defense,
        identify Carlos, and delete him.
    </p>
    <p class="gql-notice">
        Hint: this page intentionally does not link to
        <span class="gql-code">/api</span>.
    </p>
</section>
<?php page_end(); ?>
