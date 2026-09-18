<?php
require __DIR__ . '/common.php';

page_start('Bypassing GraphQL brute force protections');
?>
<section class="gql-card">
    <h1>We Like To Shop</h1>
    <p class="gql-muted">GraphQL API vulnerability training lab.</p>
    <?php nav(); ?>

    <?php if (solved()): ?>
        <div class="gql-solved">
            ✓ Lab solved - Carlos authenticated successfully.
        </div>
    <?php endif; ?>

    <h2>Scenario</h2>
    <p>
        The login mechanism is powered by GraphQL and applies a per-request
        rate limiter. Objective: authenticate as <strong>carlos</strong>.
    </p>
    <p class="gql-notice">
        The intended technique is to use GraphQL aliases to send many login
        mutations inside one HTTP request.
    </p>
    <p><a class="gql-button" href="/login.php">Open login</a></p>
</section>
<?php page_end(); ?>
