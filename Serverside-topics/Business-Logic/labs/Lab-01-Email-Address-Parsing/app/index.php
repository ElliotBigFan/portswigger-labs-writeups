<?php
require __DIR__ . '/common.php';

page_start('Business Logic - Email parser discrepancy');
?>
<section class="panel">
    <h1>We Like To Shop</h1>
    <p class="muted">
        Business Logic training lab: registration email validation and account
        privileges.
    </p>

    <?php header_links(); ?>

    <?php if (lab_solved()): ?>
        <div class="solved-banner">Lab solved - Carlos has been deleted.</div>
    <?php endif; ?>

    <h2>Scenario</h2>
    <p>
        Only accounts registered with the
        <span class="code-note">ginandjuice.shop</span> email domain should
        reach the admin panel.
    </p>
    <p>
        Objective: register an account, gain access to the admin panel, and
        delete the <strong>carlos</strong> user.
    </p>
</section>
<?php page_end(); ?>
