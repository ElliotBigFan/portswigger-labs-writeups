<?php
require __DIR__ . '/common.php';

page_start('My account');
?>
<section class="gql-card">
    <h1>My account</h1>
    <?php nav(); ?>
    <p>
        Welcome to your account. The user-management GraphQL API is
        intentionally not exposed through this UI.
    </p>
    <p>Use Burp Repeater to test common API paths.</p>
</section>
<?php page_end(); ?>
