<?php
declare(strict_types=1);
require __DIR__ . '/common.php';

init_session(false);
session_write_close();
$user = current_user();

page_start('Home', $user);
?>
<h1>Gin &amp; Juice Shop</h1>
<p>
  Register an account with an <code>@<?= e(TRUSTED_DOMAIN) ?></code> email address
  to unlock the Admin panel and delete user <code>carlos</code>.
</p>
<p>
  Emails for external domains can be inspected in the local
  <a href="/email">Email client</a>.
</p>
<?php
page_end();
