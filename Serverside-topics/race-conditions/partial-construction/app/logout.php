<?php
declare(strict_types=1);
require __DIR__ . '/common.php';

init_session(false);
unset($_SESSION['username']);
session_write_close();
header('Location: /');
exit;
