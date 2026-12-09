<?php
declare(strict_types=1);
require __DIR__ . '/common.php';

@mkdir(dirname(DB_FILE), 0777, true);
$pdo = db();
init_db_schema($pdo, is_secure_mode());
