<?php
require __DIR__ . '/common.php';

$email = (string) ($_POST['email'] ?? '');
$notification = encrypt_value('Invalid email address: ' . $email);

setcookie(
    'notification',
    $notification,
    [
        'path' => '/',
        'httponly' => false,
    ]
);

header('Location: /post.php?postId=1');
exit;
