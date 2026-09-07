<?php
header('Content-Type: text/plain; charset=utf-8');
$value = (string) ($_GET['value'] ?? '');
$path = '/var/lib/oob/interactions.json';
$items = json_decode((string) @file_get_contents($path), true);
if (!is_array($items)) $items = [];
$items[] = ['value' => $value, 'time' => gmdate('c')];
file_put_contents($path, json_encode($items, JSON_PRETTY_PRINT), LOCK_EX);
echo 'Recorded';
