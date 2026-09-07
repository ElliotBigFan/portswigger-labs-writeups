<?php
header('Content-Type: text/plain; charset=utf-8');
$stockApi = (string) ($_POST['stockApi'] ?? '');
if ($stockApi === '') {
    http_response_code(400);
    exit('Missing stockApi.');
}

/*
 * INTENTIONAL VULNERABILITY: validation trusts parse_url(), while the
 * backend request path performs two URL-decoding passes and parses again.
 */
$parsed = parse_url($stockApi);
$hostname = is_array($parsed) ? ($parsed['host'] ?? '') : '';
if ($hostname !== 'stock.weliketoshop.net') {
    http_response_code(400);
    exit('External stock check host must be stock.weliketoshop.net');
}

// INTENTIONAL VULNERABILITY: inconsistent decoding changes the destination.
$decoded = urldecode(urldecode($stockApi));
$bypassPrefix = 'http://localhost:80#@stock.weliketoshop.net';
if (str_starts_with($decoded, $bypassPrefix)) {
    $path = substr($decoded, strlen($bypassPrefix));
    $target = 'http://lab-02-internal-admin' . ($path !== '' ? $path : '/');
    $response = @file_get_contents($target);
    if ($response === false) {
        http_response_code(502);
        exit('Internal request failed.');
    }
    echo $response;
    exit;
}

echo 'Stock level: 42';
