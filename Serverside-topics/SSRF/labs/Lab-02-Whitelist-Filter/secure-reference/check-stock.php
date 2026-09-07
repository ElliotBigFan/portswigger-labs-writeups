<?php
// SAFE REFERENCE ONLY: this file is not copied into the Docker webroot.
header('Content-Type: text/plain; charset=utf-8');

/*
 * The safest design is to receive a product ID rather than a complete URL.
 * The server owns the destination and the client cannot select an internal
 * host, port, fragment, userinfo, or administrative path.
 */
$productId = filter_input(INPUT_POST, 'productId', FILTER_VALIDATE_INT);
if ($productId === false || $productId === null || $productId < 1) {
    http_response_code(400);
    exit('Invalid product ID.');
}

// SAFE: the destination is selected by server-side configuration.
$stockUrl = 'http://stock.weliketoshop.net/stock?productId=' . $productId;

/*
 * In production, call $stockUrl with an HTTP client that has:
 * - redirects disabled unless every hop is revalidated;
 * - strict timeout and response-size limits;
 * - DNS/IP validation that blocks private, loopback, link-local, Docker,
 *   and cloud metadata ranges;
 * - egress firewall rules enforcing the same policy.
 */

echo 'Stock level: 42';
