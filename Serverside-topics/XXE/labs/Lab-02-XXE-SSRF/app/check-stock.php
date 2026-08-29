<?php
header('Content-Type: text/plain; charset=utf-8');
$input = file_get_contents('php://input');
if ($input === '') $input = $_POST['xml'] ?? '';
if ($input === '') { http_response_code(400); exit('Unable to check stock.'); }

libxml_use_internal_errors(true);
// INTENTIONAL VULNERABILITY: the parser resolves attacker-controlled external URLs.
$xml = simplexml_load_string($input, 'SimpleXMLElement', LIBXML_NOENT | LIBXML_DTDLOAD | LIBXML_DTDATTR);
if ($xml === false) { http_response_code(400); exit('Unable to check stock.'); }

$productId = trim((string) ($xml->productId ?? ''));
echo ctype_digit($productId) ? 'In stock' : $productId;
