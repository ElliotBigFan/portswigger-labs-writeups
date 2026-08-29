<?php
declare(strict_types=1);

/*
 * Reference only: this file is deliberately not copied into the lab container.
 * Compare it with ../app/check-stock.php, which remains vulnerable for practice.
 */
header('Content-Type: text/plain; charset=utf-8');

$input = file_get_contents('php://input');
if ($input === '' || preg_match('/<!DOCTYPE\\b/i', $input) === 1) {
    http_response_code(400);
    exit('Invalid stock request.');
}

libxml_use_internal_errors(true);
libxml_clear_errors();

$document = new DOMDocument();
$document->resolveExternals = false;
$document->substituteEntities = false;

// No NOENT, DTDLOAD, or DTDATTR. NONET is a defense-in-depth setting only.
$parsed = $document->loadXML($input, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
if (!$parsed || $document->doctype !== null || $document->documentElement?->tagName !== 'stockCheck') {
    http_response_code(400);
    exit('Invalid stock request.');
}

$productId = $document->getElementsByTagName('productId')->item(0)?->textContent ?? '';
$storeId = $document->getElementsByTagName('storeId')->item(0)?->textContent ?? '';

if (!ctype_digit($productId) || !ctype_digit($storeId)) {
    http_response_code(400);
    exit('Invalid stock request.');
}

echo 'In stock';
