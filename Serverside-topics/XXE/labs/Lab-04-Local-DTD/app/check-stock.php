<?php
header('Content-Type: text/plain; charset=utf-8');
$input = file_get_contents('php://input');
if ($input === '') $input = $_POST['xml'] ?? '';
if ($input === '') { http_response_code(400); exit('Unable to check stock.'); }

libxml_use_internal_errors(true);
// VULNERABLE: these flags load external DTDs and expand attacker-controlled entities.
$xml = simplexml_load_string($input, 'SimpleXMLElement', LIBXML_NOENT | LIBXML_DTDLOAD | LIBXML_DTDATTR);
$errors = libxml_get_errors();
if ($errors === [] && $xml !== false) exit('In stock');

http_response_code(400);
foreach ($errors as $error) {
    // VULNERABLE: parser diagnostics can contain attacker-influenced local-file data.
    $message = trim($error->message);
    if ($message !== '') echo $message . "\n";
}
