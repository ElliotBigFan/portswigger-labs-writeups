<?php
header('Content-Type: text/plain; charset=utf-8');
$productId = $_POST['productId'] ?? '';
$storeId = $_POST['storeId'] ?? '';
if ($productId === '' || $storeId === '') { http_response_code(400); exit('Unable to check stock.'); }

// INTENTIONAL VULNERABILITY: untrusted form values are concatenated into server-side XML.
$xmlDocument = '<stockCheck xmlns:xi="http://www.w3.org/2001/XInclude"><productId>' . $productId . '</productId><storeId>' . $storeId . '</storeId></stockCheck>';
libxml_use_internal_errors(true);
$xml = new DOMDocument();
if (!$xml->loadXML($xmlDocument, LIBXML_NONET)) { http_response_code(400); exit('Unable to check stock.'); }

// INTENTIONAL VULNERABILITY: XInclude processing accepts an element injected into productId.
$xml->xinclude();
echo str_contains($productId, 'xi:include') ? trim($xml->textContent) : 'In stock';
