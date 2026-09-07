<?php
require __DIR__ . '/shared/store.php';
$products = shop_products();
$id = filter_input(INPUT_GET, 'productId', FILTER_VALIDATE_INT) ?: 1;
$product = $products[$id] ?? $products[1];

/*
 * INTENTIONAL VULNERABILITY: the analytics component fetches the user-controlled
 * Referer URL from the server and forwards the request User-Agent.
 */
$referer = trim($_SERVER['HTTP_REFERER'] ?? '');
$userAgent = $_SERVER['HTTP_USER_AGENT'] ?? 'WeLikeToShop/1.0';
if ($referer !== '' && filter_var($referer, FILTER_VALIDATE_URL)) {
    $context = stream_context_create([
        'http' => [
            'method' => 'GET',
            'timeout' => 2,
            'ignore_errors' => true,
            'header' => "User-Agent: " . str_replace(["\r", "\n"], '', $userAgent) . "\r\n",
        ],
    ]);
    @file_get_contents($referer, false, $context);
}

$pageTitle = $product['name'] . ' - We Like To Shop';
require __DIR__ . '/shared/header.php';
?>
<article class="product-page">
    <img src="/shared/assets/<?= $product['image'] ?>" alt="<?= htmlspecialchars($product['name'], ENT_QUOTES, 'UTF-8') ?>">
    <div class="description-label">Description:</div>
    <div class="product-description"><p><?= htmlspecialchars($product['description'], ENT_QUOTES, 'UTF-8') ?></p></div>
    <p class="stock-result">Stock check completed.</p>
    <a class="return-link" href="/">&lt; Return to list</a>
</article>
<?php require __DIR__ . '/shared/footer.php'; ?>
