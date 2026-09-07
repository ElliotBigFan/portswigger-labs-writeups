<?php
// SAFE REFERENCE ONLY: this file is not copied into the Docker webroot.
// This repository keeps shared/ at the Serverside-topics level.
require __DIR__ . '/../../../../shared/store.php';

$products = shop_products();
$id = filter_input(INPUT_GET, 'productId', FILTER_VALIDATE_INT) ?: 1;
$product = $products[$id] ?? $products[1];

// SAFE: do not turn a client-controlled Referer into a server-side request.
// SAFE: do not forward an attacker-controlled User-Agent to internal services.

$pageTitle = $product['name'] . ' - We Like To Shop';
require __DIR__ . '/../../../../shared/header.php';
?>
<article class="product-page">
    <img src="/shared/assets/<?= $product['image'] ?>" alt="<?= htmlspecialchars($product['name'], ENT_QUOTES, 'UTF-8') ?>">
    <div class="description-label">Description:</div>
    <div class="product-description"><p><?= htmlspecialchars($product['description'], ENT_QUOTES, 'UTF-8') ?></p></div>
    <p class="stock-result">Stock check completed.</p>
    <a class="return-link" href="/">&lt; Return to list</a>
</article>
<?php require __DIR__ . '/../../../../shared/footer.php'; ?>
