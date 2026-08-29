<?php
require __DIR__ . '/shared/store.php';
$products = shop_products();
$id = filter_input(INPUT_GET, 'productId', FILTER_VALIDATE_INT) ?: 1;
$product = $products[$id] ?? $products[1];
$pageTitle = $product['name'] . ' - We Like To Shop';
require __DIR__ . '/shared/header.php';
?>
<article class="product-page">
    <img src="/shared/assets/<?= $product['image'] ?>" alt="<?= htmlspecialchars($product['name'], ENT_QUOTES, 'UTF-8') ?>">
    <div class="description-label">Description:</div>
    <div class="product-description"><p><?= htmlspecialchars($product['description'], ENT_QUOTES, 'UTF-8') ?></p></div>
    <div class="stock-controls">
        <select class="store-select" id="store"><option value="1">London</option><option value="2">Manchester</option><option value="3">Leeds</option></select>
        <button class="button" type="button" data-stock-check data-request-format="form" data-product-id="<?= $id ?>" data-store-target="#store" data-result-target="#stock-result">Check stock</button>
    </div>
    <div class="stock-result" id="stock-result" aria-live="polite"></div>
    <a class="return-link" href="/">&lt; Return to list</a>
</article>
<script src="/shared/stock-check.js"></script>
<?php require __DIR__ . '/shared/footer.php'; ?>
