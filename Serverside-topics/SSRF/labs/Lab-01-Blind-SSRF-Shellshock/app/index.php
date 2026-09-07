<?php
$pageTitle = 'We Like To Shop';
require __DIR__ . '/shared/store.php';
require __DIR__ . '/shared/header.php';
?>
<section class="catalog">
    <?php foreach (shop_products() as $id => $product): ?>
        <article class="product-card">
            <a class="product-image" href="/product.php?productId=<?= $id ?>"><img src="/shared/assets/<?= $product['image'] ?>" alt="<?= htmlspecialchars($product['name'], ENT_QUOTES, 'UTF-8') ?>"></a>
            <div class="product-name"><?= htmlspecialchars($product['name'], ENT_QUOTES, 'UTF-8') ?></div>
            <div class="rating-price"><span class="stars"><?= shop_stars($product['stars']) ?></span><span class="price"><?= $product['price'] ?></span></div>
            <a class="button" href="/product.php?productId=<?= $id ?>">View details</a>
        </article>
    <?php endforeach; ?>
</section>
<?php require __DIR__ . '/shared/footer.php'; ?>
