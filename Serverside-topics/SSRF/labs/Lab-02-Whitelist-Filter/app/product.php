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
        <button class="button" type="button" data-stock-check data-product-id="<?= $id ?>">Check stock</button>
    </div>
    <div class="stock-result" id="stock-result" aria-live="polite"></div>
    <a class="return-link" href="/">&lt; Return to list</a>
</article>
<script>
document.addEventListener('DOMContentLoaded', () => {
  const button = document.querySelector('[data-stock-check]');
  const result = document.querySelector('#stock-result');
  if (!button) return;
  button.addEventListener('click', async () => {
    button.disabled = true;
    result.textContent = 'Checking stock...';
    const body = new URLSearchParams({
      stockApi: 'http://stock.weliketoshop.net/stock?productId=' + button.dataset.productId
    });
    try {
      const response = await fetch('/check-stock.php', {
        method: 'POST',
        headers: {'Content-Type': 'application/x-www-form-urlencoded'},
        body
      });
      result.textContent = await response.text();
      if (!response.ok) result.classList.add('error');
    } catch (_) {
      result.textContent = 'Unable to check stock.';
      result.classList.add('error');
    } finally {
      button.disabled = false;
    }
  });
});
</script>
<?php require __DIR__ . '/shared/footer.php'; ?>
