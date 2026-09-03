document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('[data-stock-check]').forEach((button) => {
    button.addEventListener('click', async () => {
      const result = document.querySelector(button.dataset.resultTarget);
      const store = document.querySelector(button.dataset.storeTarget);
      const productId = button.dataset.productId;
      const storeId = store ? store.value : '1';
      const formMode = button.dataset.requestFormat === 'form';
      button.disabled = true;
      result.classList.remove('error');
      result.textContent = 'Checking stock...';
      const options = formMode
        ? { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ productId, storeId }) }
        : { method: 'POST', headers: { 'Content-Type': 'application/xml' }, body: `<stockCheck><productId>${productId}</productId><storeId>${storeId}</storeId></stockCheck>` };
      try {
        const response = await fetch('/check-stock.php', options);
        result.textContent = await response.text();
        if (!response.ok) result.classList.add('error');
      } catch (_) {
        result.textContent = 'Unable to check stock.';
        result.classList.add('error');
      } finally { button.disabled = false; }
    });
  });
});
