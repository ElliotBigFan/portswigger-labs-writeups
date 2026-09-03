'use strict';

/*
 * ═══════════════════════════════════════════════════════════════════════════
 *  PortSwigger Web Security Academy — white-box reimplementation
 *  Lab: "Server-side template injection in an unknown language
 *       with a documented exploit"  (PRACTITIONER)
 *
 *  FIXED VARIANT — run side by side with the vulnerable server.js so the
 *  difference can be compared directly. All three fixes are visible:
 *
 *  1. User input is passed to the template as DATA, never spliced into the
 *     template SOURCE. The template is compiled once — not per request.
 *  2. Handlebars escapes the interpolated value ({{message}} is HTML-escaped
 *     by default), so even HTML/JS payloads cannot break out.
 *  3. `require` is NOT exposed globally, so even a hypothetical Function
 *     constructor gadget would have no require to call.
 * ═══════════════════════════════════════════════════════════════════════════
 */

const fs = require('fs');
const path = require('path');
const express = require('express');
const handlebars = require('handlebars');

// SAFE: no global.require here. Generated functions (if any ever existed)
// would have nothing to call.

const app = express();
const PORT = process.env.PORT || 3000;

const MORALE_FILE = '/home/carlos/morale.txt';

const PRODUCTS = [
    { id: 1, name: '3D Voice Assistants', image: '12.jpg', price: '$9.15', stars: 3, description: 'A pocket-sized voice assistant with a remarkably large personality.', inStock: false },
    { id: 2, name: 'Your Virtual Journey Starts Here', image: '18.jpg', price: '$44.36', stars: 1, description: 'Bring an imaginative destination into your everyday routine.', inStock: true },
    { id: 3, name: 'Sprout More Brain Power', image: '23.jpg', price: '$82.17', stars: 2, description: 'A healthy addition to any desk, kitchen, or carefully curated shopping basket.', inStock: true },
    { id: 4, name: 'Portable Hat', image: '24.jpg', price: '$43.22', stars: 4, description: 'A wonderfully impractical hat for everyday adventures.', inStock: true },
];

function starsHtml(filled) {
    const empty = 5 - filled;
    return '★'.repeat(filled) + '<span class="empty">' + '★'.repeat(empty) + '</span>';
}

function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
    }[c]));
}

function layout(title, body) {
    return `<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>${escapeHtml(title)}</title>
    <link rel="stylesheet" href="/labs.css">
</head>
<body>
<header class="site-header"><div class="header-inner">
    <a href="/"><img class="shop-logo" src="/assets/shop.svg" alt="We Like To Shop"></a>
    <a class="home-link" href="/">Home</a>
</div></header>
<main class="page-shell">
${body}
</main>
<footer class="site-footer">white-box training</footer>
</body>
</html>`;
}

// SAFE: the template is compiled ONCE at startup with a placeholder.
// User input only ever flows in through the data context ({{message}}),
// where Handlebars HTML-escapes it. Nothing the attacker sends can become
// template source.
const stockTemplate = handlebars.compile(
    '<div class="stock-note">Unfortunately this product is out of stock: {{message}}</div>'
);

app.get('/', (req, res) => {
    const message = typeof req.query.message === 'string' ? req.query.message : '';

    // SAFE: render with the pre-compiled template; message is DATA.
    const stockNote = message === '' ? '' : stockTemplate({ message });

    const solved = fs.existsSync(MORALE_FILE)
        ? ''
        : '<div class="solved-banner">Congratulations, you solved the lab!</div>';

    const cards = PRODUCTS.map((p) => {
        const link = p.inStock
            ? `<a class="button" href="/product?productId=${p.id}">View details</a>`
            : `<a class="button" href="/?message=Sadly this product is out of stock">View details</a>`;
        return `<article class="product-card">
            <a class="product-image" href="/product?productId=${p.id}"><img src="/assets/${p.image}" alt="${escapeHtml(p.name)}"></a>
            <div class="product-name">${escapeHtml(p.name)}</div>
            <div class="rating-price"><span class="stars">${starsHtml(p.stars)}</span><span class="price">${p.price}</span></div>
            ${link}
        </article>`;
    }).join('\n');

    res.send(layout('We Like To Shop', `
${solved}
${stockNote}
<section class="catalog">
${cards}
</section>`));
});

app.get('/product', (req, res) => {
    const id = parseInt(req.query.productId, 10) || 1;
    const p = PRODUCTS.find((x) => x.id === id) || PRODUCTS[0];
    res.send(layout(p.name + ' - We Like To Shop', `
<article class="product-page">
    <img src="/assets/${p.image}" alt="${escapeHtml(p.name)}">
    <div class="description-label">Description:</div>
    <div class="product-description"><p>${escapeHtml(p.description)}</p></div>
    <div class="stock-label">${p.inStock ? 'In stock' : 'Out of stock'}</div>
    <a class="return-link" href="/">&lt; Return to list</a>
</article>`));
});

app.use('/assets', express.static(path.join(__dirname, 'public', 'assets')));
app.use('/labs.css', express.static(path.join(__dirname, 'public', 'labs.css')));

app.listen(PORT, () => {
    console.log(`[secure] fixed storefront listening on :${PORT}`);
});