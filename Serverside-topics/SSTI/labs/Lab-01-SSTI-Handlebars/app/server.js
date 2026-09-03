'use strict';

/*
 * ═══════════════════════════════════════════════════════════════════════════
 *  PortSwigger Web Security Academy — white-box reimplementation
 *  Lab: "Server-side template injection in an unknown language
 *       with a documented exploit"  (PRACTITIONER)
 *
 *  Challenge: identify the template engine, find the documented
 *  @Zombiehelp54 Handlebars exploit, and use it to execute arbitrary
 *  code that deletes /home/carlos/morale.txt.
 *
 *  FLAW — Server-side template injection (SSTI)
 *    The `message` query parameter is concatenated into a Handlebars
 *    template SOURCE string, which is then compiled and executed on the
 *    server for every request:
 *
 *        handlebars.compile('Unfortunately this product is out of stock:
 *                           ' + message)
 *
 *    Normal text renders fine. Template syntax such as {{7*7}} is parsed
 *    (and often throws a parser error that leaks the engine name), and
 *    Handlebars block helpers execute arbitrary JavaScript once a
 *    documented gadget chain is used to reach the Function constructor.
 *
 *  SUPPORTING CONDITION — `require` reachable from generated functions
 *    The documented exploit builds an anonymous function with the
 *    Function constructor and executes it. Such functions run in Node's
 *    GLOBAL scope, where the CommonJS `require` is normally invisible.
 *    Like the original lab environment, this app leaves `require`
 *    reachable globally so the documented payload works verbatim.
 * ═══════════════════════════════════════════════════════════════════════════
 */

const fs = require('fs');
const path = require('path');
const express = require('express');
const handlebars = require('handlebars');

// ⚠ VULNERABLE (supporting condition): makes `require('child_process')`
// resolvable inside functions created by the template's Function-constructor
// chain. The original lab environment behaves the same way — without this,
// the documented exploit fails with "require is not defined".
global.require = require;

const app = express();
const PORT = process.env.PORT || 3000;

const MORALE_FILE = '/home/carlos/morale.txt';

// ── Store data (mirrors the shared PHP storefront) ─────────────────────────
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

// ────────────────────────────────────────────────────────────────────────────
// VULNERABLE SINK — server-side template injection
// ────────────────────────────────────────────────────────────────────────────
app.get('/', (req, res) => {
    const message = typeof req.query.message === 'string' ? req.query.message : '';

    let stockNote = '';
    let solved = '';

    if (message !== '') {
        // ⚠ VULNERABLE: attacker-controlled input is spliced into the
        // Handlebars template SOURCE, then compiled and executed server-side.
        const source = 'Unfortunately this product is out of stock: ' + message;
        try {
            const template = handlebars.compile(source);
            stockNote = template({});
        } catch (e) {
            // Parser diagnostics are reflected so the attacker can identify
            // the engine — this is how the template engine gets fingerprinted.
            stockNote = '<div class="template-error">' + escapeHtml(e.message) + '</div>';
        }
    }

    // Solve indicator: the lab is solved once morale.txt is gone.
    if (!fs.existsSync(MORALE_FILE)) {
        solved = '<div class="solved-banner">Congratulations, you solved the lab!</div>';
    }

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

    const body = `
${solved}
${stockNote}
<section class="catalog">
${cards}
</section>`;
    res.send(layout('We Like To Shop', body));
});

app.get('/product', (req, res) => {
    const id = parseInt(req.query.productId, 10) || 1;
    const p = PRODUCTS.find((x) => x.id === id) || PRODUCTS[0];
    const body = `
<article class="product-page">
    <img src="/assets/${p.image}" alt="${escapeHtml(p.name)}">
    <div class="description-label">Description:</div>
    <div class="product-description"><p>${escapeHtml(p.description)}</p></div>
    <div class="stock-label">${p.inStock ? 'In stock' : 'Out of stock'}</div>
    <a class="return-link" href="/">&lt; Return to list</a>
</article>`;
    res.send(layout(p.name + ' - We Like To Shop', body));
});

app.use('/assets', express.static(path.join(__dirname, 'public', 'assets')));
app.use('/labs.css', express.static(path.join(__dirname, 'public', 'labs.css')));

app.listen(PORT, () => {
    console.log(`[lab] vulnerable storefront listening on :${PORT}`);
});