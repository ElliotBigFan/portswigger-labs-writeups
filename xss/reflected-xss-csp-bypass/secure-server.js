'use strict';

/*
 * ═══════════════════════════════════════════════════════════════════════════
 *  SECURE version of the lab — run with:  node secure-server.js
 *  (or via the `lab-secure` service in docker-compose.yml, port 3001)
 *
 *  Fixes applied, mapped 1:1 onto the two flaws:
 *
 *  FIX #1 — Reflected XSS
 *    Every user-controlled value is HTML-encoded at the output layer
 *    (escapeHtml). The <h1> reflection is now encoded just like the
 *    <input> value, so `<script>` becomes inert text.
 *
 *  FIX #2 — CSP injection through the token
 *    The `token` parameter is validated against a strict allowlist BEFORE
 *    it is embedded in the header. Anything that is not a plain
 *    alphanumeric/underscore/hyphen string (with sane length bounds) is
 *    dropped and replaced with an empty value. A `;`-carrying payload never
 *    survives validation, so no attacker-controlled directive can be added.
 *
 *  Defence in depth (production recommendations, not implemented here):
 *    - Prefer a NONCE-based CSP (`script-src 'nonce-...'`) or hashes for
 *      inline scripts, plus `'strict-dynamic'` where supported.
 *    - Serve an explicit `Content-Security-Policy` with no user input at
 *      all; keep reporting (report-to / report-uri) in a separate, fixed
 *      value.
 *    - Add `default-src 'none'` / focused source lists per resource type.
 *    - If a token is genuinely needed, make it an opaque server-side value
 *      (e.g. a per-session UUID issued by the server, never client-supplied).
 * ═══════════════════════════════════════════════════════════════════════════
 */

const express = require('express');

const app = express();
const PORT = process.env.PORT || 3000;

let labSolved = false;

// ── FIX #2 : strict validation before the token touches the header ────────
// Only tokens that are 8..64 characters of [A-Za-z0-9_-] are accepted.
// Anything else — including `;script-src-elem 'unsafe-inline'` — is rejected.
const TOKEN_ALLOWLIST = /^[A-Za-z0-9_-]{8,64}$/;

function sanitizeToken(rawToken) {
    if (!rawToken) return '';
    return TOKEN_ALLOWLIST.test(rawToken) ? rawToken : '';
}

function buildCspHeader(rawToken) {
    // The value embedded here can now only ever be a benign token (or empty),
    // so the policy structure is guaranteed: script-src + report-uri only.
    return `script-src 'self'; report-uri /csp-report?token=${sanitizeToken(rawToken)}`;
}

// ── FIX #1 : output encoding for everything user-controlled ────────────────
function escapeHtml(value) {
    return String(value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

app.get('/', (req, res) => {
    const search = req.query.search || '';
    const token = req.query.token || '';

    // Same template as the vulnerable server, except the <h1> now uses the
    // ENCODED value. Attempting the lab payload here shows inert text:
    //   0 search results for '&lt;img src=1 onerror=alert(1)&gt;'
    const html = pageTemplate({ search: escapeHtml(search), labSolved });

    res.set('Content-Security-Policy', buildCspHeader(token));
    res.set('X-XSS-Protection', '0');
    res.set('X-Content-Type-Options', 'nosniff');
    res.set('Cache-Control', 'no-store');
    res.type('html').send(html);
});

// report-uri endpoint (unchanged — reports are still received and logged)
app.post(
    '/csp-report',
    express.json({ type: ['application/json', 'application/csp-report'] }),
    (req, res) => {
        console.log('[csp-report] violation received:');
        console.log(JSON.stringify(req.body, null, 2));
        res.status(204).end();
    }
);

app.post(
    '/submit-solution',
    express.urlencoded({ extended: false }),
    (req, res) => {
        labSolved = true;
        res.redirect(303, '/');
    }
);

app.post('/reset', (req, res) => {
    labSolved = false;
    res.redirect(303, '/');
});

function pageTemplate({ search, labSolved }) {
    const safeSearch = search; // already fully encoded by the caller
    const solvedBanner = labSolved
        ? '<div class="solved-banner">Congratulations, you solved the lab!</div>'
        : '';

    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Reflected XSS protected by CSP, with CSP bypass (SECURE)</title>
<style>
  * { box-sizing: border-box; }
  body { margin: 0; font-family: Arial, Helvetica, sans-serif; color: #2d2d2d; background: #fafafa; }
  .lab-header { background: linear-gradient(90deg, #145a32, #27ae60); color: #fff; padding: 14px 0; }
  .lab-header .container { display: flex; align-items: center; gap: 14px; }
  .brand { font-weight: bold; letter-spacing: 1px; background: rgba(255,255,255,.25); padding: 4px 8px; border-radius: 3px; }
  .lab-title { font-size: 14px; }
  .badge { font-size: 11px; padding: 3px 10px; border-radius: 10px; background: #1b6ec2; color: #fff; }
  .solved-banner { background: #27ae60; color: #fff; text-align: center; padding: 10px; font-weight: bold; }
  .container { max-width: 900px; margin: 0 auto; padding: 0 16px; }
  .panel { background: #fff; border: 1px solid #ddd; border-radius: 4px; padding: 20px; margin: 20px 0; }
  .panel h2 { margin-top: 0; }
  .search-form input[type=text] { width: 70%; padding: 8px; }
  .search-form button { padding: 8px 18px; }
  .results h1 { font-size: 20px; color: #333; }
  footer { margin: 30px 0; }
  .btn-link { background: none; border: none; color: #145a32; text-decoration: underline; cursor: pointer; font-size: 13px; }
</style>
</head>
<body>
<header class="lab-header">
  <div class="container">
    <span class="brand">ACADEMY</span>
    <span class="lab-title">Reflected XSS protected by CSP, with CSP bypass — <b>SECURE build</b></span>
    <span class="badge">FIXED</span>
  </div>
</header>
${solvedBanner}
<main class="container">
  <div class="panel">
    <h2>Search the blog</h2>
    <form class="search-form" action="/" method="GET">
      <input type="text" name="search" placeholder="Enter search term" value="${safeSearch}">
      <button type="submit">Search</button>
    </form>
  </div>
  <section class="results">
    <h1>0 search results for '${safeSearch}'</h1>
  </section>
  <p><em>Secure build: user input is output-encoded and the CSP token is allowlisted. Payloads are inert here.</em></p>
</main>
</body>
</html>`;
}

app.listen(PORT, () => {
    console.log(`[lab-secure] SECURE variant listening on http://127.0.0.1:${PORT}`);
});