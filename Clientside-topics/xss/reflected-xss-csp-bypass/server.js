'use strict';

/*
 * ═══════════════════════════════════════════════════════════════════════════
 *  PortSwigger Web Security Academy — white-box reimplementation
 *  Lab: "Reflected XSS protected by CSP, with CSP bypass"  (EXPERT)
 *
 *  Challenge: perform a cross-site scripting attack that bypasses the CSP
 *  and calls the alert() function. The intended solution only works in
 *  Chrome (it relies on the CSP3 `script-src-elem` directive).
 *
 *  Two independent flaws, chained together:
 *
 *  FLAW #1 — Reflected XSS
 *    The `search` query parameter is interpolated into the response HTML with
 *    NO output encoding (the equivalent of a JSP `<%= ... %>` expression).
 *    Any HTML the attacker supplies is rendered raw by the victim's browser.
 *
 *  FLAW #2 — CSP injection through the `report-uri` directive
 *    The `token` query parameter is concatenated verbatim into the
 *    `Content-Security-Policy` header, inside the `report-uri` directive's
 *    value. The `;` character terminates a CSP directive, so a token such as
 *    `;script-src-elem 'unsafe-inline'` silently appends a brand-new
 *    directive to the policy. Nothing validates, allowlists or encodes it.
 *
 *  The chain: the CSP normally prevents the reflected XSS from executing,
 *  but FLAW #2 lets the attacker rewrite the policy ("CSP bypass") so that
 *  FLAW #1's payload finally runs and calls alert(1).
 * ═══════════════════════════════════════════════════════════════════════════
 */

const express = require('express');

const app = express();
const PORT = process.env.PORT || 3000;

// ── Simulated "platform" state (see /submit-solution below) ────────────────
let labSolved = false;

// ────────────────────────────────────────────────────────────────────────────
// VULNERABILITY #2 : the CSP header is built by naive string concatenation
// ────────────────────────────────────────────────────────────────────────────
function buildCspHeader(token) {
    /*
     * `token` is fully attacker-controlled and embedded verbatim.
     *
     * Normal request:  token=abc123
     *   →  script-src 'self'; report-uri /csp-report?token=abc123
     *
     * Malicious token:  token=;script-src-elem 'unsafe-inline'
     *   →  script-src 'self'; report-uri /csp-report?token=;script-src-elem 'unsafe-inline'
     *
     * A browser parses `;` as the directive separator, so it sees THREE
     * directives:
     *     1. script-src 'self'
     *     2. report-uri /csp-report?token=
     *     3. script-src-elem 'unsafe-inline'     ← smuggled in by the attacker
     *
     * `script-src-elem` (CSP Level 3) governs `<script>` ELEMENTS only.
     * `'unsafe-inline'` there allows inline <script> blocks, which overrides
     * the restrictive `script-src 'self'` for script elements — while leaving
     * event-handler attributes (script-src-attr) still locked down.
     *
     * NOTE (defence in depth): Node's HTTP layer rejects CR/LF bytes in
     * header values, so classic header *injection* is not possible here —
     * but `;` is perfectly legal inside a header value, which is exactly
     * what makes this CSP injection so sneaky.
     */
    return `script-src 'self'; report-uri /csp-report?token=${token}`;
}

// ── Routes ──────────────────────────────────────────────────────────────────

app.get('/', (req, res) => {
    // Both parameters are attacker-controlled.
    const search = req.query.search || '';
    const token = req.query.token || '';

    // ⚠ VULNERABILITY #1 : raw, unencoded reflection into the HTML body.
    // The <h1> below contains `${search}` directly — no escaping, no encoding,
    // no sanitisation. This is the XSS sink.
    const html = pageTemplate({ search, labSolved });

    // The (CSP-injectable) policy for this response.
    res.set('Content-Security-Policy', buildCspHeader(token));
    // Disable the legacy browser XSS auditor so it does not interfere with
    // reflected payloads (the real academy labs send this too).
    res.set('X-XSS-Protection', '0');
    res.set('X-Content-Type-Options', 'nosniff');
    res.set('Cache-Control', 'no-store');
    res.type('html').send(html);
});

/*
 * Endpoint named in the CSP's report-uri directive.
 * When the browser blocks a CSP violation (e.g. the <img onerror> test
 * payload), it POSTs a JSON violation report here — this is also how the
 * learner can observe the report-uri directive working "in the wild".
 */
app.post(
    '/csp-report',
    express.json({ type: ['application/json', 'application/csp-report'] }),
    (req, res) => {
        console.log('[csp-report] violation received:');
        console.log(JSON.stringify(req.body, null, 2));
        res.status(204).end();
    }
);

/*
 * "Submit solution" button.
 * In the real academy, the platform detects alert() server-side through
 * page instrumentation. This reimplementation has no such hook (any inline
 * or external script we shipped would itself be governed by the CSP and
 * would muddy the teaching), so clicking the button is a *self-declared*
 * confirmation: it marks the lab as solved after you have personally
 * observed the alert fire. See README for details.
 */
app.post(
    '/submit-solution',
    express.urlencoded({ extended: false }),
    (req, res) => {
        labSolved = true;
        res.redirect(303, '/');
    }
);

/* Convenience: clear the "solved" banner so the lab can be replayed. */
app.post('/reset', (req, res) => {
    labSolved = false;
    res.redirect(303, '/');
});

// ── View helpers ────────────────────────────────────────────────────────────

function escapeHtml(value) {
    return String(value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

/*
 * The page template. Study the two uses of `search` side by side:
 *
 *   <h1>0 search results for '${search}'</h1>            ← RAW (vulnerable)
 *   <input ... value="${escapeHtml(search)}">            ← encoded (safe)
 *
 * The contrast is deliberate: the <h1> line mirrors the real lab's JSP
 * <%= ... %> output (no escaping), while the input field re-encodes the
 * same value safely, proving the developer *could* have encoded output
 * just as easily.
 *
 * Note: the page contains NO inline <script> and NO external <script> tags.
 * The "Submit solution" button is a plain HTML form (method=POST), which
 * requires no JavaScript and therefore keeps every part of this page working
 * regardless of the CSP state — all script execution on the page belongs to
 * the learner's injected payload and nothing else.
 */
function pageTemplate({ search, labSolved }) {
    const safeSearch = escapeHtml(search); // used in the <input> value only
    const rawSearch = search;              // used in the <h1> — the XSS sink

    const solvedBanner = labSolved
        ? '<div class="solved-banner">Congratulations, you solved the lab!</div>'
        : '';

    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Reflected XSS protected by CSP, with CSP bypass</title>
<style>
  * { box-sizing: border-box; }
  body { margin: 0; font-family: Arial, Helvetica, sans-serif; color: #2d2d2d; background: #fafafa; }
  .lab-header { background: linear-gradient(90deg, #003366, #1b6ec2); color: #fff; padding: 14px 0; }
  .lab-header .container { display: flex; align-items: center; gap: 14px; }
  .brand { font-weight: bold; letter-spacing: 1px; background: rgba(255,255,255,.25); padding: 4px 8px; border-radius: 3px; }
  .lab-title { font-size: 14px; }
  .badge { font-size: 11px; padding: 3px 10px; border-radius: 10px; background: #8e44ad; color: #fff; }
  .btn-solution { background: #f39c12; border: 0; color: #fff; padding: 6px 14px; border-radius: 3px; cursor: pointer; font-weight: bold; }
  .solved-banner { background: #27ae60; color: #fff; text-align: center; padding: 10px; font-weight: bold; }
  .container { max-width: 900px; margin: 0 auto; padding: 0 16px; }
  .panel { background: #fff; border: 1px solid #ddd; border-radius: 4px; padding: 20px; margin: 20px 0; }
  .panel h2 { margin-top: 0; }
  .search-form input[type=text] { width: 70%; padding: 8px; }
  .search-form button { padding: 8px 18px; }
  .results h1 { font-size: 20px; color: #333; }
  footer { margin: 30px 0; }
  .btn-link { background: none; border: none; color: #1b6ec2; text-decoration: underline; cursor: pointer; font-size: 13px; }
</style>
</head>
<body>
<header class="lab-header">
  <div class="container">
    <span class="brand">ACADEMY</span>
    <span class="lab-title">Reflected XSS protected by CSP, with CSP bypass</span>
    <span class="badge">EXPERT</span>
    <form method="POST" action="/submit-solution">
      <button class="btn-solution" type="submit">Submit solution</button>
    </form>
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
    <h1>0 search results for '${rawSearch}'</h1>
  </section>
</main>
<footer class="container">
  <form method="POST" action="/reset">
    <button class="btn-link" type="submit">Reset lab (clear the solved banner)</button>
  </form>
</footer>
</body>
</html>`;
}

app.listen(PORT, () => {
    console.log(`[lab] Reflected XSS protected by CSP, with CSP bypass`);
    console.log(`[lab] Listening on http://127.0.0.1:${PORT}`);
    console.log('[lab] (VULNERABLE server — switch to secure-server.js to compare)');
});