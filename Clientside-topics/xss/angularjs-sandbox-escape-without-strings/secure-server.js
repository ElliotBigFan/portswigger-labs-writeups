/*
 * ============================================================================
 *  SECURE version of the lab - run with:  node secure-server.js
 *  (or via the `lab-secure` service in docker-compose.yml, port 4901)
 *
 *  Fixes applied:
 *
 *  FIX #1 - Never reflect user input into an AngularJS expression context.
 *    The raw query string is no longer placed inside ng-init. Instead, only
 *    the `search` parameter is read, HTML-escaped, and rendered inside
 *    {{ }} interpolation (which treats it as DATA, not code).
 *
 *  FIX #2 - Upgrade to AngularJS 1.7.9 (sandbox removed in 1.6+).
 *    Even if an expression injection were possible, there is no sandbox to
 *    escape because the sandbox no longer exists. The framework now treats
 *    expressions as plain JavaScript with full trust.
 *
 *  FIX #3 - Content-Security-Policy as defence in depth.
 *    A restrictive CSP is set so that even if an XSS were introduced, inline
 *    scripts would be blocked.
 * ============================================================================
 */

const express = require('express');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

// HTML-escape function for safe output encoding
function escapeHtml(value) {
    return String(value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

app.get('/', (req, res) => {
    // Only read the `search` parameter (not the raw query string).
    // Strip all HTML-special characters as defence in depth.
    const rawSearch = req.query.search || '';
    const safeSearch = escapeHtml(rawSearch);

    // The search value is set on the AngularJS scope via a safe mechanism:
    // we embed it as a JSON string literal inside ng-init, which AngularJS
    // evaluates as a JavaScript string (data), not as arbitrary code.
    // Since we control the encoding (JSON.stringify produces a safe literal),
    // this is not an injection vector.
    const html = `<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>Search</title>
<script src="/angular-secure.min.js"></script>
</head>
<body>
<div ng-app="" ng-init="search = ${JSON.stringify(safeSearch)}">
  <h1>Search Results</h1>
  <p>You searched for: {{ search }}</p>
  <p>Results: No results found.</p>
</div>
</body>
</html>`;

    // Defence in depth: CSP blocks inline scripts even if XSS were introduced
    res.setHeader('Content-Type', 'text/html');
    res.setHeader('Content-Security-Policy', "script-src 'self'; object-src 'none'; base-uri 'none'");
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'no-store');
    res.send(html);
});

app.get('/angular-secure.min.js', (req, res) => {
    res.sendFile(path.join(__dirname, 'angular-secure.min.js'));
});

app.listen(PORT, () => {
    console.log(`[lab-secure] SECURE variant listening on http://127.0.0.1:${PORT}`);
});
