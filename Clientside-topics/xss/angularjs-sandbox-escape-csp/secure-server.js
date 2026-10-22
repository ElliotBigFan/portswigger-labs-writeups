/*
 * ============================================================================
 *  SECURE version of the lab -- run with:  node secure-server.js
 *  (or via the `lab-secure` service in docker-compose.yml, port 5001)
 *
 *  Fixes applied:
 *
 *  FIX #1 -- Reflected XSS
 *    The `search` parameter is HTML-escaped at the output layer before being
 *    reflected into the page. This prevents HTML injection entirely.
 *
 *  FIX #2 (defence in depth) -- AngularJS upgrade
 *    The secure server serves AngularJS 1.7.9 (angular-secure.min.js), which
 *    removed the expression sandbox entirely -- expressions are evaluated
 *    with the Function constructor, so even if HTML injection were possible,
 *    the sandbox-escape technique would not apply.
 *
 *  The CSP header is kept as defence in depth.
 * ============================================================================
 */

const express = require('express');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 5001;

// HTML-escape helper: encodes &, <, >, ", ' so user input can never break
// out of the HTML context it is placed in.
function escapeHtml(value) {
    return String(value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

app.get('/', (req, res) => {
    // FIX #1: escape the search parameter before reflecting it.
    const search = escapeHtml(req.query.search || '');

    // CSP kept as defence in depth.
    res.setHeader('Content-Security-Policy', "script-src 'self'");

    res.cookie('session', 'test-session-token-12345', { httpOnly: false });

    const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Search (SECURE)</title>
<script src="/angular.min.js"></script>
</head>
<body>
<div ng-app="">
  <h1>Search Results</h1>
  <p>You searched for:</p>
  <div>${search}</div>
  <p>---</p>
  <p>No results found.</p>
</div>
</body>
</html>`;

    res.setHeader('Content-Type', 'text/html');
    res.send(html);
});

// Serve AngularJS 1.7.9 (sandbox removed) as defence in depth.
app.get('/angular.min.js', (req, res) => {
    res.sendFile(path.join(__dirname, 'angular-secure.min.js'));
});

app.listen(PORT, () => {
    console.log(`[lab-secure] SECURE variant listening on http://127.0.0.1:${PORT}`);
    console.log('[lab-secure] search param is HTML-escaped; AngularJS 1.7.9 (no sandbox)');
});
