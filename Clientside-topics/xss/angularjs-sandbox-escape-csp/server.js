/*
 * ============================================================================
 *  PortSwigger Web Security Academy -- white-box reimplementation
 *  Lab: "Reflected XSS with AngularJS sandbox escape and CSP"  (EXPERT)
 *
 *  Challenge: perform a reflected XSS attack that bypasses the CSP and the
 *  AngularJS expression sandbox, then calls alert(document.cookie).
 *
 *  Two independent defences are present:
 *
 *  FLAW #1 -- Reflected XSS
 *    The `search` query parameter is interpolated into the response HTML with
 *    NO output encoding. Any HTML the attacker supplies is rendered raw.
 *
 *  DEFENCE -- CSP
 *    Every response carries:  Content-Security-Policy: script-src 'self'
 *    This blocks inline <script> tags and inline event handlers (onclick=,
 *    onerror=, etc.) -- but does NOT block AngularJS directives (ng-focus,
 *    ng-click, etc.).
 *
 *  DEFENCE -- AngularJS sandbox
 *    AngularJS 1.4.8 ships with an expression sandbox that prevents Angular
 *    expressions from accessing the global `window` object. The official
 *    solution bypasses this sandbox via the orderBy filter iterating over
 *    $event.composedPath() (a Chrome-specific API that returns the DOM event
 *    propagation path, whose last element is `window`).
 *
 *  The chain: reflected HTML injection -> AngularJS ng-focus directive (not
 *  blocked by CSP) -> orderBy filter + composedPath() -> sandbox escape ->
 *  alert(document.cookie).
 * ============================================================================
 */

const express = require('express');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 5000;

// -- Routes ----------------------------------------------------------------

app.get('/', (req, res) => {
    // The search parameter is fully attacker-controlled.
    const search = req.query.search || '';

    // CSP: block inline scripts and inline event handlers.
    // AngularJS directives (ng-focus, ng-click, etc.) are NOT blocked by this
    // policy because they are not <script> elements and not inline event
    // handler attributes -- they are custom HTML attributes processed by the
    // AngularJS library (loaded from 'self').
    res.setHeader('Content-Security-Policy', "script-src 'self'");

    // Set a non-httpOnly cookie so alert(document.cookie) shows something.
    res.cookie('session', 'test-session-token-12345', { httpOnly: false });

    // VULNERABILITY: the search parameter is reflected as RAW HTML.
    // No escaping, no encoding, no sanitisation.
    const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Search</title>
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

// Serve the local AngularJS 1.4.8 copy (has the expression sandbox).
app.get('/angular.min.js', (req, res) => {
    res.sendFile(path.join(__dirname, 'angular.min.js'));
});

app.listen(PORT, () => {
    console.log(`[lab] Reflected XSS with AngularJS sandbox escape and CSP`);
    console.log(`[lab] Listening on http://127.0.0.1:${PORT}`);
    console.log('[lab] (VULNERABLE server -- switch to secure-server.js to compare)');
});
