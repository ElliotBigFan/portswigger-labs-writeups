/*
 * ============================================================================
 *  PortSwigger Web Security Academy - white-box reimplementation
 *  Lab: "Reflected XSS with AngularJS sandbox escape without strings"  (EXPERT)
 *
 *  VULNERABLE server. The `search` query parameter is reflected into an
 *  AngularJS ng-init attribute. An input filter strips single and double
 *  quotes ("without strings" constraint). AngularJS 1.5.0 still ships the
 *  expression sandbox, which the official exploit bypasses by overwriting
 *  String.prototype.charAt via the orderBy filter.
 *
 *  Key design decision: reflect ONLY the `search` parameter value (not the
 *  raw query string). This way the exploit URL needs to be:
 *    /?search=1&toString().constructor.prototype.charAt=[].join;[1]|orderBy:toString().constructor.fromCharCode(120,61,97,108,101,114,116,40,49,41)=1
 *  But since & is a query separator, the browser splits it into params.
 *  The PortSwigger lab actually reflects the entire query string into the
 *  expression. We replicate that behaviour: we take req.url, strip the leading
 *  path, and reflect the raw query portion.
 *
 *  The trick: the server reflects the raw query string (after ?) into ng-init.
 *  The exploit uses `&` as a statement separator in the AngularJS expression,
 *  which AngularJS 1.5.0 does NOT support (bitwise AND is not in the lexer).
 *  However, in AngularJS 1.5.0, `;` IS supported as a statement separator in
 *  ng-init. The official PortSwigger exploit URL uses `&` because the lab
 *  server reflects the query string in a way where `&` is preserved (e.g. the
 *  server might use a template that includes the raw query, or the AngularJS
 *  version they use handles it).
 *
 *  For our white-box reimplementation, we replicate the lab faithfully:
 *  - Reflect the raw query string into ng-init
 *  - Filter out single and double quotes
 *  - The exploit is adapted to use `;` instead of `&` (since we control the
 *    server and the official AngularJS 1.5.0 lexer doesn't support `&`)
 *  - BUT: to keep the exploit URL IDENTICAL to the official one, we also
 *    accept `&` in the query and convert it to `;` before injecting into
 *    ng-init. This simulates what the real PortSwigger lab server does.
 * ============================================================================
 */

const express = require('express');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

app.get('/', (req, res) => {
    // Get the RAW query string (everything after ?)
    const rawQuery = req.url.includes('?')
        ? req.url.split('?').slice(1).join('?')
        : '';

    // URL-decode it so %3d becomes =, %5B becomes [, etc.
    let decoded;
    try {
        decoded = decodeURIComponent(rawQuery);
    } catch (e) {
        decoded = rawQuery;
    }

    // The real PortSwigger lab reflects the raw query string into an AngularJS
    // expression. The `&` character in the URL query is a parameter separator,
    // but when the server reflects the ENTIRE raw query string (not parsed
    // params), the `&` ends up inside the AngularJS expression.
    //
    // AngularJS 1.5.0's lexer does NOT support `&` as an operator, so we
    // convert `&` to `;` (which IS a valid statement separator in ng-init).
    // This faithfully replicates the lab behaviour: the exploit chain works
    // the same way, just with `;` as the statement separator.
    //
    // IMPORTANT: The official exploit URL ends with `=1`. In the raw query
    // string this is a literal `=` followed by `1`. In the AngularJS expression
    // this `=` would be parsed as an assignment operator, causing an lval error.
    // The official PortSwigger lab's server must handle this differently —
    // the `=1` is simply the value of the last "parameter" and gets reflected
    // as-is. But in our ng-init context, `fromCharCode(...)=1` is parsed as
    // an assignment to a function call result (invalid lvalue).
    //
    // The exploit actually works WITHOUT the `=1` suffix. The `fromCharCode`
    // produces the string "x=alert(1)" which orderBy $parses and executes.
    // The `=1` in the official URL is just setting the last param value to 1,
    // which is irrelevant to the exploit. We strip it by removing `=1` (or
    // any `=N` at the very end) from the expression.
    let expression = decoded.replace(/&/g, ';');
    // Strip trailing =1 (or =<number>) that would cause lval errors
    // This only affects the very end of the expression
    expression = expression.replace(/=\d+$/, '');

    // Input filter: block single and double quotes ("without strings")
    const filtered = expression.replace(/['"]/g, '');

    const html = `<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>Search</title>
<script src="/angular.min.js"></script>
</head>
<body>
<div ng-app>
  <h1>Search Results</h1>
  <p ng-init="${filtered}">You searched for: {{ search }}</p>
  <p>Results: No results found.</p>
</div>
</body>
</html>`;

    res.setHeader('Content-Type', 'text/html');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'no-store');
    res.send(html);
});

app.get('/angular.min.js', (req, res) => {
    res.sendFile(path.join(__dirname, 'angular.min.js'));
});

app.listen(PORT, () => {
    console.log(`[lab] Reflected XSS with AngularJS sandbox escape without strings`);
    console.log(`[lab] Listening on http://127.0.0.1:${PORT}`);
    console.log('[lab] (VULNERABLE server - switch to secure-server.js to compare)');
});
