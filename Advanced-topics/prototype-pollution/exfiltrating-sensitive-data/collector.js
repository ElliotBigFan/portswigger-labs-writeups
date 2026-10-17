'use strict';

/*
 * ═══════════════════════════════════════════════════════════════════════════
 *  Local stand-in for Burp Collaborator (OOB interaction collector).
 *
 *  Runs inside the compose network as http://collector:8888 — that is the
 *  URL the vim payloads type into their `:!` ex command. On the host you
 *  read the captured interactions on http://localhost:4802/logs
 *
 *    GET  /logs   -> the JSON list of every recorded interaction
 *    GET  /reset  -> clear the list
 *    <anything>   -> recorded as { time, method, path, body } and answered
 *                    with {"received":true} — including POSTs carrying the
 *                    base64-wrapped exfiltrated data.
 * ═══════════════════════════════════════════════════════════════════════════
 */

const http = require('http');

const logs = [];

const server = http.createServer((req, res) => {
    const path = req.url.split('?')[0];

    if (req.method === 'GET' && path === '/logs') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(logs, null, 2));
        return;
    }

    if (req.method === 'GET' && path === '/reset') {
        logs.length = 0;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"reset":true}');
        return;
    }

    // Record ANY other request (the exfiltration payloads POST here).
    let body = '';
    req.setEncoding('utf8');
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
        const entry = {
            time: new Date().toISOString(),
            method: req.method,
            path: req.url,
            body: body
        };
        logs.push(entry);
        console.log('[collector] ' + req.method + ' ' + req.url + ' body=' + JSON.stringify(body));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"received":true}');
    });
});

server.listen(8888, () => {
    console.log('[collector] OOB collector listening on :8888 (compose network: http://collector:8888)');
});
