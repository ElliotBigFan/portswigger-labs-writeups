'use strict';

/*
 * ═══════════════════════════════════════════════════════════════════════════
 *  PortSwigger Web Security Academy — white-box reimplementation
 *  Lab: "Exfiltrating sensitive data via server-side prototype pollution" (EXPERT)
 *
 *  Challenge: exfiltrate the contents of /home/carlos/secret and submit it
 *  via the banner form. Unlike the other prototype-pollution labs, this lab
 *  hands you escalated privileges already — wiener:peter IS an administrator
 *  (OWN `isAdmin: true` property) — so the whole exercise is the crossing
 *  from "attacker-controlled JSON body" to arbitrary command execution and
 *  out-of-band exfiltration.
 *
 *  The chain, in three parts:
 *
 *  FLAW #1 — Prototype pollution source (POST /my-account/change-address)
 *    The address form submits flat JSON. express.json() parses the raw body
 *    with JSON.parse, which creates an OWN "__proto__" DATA property on the
 *    parsed object (JSON.parse uses CreateDataProperty, bypassing the usual
 *    __proto__ setter). The body is then merged into the user object with a
 *    VULNERABLE recursive merge: the `dst[k] = dst[k] || {}` pattern resolves
 *    the "__proto__" key to Object.prototype, so the nested object is merged
 *    straight INTO Object.prototype. From that moment on, every plain object
 *    in the process "has" the polluted properties.
 *
 *  GADGET #2 — Detection sink: res.json() and the "json spaces" setting
 *    Express' res.json() stringifies with app.get('json spaces'), and the app
 *    settings object is a plain {} — so the lookup inherits through
 *    Object.prototype. Polluting Object.prototype["json spaces"] = 10 makes
 *    every JSON response come back indented with 10 spaces: a free, harmless
 *    oracle proving the pollution worked.
 *
 *  GADGET #3 — RCE sink: POST /admin/jobs and execSync's shell/input options
 *    Each maintenance task runs via
 *        child_process.execSync('node /app/jobs/<task>.js', { cwd: '/home/carlos' })
 *    The options object has NO own `shell` or `input` properties, so Node
 *    resolves BOTH through the (pollutable) prototype chain:
 *      - Object.prototype.shell = 'vim'            → the "command" runs inside
 *        vim instead of /bin/sh (execSync accepts any program as the shell);
 *      - Object.prototype.input = ':! <cmd>\n'    → written to the child's
 *        stdin, i.e. vim receives the ex command `:! <cmd>` + Enter.
 *    vim executes <cmd> in a real shell — with its output (or the target
 *    file itself) pipeable to the attacker's collector. vim then hits EOF and
 *    exits with status 1, so execSync THROWS and the job is reported as
 *    failed — but the exfiltration has already happened. The real lab behaves
 *    the same way: the maintenance jobs "fail" while the Collaborator
 *    interaction still lands.
 * ═══════════════════════════════════════════════════════════════════════════
 */

const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const { execSync } = require('child_process');

const app = express();
const PORT = process.env.PORT || 3000;

const SECRET_FILE = '/home/carlos/secret';

// The maintenance jobs the admin panel can run (allowlisted names only —
// `task` is interpolated into a shell command, so unknown names are dropped).
const TASKS = {
    'db-cleanup': { description: 'Database cleanup' },
    'fs-cleanup': { description: 'Filesystem cleanup' }
};

// ── Simulated "platform" state (see /submit-solution below) ────────────────
let labSolved = false;

// ── In-memory users ─────────────────────────────────────────────────────────
// wiener is an administrator in this lab (OWN `isAdmin` property): the
// challenge starts with escalated privileges and is purely about the
// pollution → RCE → exfiltration chain.
const users = {
    wiener: {
        username: 'wiener', password: 'peter',
        firstname: 'Peter', lastname: 'Wiener',
        address_line_1: '47a Bridgelane', address_line_2: '',
        city: 'Bath', postcode: 'BA1 1BA', country: 'UK',
        isAdmin: true
    },
    carlos: {
        username: 'carlos', password: 'carlos',
        firstname: 'Carlos', lastname: 'Montoya',
        address_line_1: '', address_line_2: '',
        city: '', postcode: '', country: ''
    },
    administrator: {
        username: 'administrator', password: 'administrator',
        firstname: 'Ad', lastname: 'Ministrator',
        address_line_1: '', address_line_2: '',
        city: '', postcode: '', country: ''
    }
};

// sessionId -> { username, csrf }
const sessions = new Map();

// ────────────────────────────────────────────────────────────────────────────
//  VULNERABILITY #1 : the recursive merge (THE prototype pollution source)
//
//  merge(user, body) applies the flat JSON address body to the user object.
//  `dst[k] = dst[k] || {}` looks harmless, but for the key "__proto__":
//      dst["__proto__"]  →  Object.prototype   (read through the proto chain)
//  which is truthy, so the nested object from the JSON body is then merged
//  INTO Object.prototype. There is NO allowlist of accepted keys and no
//  __proto__/constructor filter, so any client-supplied key is trusted.
// ────────────────────────────────────────────────────────────────────────────
function isMergeable(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
function merge(dst, src) {
    for (const k of Object.keys(src)) {
        if (isMergeable(src[k])) { dst[k] = dst[k] || {}; merge(dst[k], src[k]); }
        else { dst[k] = src[k]; }
    }
}

// ── Session / auth helpers ──────────────────────────────────────────────────
function getCookie(req, name) {
    const header = req.headers.cookie || '';
    for (const part of header.split(';')) {
        const idx = part.indexOf('=');
        if (idx === -1) continue;
        if (part.slice(0, idx).trim() === name) {
            return decodeURIComponent(part.slice(idx + 1).trim());
        }
    }
    return null;
}

function currentUser(req) {
    const sid = getCookie(req, 'session');
    if (!sid) return null;
    const session = sessions.get(sid);
    if (!session) return null;
    return { sessionId: sid, session: session, user: users[session.username] };
}

// ── Routes ──────────────────────────────────────────────────────────────────

app.get('/', (req, res) => {
    const auth = currentUser(req);
    const notice = req.query.submission === 'incorrect'
        ? 'Incorrect answer. Try again.' : '';
    const body = `
<main class="container">
  <div class="panel">
    <h2>Blog</h2>
    <p>Welcome to the blog. ${auth ? 'Logged in as <strong>' + esc(auth.user.username) + '</strong>.' : ''}</p>
    <p class="goal"><strong>Goal:</strong> exfiltrate the contents of
       <code>/home/carlos/secret</code> (the maintenance jobs run as
       <code>child_process.execSync</code> from <code>/home/carlos</code>), then
       submit the secret using the button above.</p>
    <p>You already have administrator privileges: log in with
       <code>wiener:peter</code>.</p>
    <nav>
      ${auth ? '<a href="/my-account">My account</a> · <a href="/admin">Admin panel</a> · <a href="/logout">Log out</a>' : '<a href="/login">Log in</a>'}
    </nav>
  </div>
</main>`;
    res.type('html').send(pageShell({ body: body, notice: notice }));
});

app.get('/login', (req, res) => {
    if (currentUser(req)) return res.redirect(303, '/');
    res.type('html').send(loginPage(''));
});

app.post('/login', express.urlencoded({ extended: false }), (req, res) => {
    const username = (req.body && req.body.username) || '';
    const password = (req.body && req.body.password) || '';
    const user = users[username];
    if (!user || user.password !== password) {
        return res.status(401).type('html').send(loginPage('Invalid username or password'));
    }
    const sessionId = crypto.randomBytes(16).toString('hex');
    sessions.set(sessionId, { username: username, csrf: crypto.randomBytes(8).toString('hex') });
    res.setHeader('Set-Cookie', 'session=' + sessionId + '; HttpOnly; Path=/; SameSite=Lax');
    res.redirect(303, '/');
});

app.get('/logout', (req, res) => {
    const sid = getCookie(req, 'session');
    if (sid) sessions.delete(sid);
    res.setHeader('Set-Cookie', 'session=; HttpOnly; Path=/; Max-Age=0');
    res.redirect(303, '/');
});

app.get('/my-account', (req, res) => {
    const auth = currentUser(req);
    if (!auth) return res.redirect(303, '/login');
    const user = auth.user;
    const body = `
<main class="container">
  <div class="panel">
    <h2>My account</h2>
    <p>${esc(user.firstname)} ${esc(user.lastname)}</p>
    <h3>Update address</h3>
    <form id="address-form">
      <input type="text" name="address_line_1" placeholder="Address line 1" value="${esc(user.address_line_1)}">
      <input type="text" name="address_line_2" placeholder="Address line 2" value="${esc(user.address_line_2)}">
      <input type="text" name="city" placeholder="City" value="${esc(user.city)}">
      <input type="text" name="postcode" placeholder="Postcode" value="${esc(user.postcode)}">
      <input type="text" name="country" placeholder="Country" value="${esc(user.country)}">
      <input type="hidden" name="sessionId" value="${esc(auth.sessionId)}">
      <button type="submit">Update address</button>
    </form>
    <p id="addr-status"></p>
    <pre id="addr-response"></pre>
  </div>
</main>
<script>
(function () {
  var form = document.getElementById('address-form');
  form.addEventListener('submit', function (e) {
    e.preventDefault();
    // The real lab posts the address as FLAT JSON via fetch():
    var payload = {
      address_line_1: form.elements['address_line_1'].value,
      address_line_2: form.elements['address_line_2'].value,
      city: form.elements['city'].value,
      postcode: form.elements['postcode'].value,
      country: form.elements['country'].value,
      sessionId: form.elements['sessionId'].value
    };
    fetch('/my-account/change-address', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    }).then(function (r) { return r.json(); }).then(function (data) {
      document.getElementById('addr-status').textContent = 'Address updated.';
      document.getElementById('addr-response').textContent = JSON.stringify(data);
    });
  });
})();
</script>`;
    res.type('html').send(pageShell({ body: body }));
});

/*
 * THE POLLUTION SOURCE.
 * The address form (and any raw request Burp cares to send) posts flat JSON.
 * express.json() keeps an OWN "__proto__" data property on the parsed body,
 * and merge() walks straight into Object.prototype with it. There is no
 * input filter in this lab — `__proto__` works directly.
 */
app.post('/my-account/change-address', express.json(), (req, res) => {
    const auth = currentUser(req);
    if (!auth) return res.status(401).json({ error: 'You must be logged in to change your address.' });
    const user = auth.user;
    const body = req.body || {};
    console.log('[change-address] merging keys: ' + Object.keys(body).join(', '));
    merge(user, body);
    // The JSON response is the `json spaces` detection sink: once
    // Object.prototype["json spaces"] is polluted, this comes back indented.
    res.json({
        username: user.username,
        firstname: user.firstname,
        lastname: user.lastname,
        address_line_1: user.address_line_1,
        address_line_2: user.address_line_2,
        city: user.city,
        postcode: user.postcode,
        country: user.country,
        isAdmin: !!user.isAdmin
    });
});

app.get('/admin', (req, res) => {
    const auth = currentUser(req);
    if (!auth) return res.redirect(303, '/login');
    if (!auth.user.isAdmin) {
        return res.status(403).type('html').send(pageShell({
            body: '<main class="container"><div class="panel"><h2>Admin panel</h2>' +
                  '<p>Admin interface is only available if you have admin privileges.</p></div></main>'
        }));
    }
    const body = `
<main class="container">
  <div class="panel">
    <h2>Admin panel</h2>
    <h3>Maintenance jobs</h3>
    <form id="jobs-form">
      <label><input type="checkbox" name="tasks" value="db-cleanup" checked> Database cleanup</label><br>
      <label><input type="checkbox" name="tasks" value="fs-cleanup" checked> Filesystem cleanup</label><br>
      <input type="hidden" name="csrf" value="${esc(auth.session.csrf)}">
      <input type="hidden" name="sessionId" value="${esc(auth.sessionId)}">
      <button type="submit">Run maintenance jobs</button>
    </form>
    <div id="jobs-results"></div>
  </div>
</main>
<script>
(function () {
  var form = document.getElementById('jobs-form');
  form.addEventListener('submit', function (e) {
    e.preventDefault();
    var tasks = [];
    var boxes = form.querySelectorAll('input[name=tasks]:checked');
    for (var i = 0; i < boxes.length; i++) tasks.push(boxes[i].value);
    // Same shape as the real lab: {"csrf":"...","sessionId":"...","tasks":[...]}
    var payload = {
      csrf: form.elements['csrf'].value,
      sessionId: form.elements['sessionId'].value,
      tasks: tasks
    };
    fetch('/admin/jobs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    }).then(function (r) { return r.json(); }).then(function (data) {
      var out = document.getElementById('jobs-results');
      var html = '<table><tr><th>Job</th><th>Description</th><th>Status</th></tr>';
      (data.results || []).forEach(function (row) {
        html += '<tr><td>' + row.name + '</td><td>' + row.description +
                '</td><td>' + (row.success ? 'OK' : 'FAILED') + '</td></tr>';
      });
      out.innerHTML = html + '</table>';
    });
  });
})();
</script>`;
    res.type('html').send(pageShell({ body: body }));
});

/*
 * THE EXFIL SINK.
 * The admin panel runs the selected maintenance jobs. Each task is executed
 * as a SYSTEM COMMAND from /home/carlos. The options object literal below has
 * NO own `shell` or `input` properties — exactly like the real lab — so both
 * are read through the prototype chain (GADGET #3). A clean run exits 0;
 * a polluted `shell: vim` run executes the polluted `input` ex command and
 * then throws (vim exits with status 1), which we report as success:false.
 */
app.post('/admin/jobs', express.json(), (req, res) => {
    const auth = currentUser(req);
    if (!auth || !auth.user.isAdmin) {
        return res.status(403).json({ error: 'Admin interface is only available if you have admin privileges' });
    }
    const body = req.body || {};
    if (typeof body.csrf !== 'string' || body.csrf !== auth.session.csrf) {
        return res.status(403).json({ error: 'Invalid CSRF token' });
    }
    if (body.sessionId !== auth.sessionId) {
        return res.status(403).json({ error: 'Invalid session' });
    }
    const requested = Array.isArray(body.tasks) ? body.tasks : [];
    const results = [];
    for (const name of requested) {
        const meta = TASKS[name];
        if (!meta) continue; // unknown task names are never interpolated into the command
        let success = true;
        try {
            execSync('node /app/jobs/' + name + '.js', { cwd: '/home/carlos' });
        } catch (err) {
            // The polluted run lands here: vim exits with status 1 so
            // execSync throws — even though the payload already executed
            // (the exfiltration has already happened by the time this fires).
            console.log('[jobs] task ' + name + ' failed with status ' + (err && err.status));
            success = false;
        }
        results.push({ description: meta.description, name: name, success: success });
    }
    res.json({ results: results });
});

/*
 * "Submit solution" button (the lab banner). The server compares the
 * submitted answer against the REAL contents of /home/carlos/secret, read at
 * submit time — so only a successful exfiltration can solve the lab.
 */
app.post('/submit-solution', express.urlencoded({ extended: false }), (req, res) => {
    const answer = String((req.body && req.body.answer) || '').trim();
    let expected = null;
    try { expected = fs.readFileSync(SECRET_FILE, 'utf8').trim(); } catch (err) { /* lab misconfigured */ }
    if (expected !== null && answer === expected) {
        labSolved = true;
        return res.redirect(303, '/');
    }
    res.redirect(303, '/?submission=incorrect');
});

/* Convenience: clear the solved banner (pollution itself only resets with a
 * container restart — it lives in the process' memory). */
app.post('/reset', (req, res) => {
    labSolved = false;
    res.redirect(303, '/');
});

// ── View helpers ────────────────────────────────────────────────────────────
function esc(value) {
    return String(value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function pageShell(opts) {
    const notice = opts.notice ? '<div class="notice-banner">' + esc(opts.notice) + '</div>' : '';
    const solved = labSolved ? '<div class="solved-banner">Solved - congratulations!</div>' : '';
    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exfiltrating sensitive data via server-side prototype pollution</title>
<style>
  * { box-sizing: border-box; }
  body { margin: 0; font-family: Arial, Helvetica, sans-serif; color: #2d2d2d; background: #fafafa; }
  .lab-header { background: linear-gradient(90deg, #003366, #1b6ec2); color: #fff; padding: 14px 0; }
  .lab-header .container { display: flex; align-items: center; gap: 14px; flex-wrap: wrap; }
  .brand { font-weight: bold; letter-spacing: 1px; background: rgba(255,255,255,.25); padding: 4px 8px; border-radius: 3px; }
  .lab-title { font-size: 14px; }
  .badge { font-size: 11px; padding: 3px 10px; border-radius: 10px; background: #8e44ad; color: #fff; }
  .submit-form input { padding: 5px 8px; border-radius: 3px; border: 0; }
  .submit-form button { background: #f39c12; border: 0; color: #fff; padding: 6px 14px; border-radius: 3px; cursor: pointer; font-weight: bold; }
  .solved-banner { background: #27ae60; color: #fff; text-align: center; padding: 10px; font-weight: bold; }
  .notice-banner { background: #c0392b; color: #fff; text-align: center; padding: 10px; font-weight: bold; }
  .container { max-width: 900px; margin: 0 auto; padding: 0 16px; }
  .panel { background: #fff; border: 1px solid #ddd; border-radius: 4px; padding: 20px; margin: 20px 0; }
  .panel h2 { margin-top: 0; }
  form input[type=text] { width: 100%; padding: 8px; margin: 6px 0; }
  form button { padding: 8px 18px; margin-top: 8px; }
  table { border-collapse: collapse; margin-top: 12px; }
  th, td { border: 1px solid #ddd; padding: 6px 12px; text-align: left; }
  code { background: #f0f0f0; padding: 1px 4px; border-radius: 3px; }
  pre { background: #f6f8fa; padding: 10px; border-radius: 4px; overflow-x: auto; }
</style>
</head>
<body>
<header class="lab-header">
  <div class="container">
    <span class="brand">ACADEMY</span>
    <span class="lab-title">Exfiltrating sensitive data via server-side prototype pollution</span>
    <span class="badge">EXPERT</span>
    <form method="POST" action="/submit-solution" class="submit-form">
      <input type="text" name="answer" placeholder="Enter the secret">
      <button type="submit">Submit solution</button>
    </form>
  </div>
</header>
${solved}
${notice}
${opts.body}
<footer class="container">
  <form method="POST" action="/reset">
    <button class="btn-link" type="submit">Reset solved banner</button>
  </form>
</footer>
</body>
</html>`;
}

function loginPage(error) {
    const err = error ? '<p class="notice-banner">' + esc(error) + '</p>' : '';
    const body = `
<main class="container">
  <div class="panel">
    <h2>Log in</h2>
    ${err}
    <form method="POST" action="/login">
      <input type="text" name="username" placeholder="Username">
      <input type="password" name="password" placeholder="Password">
      <button type="submit">Log in</button>
    </form>
    <p>Lab credentials: <code>wiener:peter</code></p>
  </div>
</main>`;
    return pageShell({ body: body });
}

app.listen(PORT, () => {
    console.log('[lab] Exfiltrating sensitive data via server-side prototype pollution');
    console.log('[lab] Listening on http://127.0.0.1:' + PORT);
    console.log('[lab] (VULNERABLE server - switch to secure-server.js to compare)');
});
