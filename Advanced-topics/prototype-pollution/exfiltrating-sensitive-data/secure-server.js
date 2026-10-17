'use strict';

/*
 * ═══════════════════════════════════════════════════════════════════════════
 *  SECURE version of the lab — run with:  node secure-server.js
 *  (or via the `lab-secure` service in docker-compose.yml, port 4801)
 *
 *  Fix applied, mapped 1:1 onto the flaw:
 *
 *  FIX — Allowlist copy instead of an arbitrary-key recursive merge
 *    POST /my-account/change-address no longer calls merge(user, body).
 *    Only the five known address fields are copied, and only when the
 *    supplied value is a string. A `__proto__` key in the JSON body is
 *    simply never read, so Object.prototype cannot be polluted — which
 *    also kills both downstream gadgets for free:
 *      - "json spaces": responses stay compact (no detection oracle);
 *      - execSync shell/input: the maintenance jobs keep running under
 *        /bin/sh with no attacker input, so jobs keep succeeding and no
 *        out-of-band interaction ever fires.
 *
 *  Defence in depth (production recommendations, not implemented here):
 *    - Reject `__proto__` / `constructor` / `prototype` keys at the parser
 *      boundary (body-parser + a schema validator such as @hapi/joi).
 *    - Use Object.create(null) / Object.setPrototypeOf(obj, null) for
 *      untrusted dictionaries, or Object.freeze(Object.prototype).
 *    - Never pass unvalidated option objects (or objects built from
 *      request data) to child_process / template engines / other sinks.
 * ═══════════════════════════════════════════════════════════════════════════
 */

const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const { execSync } = require('child_process');

const app = express();
const PORT = process.env.PORT || 3000;

const SECRET_FILE = '/home/carlos/secret';

const TASKS = {
    'db-cleanup': { description: 'Database cleanup' },
    'fs-cleanup': { description: 'Filesystem cleanup' }
};

let labSolved = false;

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

// ── FIX : the only keys that may ever reach the user object ────────────────
const ADDRESS_FIELDS = ['address_line_1', 'address_line_2', 'city', 'postcode', 'country'];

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
       <code>/home/carlos/secret</code> and submit it using the button above.
       In this FIXED variant the address change copies only allowlisted
       fields, so <code>__proto__</code> pollution is impossible.</p>
    <p>Lab credentials: <code>wiener:peter</code>.</p>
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
 * THE FIX: only the five known address fields are copied, and only when the
 * supplied value is a string. No recursive merge, no arbitrary keys — a
 * `__proto__` key in the body is never touched, so Object.prototype stays
 * clean and neither the `json spaces` oracle nor the execSync `shell`/`input`
 * gadget can ever fire in this process.
 */
app.post('/my-account/change-address', express.json(), (req, res) => {
    const auth = currentUser(req);
    if (!auth) return res.status(401).json({ error: 'You must be logged in to change your address.' });
    const user = auth.user;
    const body = req.body || {};
    for (const field of ADDRESS_FIELDS) {
        if (typeof body[field] === 'string') {
            user[field] = body[field];
        }
    }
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
 * Same jobs runner as the vulnerable server. It is safe here for one reason
 * only: this process' Object.prototype can never be polluted, so `shell` and
 * `input` resolve to undefined and execSync runs the command under /bin/sh.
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
        if (!meta) continue;
        let success = true;
        try {
            execSync('node /app/jobs/' + name + '.js', { cwd: '/home/carlos' });
        } catch (err) {
            console.log('[jobs] task ' + name + ' failed with status ' + (err && err.status));
            success = false;
        }
        results.push({ description: meta.description, name: name, success: success });
    }
    res.json({ results: results });
});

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
<title>Exfiltrating sensitive data via server-side prototype pollution (secure)</title>
<style>
  * { box-sizing: border-box; }
  body { margin: 0; font-family: Arial, Helvetica, sans-serif; color: #2d2d2d; background: #fafafa; }
  .lab-header { background: linear-gradient(90deg, #003366, #1b6ec2); color: #fff; padding: 14px 0; }
  .lab-header .container { display: flex; align-items: center; gap: 14px; flex-wrap: wrap; }
  .brand { font-weight: bold; letter-spacing: 1px; background: rgba(255,255,255,.25); padding: 4px 8px; border-radius: 3px; }
  .lab-title { font-size: 14px; }
  .badge { font-size: 11px; padding: 3px 10px; border-radius: 10px; background: #27ae60; color: #fff; }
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
    <span class="badge">SECURE</span>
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
    console.log('[lab-secure] Exfiltrating sensitive data via server-side prototype pollution (FIXED)');
    console.log('[lab-secure] Listening on http://127.0.0.1:' + PORT);
});
