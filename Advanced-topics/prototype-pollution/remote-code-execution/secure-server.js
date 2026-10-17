'use strict';

/*
 * ============================================================================
 *  SECURE version of the lab - run with:  node secure-server.js
 *  (or via the `lab-secure` service in docker-compose.yml, port 4701)
 *
 *  Fix applied, mapped 1:1 onto the flaw:
 *
 *  FIX - allowlisted address update (kills the pollution SOURCE)
 *    The change-address handler no longer merges arbitrary keys. It copies
 *    ONLY the five known address fields via an allowlist, and each value
 *    is only accepted as a plain string. "__proto__" (or any other
 *    unexpected key) never reaches a dynamic assignment, so
 *    Object.prototype cannot be polluted at all - which means the
 *    child_process.fork() execArgv gadget in /admin/jobs has nothing left
 *    to ride.
 *
 *  Everything else is intentionally identical to the vulnerable build,
 *  including the fork()-with-no-options job runner: the sink is only
 *  dangerous when the source lets you reach it.
 *
 *  Defence in depth (production recommendations, see the PortSwigger
 *  "Preventing vulnerabilities" guidance):
 *    - Use a Map instead of a plain object for keyed stores.
 *    - Reject "__proto__"/"constructor"/"prototype" keys at the edge.
 *    - Prefer Object.create(null) for dictionaries that hold user data.
 *    - Keep runtime dependency versions current: the exact gadgets this lab
 *      uses are patched in newer Node.js and Express releases.
 * ============================================================================
 */

const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { fork } = require('child_process');

const app = express();
const PORT = process.env.PORT || 3000;
const MORALE_FILE = '/home/carlos/morale.txt';

app.use(express.json());

// -- In-memory "database" (identical to the vulnerable build) -----------------
const users = {
    administrator: {
        username: 'administrator', firstname: 'System', lastname: 'Administrator',
        password: 'administrator', isAdmin: true,
        address_line_1: '742 Evergreen Terrace', address_line_2: '',
        city: 'Springfield', postcode: '12345', country: 'USA'
    },
    wiener: {
        username: 'wiener', firstname: 'Peter', lastname: 'Wiener',
        password: 'peter', isAdmin: true,
        address_line_1: '1 Main Street', address_line_2: '',
        city: 'Portland', postcode: '97201', country: 'USA'
    },
    carlos: {
        username: 'carlos', firstname: 'Carlos', lastname: 'Montoya',
        password: 'carlos', isAdmin: false,
        address_line_1: '', address_line_2: '',
        city: '', postcode: '', country: ''
    }
};

// session token -> { username, csrf }
const sessions = new Map();

// -- Session helpers ---------------------------------------------------------

function getSessionToken(req) {
    const header = req.headers.cookie || '';
    const match = /(?:^|;\s*)session=([^;]+)/.exec(header);
    return match ? decodeURIComponent(match[1]) : null;
}

function currentSession(req) {
    const token = getSessionToken(req);
    return token ? sessions.get(token) : null;
}

// ============================================================================
// FIX : allowlisted address update (no arbitrary-key merge, no pollution)
// ============================================================================

// Only these fields may ever be written onto the user object, and only as
// plain strings. "__proto__" is simply not in the list.
const ADDRESS_FIELDS = ['address_line_1', 'address_line_2', 'city', 'postcode', 'country'];

function updateAddress(user, body) {
    for (const field of ADDRESS_FIELDS) {
        if (typeof body[field] === 'string') {
            user[field] = body[field];
        }
    }
}

// -- The maintenance-job runner: intentionally IDENTICAL to the vulnerable
//    build (fork() with no options object). With the source fixed, the
//    prototype chain stays clean and execArgv resolves to nothing.
const JOBS = {
    'db-cleanup': { name: 'db-cleanup', description: 'Database cleanup' },
    'fs-cleanup': { name: 'fs-cleanup', description: 'Filesystem cleanup' }
};
const JOB_TIMEOUT_MS = 5000;

function runJob(task) {
    const job = JOBS[task];
    return new Promise((resolve) => {
        let settled = false;
        let child = null;
        let timer = null;

        const finish = (success, why) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            console.log(`[jobs] ${task}: ${why}`);
            resolve({ description: job.description, name: job.name, success });
        };

        timer = setTimeout(() => {
            if (child) { try { child.kill(); } catch (err) { /* already gone */ } }
            finish(false, 'timed out waiting for the job to report back');
        }, JOB_TIMEOUT_MS);

        try {
            child = fork(path.join(__dirname, 'jobs', task + '.js'));
        } catch (err) {
            return finish(false, `fork failed: ${err.message}`);
        }

        child.on('message', (msg) => {
            finish(true, `reported back: ${JSON.stringify(msg)}`);
        });
        child.on('error', (err) => {
            finish(false, `job process error: ${err.message}`);
        });
        child.on('exit', (code) => {
            finish(false, `job process exited (code=${code}) without reporting success`);
        });
    });
}

// -- Routes ------------------------------------------------------------------

app.get('/', (req, res) => {
    const solved = !fs.existsSync(MORALE_FILE);
    const session = currentSession(req);
    res.type('html').send(homePage(solved, !!session));
});

app.get('/login', (req, res) => {
    if (currentSession(req)) return res.redirect(303, '/my-account');
    res.type('html').send(loginPage(''));
});

app.post('/login', express.urlencoded({ extended: false }), (req, res) => {
    const username = typeof req.body.username === 'string' ? req.body.username : '';
    const password = typeof req.body.password === 'string' ? req.body.password : '';

    const userKnown = Object.prototype.hasOwnProperty.call(users, username);
    if (!userKnown || users[username].password !== password) {
        return res.status(401).type('html').send(loginPage('Invalid username or password'));
    }

    const token = crypto.randomBytes(16).toString('hex');
    sessions.set(token, { username, csrf: crypto.randomBytes(16).toString('hex') });
    res.setHeader('Set-Cookie', `session=${token}; Path=/; HttpOnly`);
    res.redirect(303, '/my-account');
});

app.get('/logout', (req, res) => {
    const token = getSessionToken(req);
    if (token) sessions.delete(token);
    res.setHeader('Set-Cookie', 'session=; Path=/; Max-Age=0');
    res.redirect(303, '/');
});

app.get('/my-account', (req, res) => {
    const session = currentSession(req);
    if (!session) return res.redirect(303, '/login');
    const user = users[session.username];
    const token = getSessionToken(req);
    res.type('html').send(accountPage(user, token, true));
});

// The fixed handler: only known address fields are copied onto the user.
app.post('/my-account/change-address', (req, res) => {
    const session = currentSession(req);
    if (!session) return res.status(401).json({ error: 'Login required' });
    const user = users[session.username];

    updateAddress(user, req.body || {});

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
    const session = currentSession(req);
    if (!session) return res.redirect(303, '/login');
    const user = users[session.username];
    if (!user.isAdmin) return res.status(403).type('text').send('Admin account required');
    res.type('html').send(adminPage(session.csrf, getSessionToken(req)));
});

app.post('/admin/jobs', (req, res) => {
    const token = getSessionToken(req);
    const session = token ? sessions.get(token) : null;
    if (!session) return res.status(401).json({ error: 'Login required' });

    const user = users[session.username];
    if (!user.isAdmin) return res.status(403).json({ error: 'Admin account required' });

    const body = req.body || {};
    if (body.csrf !== session.csrf || body.sessionId !== token) {
        return res.status(403).json({ error: 'Invalid CSRF token' });
    }
    if (!Array.isArray(body.tasks)) {
        return res.status(400).json({ error: 'tasks array required' });
    }
    const known = body.tasks.every((task) => Object.prototype.hasOwnProperty.call(JOBS, task));
    if (!known || body.tasks.length === 0) {
        return res.status(400).json({ error: 'Unknown maintenance job' });
    }

    Promise.all(body.tasks.map(runJob))
        .then((results) => res.json({ results }))
        .catch((err) => res.status(500).json({ error: `Job runner failure: ${err.message}` }));
});

// -- Fallthrough handlers ----------------------------------------------------

app.use((req, res) => {
    res.status(404).type('html').send(notFoundPage());
});

app.use((err, req, res, next) => { // eslint-disable-line no-unused-vars
    if (err && err.type === 'entity.parse.failed') {
        return res.status(400).json({ error: 'Invalid JSON body' });
    }
    console.log('[lab-secure] unhandled error:', err && err.message);
    res.status(500).type('text').send('Internal server error');
});

// -- View helpers ------------------------------------------------------------

function escapeHtml(value) {
    return String(value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

const BASE_CSS = `
  * { box-sizing: border-box; }
  body { margin: 0; font-family: Arial, Helvetica, sans-serif; color: #2d2d2d; background: #fafafa; }
  .lab-header { background: linear-gradient(90deg, #145a32, #27ae60); color: #fff; padding: 14px 0; }
  .lab-header .container { display: flex; align-items: center; gap: 14px; }
  .brand { font-weight: bold; letter-spacing: 1px; background: rgba(255,255,255,.25); padding: 4px 8px; border-radius: 3px; }
  .lab-title { font-size: 14px; }
  .badge { font-size: 11px; padding: 3px 10px; border-radius: 10px; background: #1b6ec2; color: #fff; }
  .solved-banner { background: #27ae60; color: #fff; text-align: center; padding: 10px; font-weight: bold; }
  .unsolved-banner { background: #e67e22; color: #fff; text-align: center; padding: 10px; font-weight: bold; }
  .container { max-width: 900px; margin: 0 auto; padding: 0 16px; }
  .panel { background: #fff; border: 1px solid #ddd; border-radius: 4px; padding: 20px; margin: 20px 0; }
  .panel h2 { margin-top: 0; }
  label { display: block; margin: 8px 0; font-weight: bold; font-size: 13px; }
  input[type=text], input[type=password] { width: 100%; padding: 8px; margin-top: 4px; }
  button { padding: 8px 18px; margin-top: 12px; cursor: pointer; }
  .nav { margin: 12px 0 0; }
  .nav a { color: #fff; margin-right: 14px; }
  .nav-bottom a { color: #145a32; margin-right: 14px; }
  .post { background: #fff; border: 1px solid #ddd; border-radius: 4px; padding: 16px; margin: 14px 0; }
  .post h2 { margin: 0 0 6px; font-size: 18px; }
  .post .meta { color: #777; font-size: 12px; }
  .results-table { border-collapse: collapse; margin-top: 14px; width: 100%; }
  .results-table th, .results-table td { border: 1px solid #ddd; padding: 8px; text-align: left; font-size: 13px; }
  .status-ok { color: #27ae60; font-weight: bold; }
  .status-fail { color: #c0392b; font-weight: bold; }
  .hint { color: #555; font-size: 12px; }
`;

function layout({ nav, banner = '', main }) {
    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Remote code execution via server-side prototype pollution (SECURE)</title>
<style>${BASE_CSS}</style>
</head>
<body>
<header class="lab-header">
  <div class="container">
    <span class="brand">ACADEMY</span>
    <span class="lab-title">Remote code execution via server-side prototype pollution - <b>SECURE build</b></span>
    <span class="badge">FIXED</span>
  </div>
  <div class="container nav">${nav}</div>
</header>
${banner}
<main class="container">
${main}
</main>
</body>
</html>`;
}

function navLinks(loggedIn) {
    return loggedIn
        ? '<a href="/">Blog</a><a href="/my-account">My account</a><a href="/admin">Admin panel</a><a href="/logout">Log out</a>'
        : '<a href="/">Blog</a><a href="/login">Log in</a>';
}

function homePage(solved, loggedIn) {
    const banner = solved
        ? '<div class="solved-banner">Solved - congratulations!</div>'
        : '<div class="unsolved-banner">Lab not solved yet</div>';
    const main = `
  <div class="panel">
    <h2>A prototype-pollution-free blog (or is it?)</h2>
    <p class="hint">Goal: delete the file /home/carlos/morale.txt. Log in with wiener:peter, then take the
    admin panel's "Run maintenance jobs" feature for the RCE ride.</p>
    <p class="hint"><em>Secure build: the change-address handler uses an allowlist, so pollution payloads are inert here.</em></p>
  </div>
  <div class="post">
    <h2>Introducing prototype pollution</h2>
    <p class="meta">Posted by administrator</p>
    <p>JavaScript objects inherit properties from their prototype. Merge user-controlled data without
    filtering keys and you may end up writing to Object.prototype itself...</p>
  </div>
  <div class="post">
    <h2>Maintenance window announced</h2>
    <p class="meta">Posted by administrator</p>
    <p>Our admin panel now runs scheduled maintenance jobs (database cleanup, filesystem cleanup) in
    separate worker processes.</p>
  </div>`;
    return layout({ nav: navLinks(loggedIn), banner, main });
}

function loginPage(error) {
    const errorHtml = error ? `<p class="status-fail">${escapeHtml(error)}</p>` : '';
    const main = `
  <div class="panel">
    <h2>Log in</h2>
    ${errorHtml}
    <form method="POST" action="/login">
      <label>Username<input type="text" name="username"></label>
      <label>Password<input type="password" name="password"></label>
      <button type="submit">Log in</button>
    </form>
  </div>`;
    return layout({ nav: navLinks(false), main });
}

function accountPage(user, sessionId, secureBuild) {
    const secureNote = secureBuild
        ? '<p class="hint">SECURE build: the change-address handler copies known address fields via an allowlist. Pollution payloads are inert here.</p>'
        : '';
    const main = `
  <div class="panel">
    <h2>My account</h2>
    <p>Logged in as: <b>${escapeHtml(user.username)}</b>${user.isAdmin ? ' <span class="status-ok">(administrator)</span>' : ''}</p>
    ${secureNote}
    <h3>Update address</h3>
    <form id="address-form">
      <input type="hidden" name="sessionId" value="${escapeHtml(sessionId)}">
      <label>Address line 1<input type="text" name="address_line_1" value="${escapeHtml(user.address_line_1)}"></label>
      <label>Address line 2<input type="text" name="address_line_2" value="${escapeHtml(user.address_line_2)}"></label>
      <label>City<input type="text" name="city" value="${escapeHtml(user.city)}"></label>
      <label>Postcode<input type="text" name="postcode" value="${escapeHtml(user.postcode)}"></label>
      <label>Country<input type="text" name="country" value="${escapeHtml(user.country)}"></label>
      <button type="submit">Update address</button>
    </form>
    <p id="update-result" class="hint"></p>
  </div>
  <script>
    document.getElementById('address-form').addEventListener('submit', function (e) {
      e.preventDefault();
      var data = {};
      var els = this.elements;
      for (var i = 0; i < els.length; i++) {
        if (els[i].name) { data[els[i].name] = els[i].value; }
      }
      fetch('/my-account/change-address', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(data)
      }).then(function (r) { return r.json(); }).then(function () {
        document.getElementById('update-result').textContent = 'Address updated';
      });
    });
  </script>`;
    return layout({ nav: navLinks(true), main });
}

function adminPage(csrf, sessionId) {
    const main = `
  <div class="panel">
    <h2>Admin panel</h2>
    <h3>Run maintenance jobs</h3>
    <form id="jobs-form">
      <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
      <input type="hidden" name="sessionId" value="${escapeHtml(sessionId)}">
      <label><input type="checkbox" name="tasks" value="db-cleanup"> Database cleanup</label>
      <label><input type="checkbox" name="tasks" value="fs-cleanup"> Filesystem cleanup</label>
      <button type="submit">Run jobs</button>
    </form>
    <div id="job-results"></div>
  </div>
  <script>
    document.getElementById('jobs-form').addEventListener('submit', function (e) {
      e.preventDefault();
      var tasks = [];
      var boxes = this.querySelectorAll('input[name="tasks"]:checked');
      for (var i = 0; i < boxes.length; i++) { tasks.push(boxes[i].value); }
      fetch('/admin/jobs', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          csrf: this.elements['csrf'].value,
          sessionId: this.elements['sessionId'].value,
          tasks: tasks
        })
      }).then(function (r) { return r.json(); }).then(function (data) {
        var rows = '';
        data.results.forEach(function (result) {
          rows += '<tr><td>' + result.name + '</td><td>' + result.description + '</td><td>' +
            (result.success ? '<span class="status-ok">success</span>' : '<span class="status-fail">FAILED</span>') +
            '</td></tr>';
        });
        document.getElementById('job-results').innerHTML =
          '<table class="results-table"><tr><th>Job</th><th>Description</th><th>Status</th></tr>' + rows + '</table>';
      });
    });
  </script>`;
    return layout({ nav: navLinks(true), main });
}

function notFoundPage() {
    const main = `
  <div class="panel">
    <h2>Not found</h2>
    <p>The page you requested does not exist.</p>
  </div>`;
    return layout({ nav: navLinks(false), main });
}

app.listen(PORT, () => {
    console.log('[lab-secure] Remote code execution via server-side prototype pollution (SECURE)');
    console.log(`[lab-secure] Listening on http://127.0.0.1:${PORT}`);
    console.log(`[lab-secure] morale file present at startup: ${fs.existsSync(MORALE_FILE)}`);
});
