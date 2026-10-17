'use strict';

/*
 * ============================================================================
 *  PortSwigger Web Security Academy - white-box reimplementation
 *  Lab: "Remote code execution via server-side prototype pollution"
 *  (PRACTITIONER)
 *
 *  Challenge: log in as wiener:peter (this lab grants admin rights up front),
 *  pollute Object.prototype through the JSON merge behind
 *  POST /my-account/change-address, then ride the child_process.fork()
 *  "execArgv" gadget used by POST /admin/jobs to execute:
 *
 *      rm /home/carlos/morale.txt
 *
 *  FLAW #1 - the pollution SOURCE: unfiltered recursive merge
 *    express.json() keeps a "__proto__" key from a raw JSON body as an OWN
 *    data property (JSON.parse uses DefineOwnProperty and never invokes the
 *    __proto__ setter). merge() then recurses into dst["__proto__"] - which
 *    for a plain object resolves to Object.prototype - and writes the
 *    attacker's keys straight onto Object.prototype.
 *
 *  FLAW #2 - the pollution SINK: fork() with NO options object
 *    The admin panel runs "maintenance jobs" by forking each job script as a
 *    separate node process: child_process.fork(path). Node normalises the
 *    missing `options` argument to a fresh {} and then reads
 *    options.execArgv THROUGH THE PROTOTYPE CHAIN. Once
 *    Object.prototype.execArgv is polluted with ["--eval=<code>"], every
 *    forked job process evaluates <code> at startup instead of running the
 *    job script - so the runner never receives the IPC "success" message
 *    and the admin UI reports that both jobs have failed.
 *
 *  Detection gadget (from the official lab): polluting
 *    Object.prototype["json spaces"] makes res.json() pretty-print with the
 *    polluted indent width - express resolves the "json spaces" setting
 *    through the prototype chain too.
 *
 *  Version pins are LOAD-BEARING (verified empirically):
 *    - node:14-alpine (node 14.21.3): fork() still resolves execArgv through
 *      the prototype chain. Node 20 is patched.
 *    - express 4.17.1 EXACTLY: res.json() still resolves the "json spaces"
 *      setting through Object.prototype. Express 4.21+ is patched.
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

// -- In-memory "database" ---------------------------------------------------
// NOTE: wiener's `isAdmin: true` is an OWN property. The real lab gives you
// the escalated privileges up front, so no admin-toggle pollution is needed:
// this lab is about the RCE gadget only.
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
// VULNERABILITY #1 : the unfiltered recursive merge (the pollution SOURCE)
// ============================================================================
/*
 * A flat JSON body parsed by express.json() keeps "__proto__" as an OWN
 * enumerable data property. merge() treats it like any other key:
 *
 *   k = "__proto__"
 *   isMergeable(src["__proto__"])                 -> true (a plain object)
 *   dst["__proto__"] = dst["__proto__"] || {}     -> resolves to dst's
 *                                                   prototype, i.e.
 *                                                   Object.prototype
 *   merge(dst["__proto__"], src["__proto__"])    -> writes the attacker's
 *                                                   keys ONTO
 *                                                   Object.prototype
 *
 * Keep this function EXACTLY as it is: the `dst[k] = dst[k] || {}` pattern
 * is what turns a prototype-chain lookup into a global write primitive.
 */
function isMergeable(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
function merge(dst, src) {
  for (const k of Object.keys(src)) {
    if (isMergeable(src[k])) { dst[k] = dst[k] || {}; merge(dst[k], src[k]); }
    else { dst[k] = src[k]; }
  }
}

// ============================================================================
// VULNERABILITY #2 : the maintenance-job runner (the pollution SINK)
// ============================================================================
/*
 * Registry of the maintenance jobs exposed in the admin panel. Each job is
 * a standalone script in ./jobs that reports back over the fork IPC channel
 * with process.send({ task, success: true }).
 */
const JOBS = {
    'db-cleanup': { name: 'db-cleanup', description: 'Database cleanup' },
    'fs-cleanup': { name: 'fs-cleanup', description: 'Filesystem cleanup' }
};
const JOB_TIMEOUT_MS = 5000;

/*
 * Runs one maintenance job. Note the fork() call: NO options object is
 * passed, so inside fork() options.execArgv is read from the prototype
 * chain of a fresh {}. A polluted Object.prototype.execArgv therefore
 * becomes the argv of every forked child:
 *
 *   fork('/app/jobs/db-cleanup.js')
 *     -> node --eval=<polluted code> /app/jobs/db-cleanup.js ...
 *
 * The --eval code runs INSTEAD of the job script, so the child never sends
 * the IPC "success" message: the job is reported as failed while the
 * payload still executes - exactly the behaviour of the official lab.
 */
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
            // VULNERABLE SINK: fork() with no options object.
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

// Home page. The banner flips once the RCE deletes Carlos's morale file.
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

// Account page with the address form. In the real lab the form submits flat
// JSON to /my-account/change-address via fetch(); intercepting that request
// in Burp Repeater is where the "__proto__" payloads get typed.
app.get('/my-account', (req, res) => {
    const session = currentSession(req);
    if (!session) return res.redirect(303, '/login');
    const user = users[session.username];
    const token = getSessionToken(req);
    res.type('html').send(accountPage(user, token, false));
});

// THE POLLUTION SOURCE. No input filter in this lab: every key of the JSON
// body - including "__proto__" - is merged into the user object.
app.post('/my-account/change-address', (req, res) => {
    const session = currentSession(req);
    if (!session) return res.status(401).json({ error: 'Login required' });
    const user = users[session.username];

    // VULNERABLE: unfiltered recursive merge of the flat JSON body.
    merge(user, req.body);

    // JSON response doubles as the "json spaces" detection sink.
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

// Admin panel (this lab already grants wiener isAdmin: true).
app.get('/admin', (req, res) => {
    const session = currentSession(req);
    if (!session) return res.redirect(303, '/login');
    const user = users[session.username];
    if (!user.isAdmin) return res.status(403).type('text').send('Admin account required');
    res.type('html').send(adminPage(session.csrf, getSessionToken(req)));
});

// THE RCE SINK: forks one node process per maintenance job.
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

// JSON parse errors and friends.
app.use((err, req, res, next) => { // eslint-disable-line no-unused-vars
    if (err && err.type === 'entity.parse.failed') {
        return res.status(400).json({ error: 'Invalid JSON body' });
    }
    console.log('[lab] unhandled error:', err && err.message);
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
  .lab-header { background: linear-gradient(90deg, #003366, #1b6ec2); color: #fff; padding: 14px 0; }
  .lab-header .container { display: flex; align-items: center; gap: 14px; }
  .brand { font-weight: bold; letter-spacing: 1px; background: rgba(255,255,255,.25); padding: 4px 8px; border-radius: 3px; }
  .lab-title { font-size: 14px; }
  .badge { font-size: 11px; padding: 3px 10px; border-radius: 10px; background: #8e44ad; color: #fff; }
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
  .nav-bottom a { color: #1b6ec2; margin-right: 14px; }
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
<title>Remote code execution via server-side prototype pollution</title>
<style>${BASE_CSS}</style>
</head>
<body>
<header class="lab-header">
  <div class="container">
    <span class="brand">ACADEMY</span>
    <span class="lab-title">Remote code execution via server-side prototype pollution</span>
    <span class="badge">PRACTITIONER</span>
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
    console.log('[lab] Remote code execution via server-side prototype pollution (VULNERABLE)');
    console.log(`[lab] Listening on http://127.0.0.1:${PORT}`);
    console.log(`[lab] morale file present at startup: ${fs.existsSync(MORALE_FILE)}`);
    console.log('[lab] Switch to secure-server.js (docker compose service "lab-secure") to compare');
});
