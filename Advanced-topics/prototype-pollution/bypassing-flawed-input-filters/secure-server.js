'use strict';

/*
 * ═══════════════════════════════════════════════════════════════════════════
 *  SECURE version of the lab — run with:  node secure-server.js
 *  (or via the `lab-secure` service in docker-compose.yml, port 4601)
 *
 *  Fix applied, mapped 1:1 onto the flaw:
 *
 *  FIX — ALLOWLIST COPY instead of filter + merge.
 *    The change-address handler no longer "cleans" and merges the JSON body
 *    (the flawed `__proto__`-only blocklist plus the recursive merge is gone
 *    entirely). It copies ONLY the five known address fields, and only when
 *    the value is a string. Arbitrary keys — "__proto__",
 *    "constructor"."prototype", anything else — are never read, never merged,
 *    and can never reach Object.prototype.
 *
 *  Observable behaviour vs. the vulnerable build:
 *    - {"constructor":{"prototype":{"json spaces":10}}}  -> response stays
 *      compact (no prototype pollution, json spaces never changes)
 *    - {"constructor":{"prototype":{"isAdmin":true}}}   -> response keeps
 *      isAdmin:false, /admin keeps redirecting
 *
 *  Defence in depth (production recommendations, per PortSwigger's
 *  "Preventing vulnerabilities" guidance — not all implemented here):
 *    - Sanitize property keys BEFORE any merge (block both "__proto__" AND
 *      "constructor"."prototype" paths), and prefer allowlists over
 *      blocklists.
 *    - Use null-prototype objects (Object.create(null)) as merge targets/sources
 *      so injected keys cannot inherit anything.
 *    - Use Map instead of plain objects for keyed server-side data.
 *    - Freeze Object.prototype where feasible (Object.freeze(Object.prototype)).
 * ═════════════════════════════════════════════════════════════════════════
 */

const express = require('express');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

// Forms (login, admin delete) + JSON (the change-address API).
app.use(express.urlencoded({ extended: false }));
app.use(express.json());

// ────────────────────────────────────────────────────────────────────────────
// In-memory state (identical to the vulnerable build, including the
// intentional absence of an own "isAdmin" property on every user).
// ────────────────────────────────────────────────────────────────────────────
function makeUser(username, firstname, lastname, password) {
    return {
        username: username,
        firstname: firstname,
        lastname: lastname,
        password: password,
        address_line_1: '',
        address_line_2: '',
        city: '',
        postcode: '',
        country: ''
    };
}

let users = {};
const sessions = new Map();

function resetState() {
    users = {
        wiener: makeUser('wiener', 'Peter', 'Wiener', 'peter'),
        carlos: makeUser('carlos', 'Carlos', 'Montoya', 'carlos-pass'),
        administrator: makeUser('administrator', 'Administrator', 'User', 'admin-pass')
    };
    sessions.clear();
    delete Object.prototype['json spaces'];
    delete Object.prototype['isAdmin'];
}
resetState();

function getSession(req) {
    const raw = req.headers.cookie || '';
    const match = /(?:^|;\s*)session=([^;]+)/.exec(raw);
    if (!match) return { token: null, user: null };
    const username = sessions.get(match[1]);
    return { token: match[1], user: username ? users[username] : null };
}

function labSolved() {
    return !users.carlos;
}

// ────────────────────────────────────────────────────────────────────────────
// Routes — identical to the vulnerable build, EXCEPT the change-address
// handler below.
// ────────────────────────────────────────────────────────────────────────────

app.get('/', (req, res) => {
    res.type('html').send(homePage(getSession(req)));
});

app.get('/login', (req, res) => {
    res.type('html').send(loginPage(getSession(req), ''));
});

app.post('/login', (req, res) => {
    const username = req.body.username || '';
    const password = req.body.password || '';
    const user = users[username];
    if (!user || user.password !== password) {
        console.log('[secure][login] failed for:', username);
        return res.status(200).type('html').send(loginPage(getSession(req), 'Invalid username or password'));
    }
    const token = crypto.randomBytes(16).toString('hex');
    sessions.set(token, username);
    console.log('[secure][login] ok for:', username);
    res.cookie('session', token, { httpOnly: true, path: '/' });
    res.redirect(302, '/my-account');
});

app.get('/logout', (req, res) => {
    if (req.headers.cookie) {
        const match = /(?:^|;\s*)session=([^;]+)/.exec(req.headers.cookie);
        if (match) sessions.delete(match[1]);
    }
    res.clearCookie('session');
    res.redirect(302, '/');
});

app.get('/my-account', (req, res) => {
    const session = getSession(req);
    if (!session.user) return res.redirect(302, '/login');
    res.type('html').send(accountPage(session));
});

/*
 * THE FIXED ENDPOINT.
 *
 * Only the five known address fields are copied from the request body, and
 * only when the value is a string. There is no merge of arbitrary keys, so
 * neither "__proto__" nor "constructor"."prototype" can reach
 * Object.prototype. The same JSON response is returned for easy comparison
 * with the vulnerable build (compact, isAdmin stays false).
 */
const ADDRESS_FIELDS = ['address_line_1', 'address_line_2', 'city', 'postcode', 'country'];

app.post('/my-account/change-address', (req, res) => {
    const session = getSession(req);
    const user = session.user;
    if (!user) return res.status(401).json({ error: 'Not logged in' });

    // FIX: allowlist copy — unknown keys are logged and ignored, never merged.
    const ignored = Object.keys(req.body).filter(function (k) {
        return ADDRESS_FIELDS.indexOf(k) === -1;
    });
    if (ignored.length) {
        console.log('[secure][change-address] ignored non-allowlisted keys:', ignored.join(','));
    }
    for (const field of ADDRESS_FIELDS) {
        const value = req.body[field];
        if (typeof value === 'string') {
            user[field] = value;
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
    const session = getSession(req);
    if (!session.user) return res.redirect(302, '/login');
    if (!session.user.isAdmin) return res.redirect(302, '/');
    console.log('[secure][admin] access granted to:', session.user.username);
    res.type('html').send(adminPage(getSession(req)));
});

app.post('/admin/delete', (req, res) => {
    const session = getSession(req);
    if (!session.user || !session.user.isAdmin) return res.redirect(302, '/');
    const target = req.body.username;
    if (target && users[target]) {
        delete users[target];
        console.log('[secure][admin] deleted user:', target);
    }
    res.redirect(302, '/admin');
});

app.post('/reset', (req, res) => {
    resetState();
    console.log('[secure][reset] state restored');
    res.redirect(302, '/');
});

// ────────────────────────────────────────────────────────────────────────────
// Views (identical to the vulnerable build)
// ────────────────────────────────────────────────────────────────────────────

function page(opts) {
    const session = opts.session || { user: null };
    const solved = labSolved();
    const banner = solved
        ? '<div class="banner solved">Solved - congratulations!</div>'
        : '<div class="banner">Lab not solved yet</div>';
    const nav = session.user
        ? '<a href="/my-account">My account</a>'
          + (session.user.isAdmin ? ' <a href="/admin">Admin panel</a>' : '')
          + ' <a href="/logout">Log out</a>'
        : '<a href="/login">Log in</a>';
    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${opts.title}</title>
<style>
  body { margin: 0; font-family: Arial, Helvetica, sans-serif; color: #2d2d2d; background: #fafafa; }
  .container { max-width: 900px; margin: 0 auto; padding: 0 16px; }
  header.site { background: #0e2a47; color: #fff; padding: 12px 0; }
  header.site .container { display: flex; align-items: center; gap: 14px; flex-wrap: wrap; }
  .brand { font-weight: bold; letter-spacing: 1px; background: rgba(255,255,255,.2); padding: 4px 8px; border-radius: 3px; }
  .lab-title { font-size: 14px; flex: 1; }
  .badge { font-size: 11px; padding: 3px 10px; border-radius: 10px; background: #8e44ad; color: #fff; }
  header.site a { color: #9cc3f5; font-size: 13px; text-decoration: none; }
  .banner { background: #f0f0f0; border-bottom: 1px solid #ddd; text-align: center; padding: 8px; color: #555; font-size: 14px; }
  .banner.solved { background: #27ae60; color: #fff; font-weight: bold; }
  .panel { background: #fff; border: 1px solid #ddd; border-radius: 4px; padding: 20px; margin: 20px 0; }
  .panel h1 { margin: 0 0 10px 0; font-size: 20px; }
  label { display: block; margin: 10px 0 4px; font-size: 13px; color: #555; }
  input[type=text], input[type=password] { width: 320px; max-width: 100%; padding: 8px; border: 1px solid #ccc; border-radius: 3px; }
  button { padding: 8px 18px; border: 0; background: #1b6ec2; color: #fff; border-radius: 3px; cursor: pointer; }
  table { border-collapse: collapse; width: 100%; }
  th, td { text-align: left; padding: 8px; border-bottom: 1px solid #eee; font-size: 14px; }
  .post { margin: 24px 0; }
  .post h2 { margin-bottom: 4px; font-size: 18px; }
  .post .meta { color: #888; font-size: 12px; }
  .error { color: #c0392b; font-size: 14px; }
  .reset-link { background: none; border: none; color: #1b6ec2; text-decoration: underline; cursor: pointer; font-size: 13px; padding: 4px; }
</style>
</head>
<body>
<header class="site">
  <div class="container">
    <span class="brand">ACADEMY</span>
    <span class="lab-title">Bypassing flawed input filters for server-side prototype pollution</span>
    <span class="badge">PRACTITIONER</span>
    <span>${nav}</span>
  </div>
</header>
${banner}
<main class="container">
${opts.body}
</main>
</body>
</html>`;
}

function homePage(session) {
    return page({
        title: 'Blog',
        session: session,
        body: `
<div class="post">
  <h2>The hidden dangers of merging user input into objects</h2>
  <div class="meta">Posted by administrator</div>
  <p>Merging attacker-controlled JSON into server-side objects feels convenient,
     but every unexpected key follows the object's prototype chain. Sanitizing
     one key is not enough when there is more than one road to a prototype.</p>
</div>
<div class="post">
  <h2>Why blocklists keep failing</h2>
  <div class="meta">Posted by carlos</div>
  <p>Strip the string "__proto__" and you have fixed nothing: JavaScript offers
     "constructor"."prototype" as a second path to the very same object. Allowlists
     are the only filters that age well.</p>
</div>
<form method="POST" action="/reset">
  <button class="reset-link" type="submit">Reset lab (local equivalent of the restart button)</button>
</form>`
    });
}

function loginPage(session, error) {
    const errMsg = error ? `<p class="error">${error}</p>` : '';
    return page({
        title: 'Login',
        session: session,
        body: `
<div class="panel">
  <h1>Login</h1>
  ${errMsg}
  <form method="POST" action="/login">
    <label>Username</label>
    <input type="text" name="username" required>
    <label>Password</label>
    <input type="password" name="password" required>
    <p><button type="submit">Log in</button></p>
  </form>
</div>`
    });
}

function accountPage(session) {
    const u = session.user;
    return page({
        title: 'My account',
        session: session,
        body: `
<div class="panel">
  <h1>My account</h1>
  <p>Hi ${u.firstname}! Update your billing and delivery address below.</p>
  <form id="address-form">
    <input type="hidden" name="sessionId" value="${session.token}">
    <label>Address line 1</label>
    <input type="text" name="address_line_1" value="${u.address_line_1}">
    <label>Address line 2</label>
    <input type="text" name="address_line_2" value="${u.address_line_2}">
    <label>City</label>
    <input type="text" name="city" value="${u.city}">
    <label>Postcode</label>
    <input type="text" name="postcode" value="${u.postcode}">
    <label>Country</label>
    <input type="text" name="country" value="${u.country}">
    <p><button type="submit">Update address</button></p>
  </form>
  <p id="update-status"></p>
</div>
<script>
  // Mirrors the real lab: the address form is submitted as flat JSON via
  // fetch() to POST /my-account/change-address.
  document.getElementById('address-form').addEventListener('submit', async function (e) {
      e.preventDefault();
      var f = e.target;
      var payload = {
          address_line_1: f.elements.address_line_1.value,
          address_line_2: f.elements.address_line_2.value,
          city: f.elements.city.value,
          postcode: f.elements.postcode.value,
          country: f.elements.country.value,
          sessionId: f.elements.sessionId.value
      };
      var r = await fetch('/my-account/change-address', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
      });
      document.getElementById('update-status').textContent =
          r.ok ? 'Address updated.' : 'Update failed (' + r.status + ').';
  });
</script>`
    });
}

function adminPage(session) {
    const rows = Object.values(users).map(function (u) {
        return `<tr>
  <td>${u.username}</td>
  <td>${u.firstname} ${u.lastname}</td>
  <td>
    <form method="POST" action="/admin/delete">
      <input type="hidden" name="username" value="${u.username}">
      <button type="submit">Delete</button>
    </form>
  </td>
</tr>`;
    }).join('\n');
    return page({
        title: 'Admin panel',
        session: session,
        body: `
<div class="panel">
  <h1>Admin panel</h1>
  <p>Users</p>
  <table>
    <tr><th>Username</th><th>Name</th><th></th></tr>
    ${rows}
  </table>
</div>`
    });
}

app.listen(PORT, () => {
    console.log('[lab] Bypassing flawed input filters for server-side prototype pollution');
    console.log('[lab] Listening on http://127.0.0.1:' + PORT);
    console.log('[lab] (SECURE server — allowlist copy instead of filter + merge)');
});
