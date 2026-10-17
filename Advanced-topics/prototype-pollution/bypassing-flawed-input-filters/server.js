/*
 * NOTE: this file is deliberately NOT in strict mode (no top-level
 * 'use strict'). The vulnerable merge relies on sloppy-mode semantics: the
 * assignment `dst[k] = dst[k] || {}` against the non-writable `prototype`
 * property of the real `Object` constructor is silently IGNORED instead of
 * throwing, so the recursion continues onto the real Object.prototype —
 * that is what makes the "constructor"."prototype" path pollute. Under
 * 'use strict' the same line throws
 * "TypeError: Cannot assign to read only property 'prototype'" and the lab
 * would not work (the real lab's Node.js app is equally non-strict).
 *
 * ═══════════════════════════════════════════════════════════════════════════
 *  PortSwigger Web Security Academy — white-box reimplementation
 *  Lab: "Bypassing flawed input filters for server-side prototype pollution"
 *  (PRACTITIONER)
 *
 *  Challenge (official wording): the Node.js/Express app "unsafely merges
 *  user-controllable input into a server-side JavaScript object". To solve:
 *    1. Find a prototype pollution source that can add arbitrary properties
 *       to the global Object.prototype — the naive "__proto__" key is
 *       filtered out, so you must go through "constructor"."prototype".
 *    2. Identify a gadget property to escalate privileges ("isAdmin").
 *    3. Access the admin panel and delete the user "carlos".
 *
 *  Login: wiener:peter
 *
 *  The chain in one paragraph:
 *    POST /my-account/change-address accepts flat JSON. The handler first
 *    "cleans" the body with a FLAWED INPUT FILTER (a blocklist that
 *    recursively strips only "__proto__" keys), then merges the remainder
 *    into the session's user object with a VULNERABLE RECURSIVE MERGE.
 *    Because the merge keeps existing truthy values (`dst[k] = dst[k] || {}`),
 *    the key path "constructor" -> "prototype" resolves through the user
 *    object to the real `Object` constructor and the real `Object.prototype`,
 *    so arbitrary properties get written onto Object.prototype.
 *
 *  Two gadgets, mirroring the real lab:
 *    - json spaces: Express' res.json() reads its "json spaces" setting via
 *      app.get(), which walks the prototype chain — polluting
 *      Object.prototype["json spaces"] indents EVERY JSON response. This is
 *      the server-side pollution DETECTOR (server-side pollution is blind
 *      without it).
 *    - isAdmin: NO user object has an own "isAdmin" property; both the admin
 *      gate and the change-address response read it through the prototype
 *      chain — polluting Object.prototype.isAdmin = true flips EVERY user
 *      to admin (privilege-escalation gadget).
 *
 *  Node 14 + Express 4.17.1 are pinned deliberately (see README): on newer
 *  Node/Express these gadgets are patched and the lab would not work.
 * ═══════════════════════════════════════════════════════════════════════════
 */

const express = require('express');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

// Forms (login, admin delete) + JSON (the change-address API).
app.use(express.urlencoded({ extended: false }));
app.use(express.json());

// ────────────────────────────────────────────────────────────────────────────
// In-memory state
//
// NOTE (the lab's gadget): NO user object has an own "isAdmin" property.
// The admin gate and the change-address JSON response both read
// user.isAdmin through the PROTOTYPE CHAIN, so polluting
// Object.prototype.isAdmin flips every user to admin at once.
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

let users = {};              // username -> user object (the merge target!)
const sessions = new Map(); // session token -> username

function resetState() {
    users = {
        wiener: makeUser('wiener', 'Peter', 'Wiener', 'peter'),
        carlos: makeUser('carlos', 'Carlos', 'Montoya', 'carlos-pass'),
        administrator: makeUser('administrator', 'Administrator', 'User', 'admin-pass')
    };
    sessions.clear();
    // Undo prototype pollution from a previous play session — the local
    // equivalent of the real lab's "Restart the lab" banner button.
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
    // The lab is solved once carlos has been deleted from the admin panel.
    return !users.carlos;
}

// ────────────────────────────────────────────────────────────────────────────
// THE FLAWED INPUT FILTER (verbatim)
//
// Blocklist-style sanitization: recursively strips only the literal key
// "__proto__". It misses the second road to Object.prototype — the
// "constructor"."prototype" key path — which is exactly what the lab wants
// you to discover.
// ────────────────────────────────────────────────────────────────────────────
function stripUnsafeKeys(obj) {
    if (Array.isArray(obj)) return obj.map(stripUnsafeKeys);
    if (obj !== null && typeof obj === 'object') {
        const out = {};
        for (const k of Object.keys(obj)) { if (k === '__proto__') continue; out[k] = stripUnsafeKeys(obj[k]); }
        return out;
    }
    return obj;
}

// ────────────────────────────────────────────────────────────────────────────
// THE VULNERABLE MERGE (verbatim)
//
// Recursively copies every key of `src` into `dst`. The truthy-keep pattern
// `dst[k] = dst[k] || {}` is what makes the "constructor"."prototype" path
// reach Object.prototype:
//     dst["constructor"]   -> the real Object constructor (truthy, kept)
//     Object["prototype"]   -> the real Object.prototype   (truthy, kept)
//     merge(Object.prototype, {...})  -> properties written onto Object.prototype
// The re-assignment of the non-writable Object["prototype"] property fails
// SILENTLY (non-strict module) and the merge recurses onto Object.prototype.
// ────────────────────────────────────────────────────────────────────────────
function isMergeable(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
function merge(dst, src) {
    for (const k of Object.keys(src)) {
        if (isMergeable(src[k])) { dst[k] = dst[k] || {}; merge(dst[k], src[k]); }
        else { dst[k] = src[k]; }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Routes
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
        console.log('[lab][login] failed for:', username);
        return res.status(200).type('html').send(loginPage(getSession(req), 'Invalid username or password'));
    }
    const token = crypto.randomBytes(16).toString('hex');
    sessions.set(token, username);
    console.log('[lab][login] ok for:', username);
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
 * THE VULNERABLE ENDPOINT.
 *
 * The browser submits the address form as flat JSON (see the inline fetch()
 * in the account page — exactly like the real lab). The handler:
 *   1. "cleans" the body with the flawed __proto__-only blocklist,
 *   2. merges every surviving key into the session's user object,
 *   3. responds with res.json(...). The response doubles as the pollution
 *      DETECTOR (json spaces indentation) and reveals the isAdmin gadget.
 */
app.post('/my-account/change-address', (req, res) => {
    const session = getSession(req);
    const user = session.user;
    if (!user) return res.status(401).json({ error: 'Not logged in' });

    // 1. FLAWED INPUT FILTER — strips "__proto__" recursively, misses
    //    "constructor"."prototype".
    const cleaned = stripUnsafeKeys(req.body);

    // 2. VULNERABLE MERGE — arbitrary surviving keys are copied into the
    //    user object, walking onto Object.prototype via the constructor.
    console.log('[lab][change-address] body keys:', Object.keys(req.body).join(','));
    merge(user, cleaned);

    // 3. Detection sink + gadget read-out:
    //    - res.json() looks up "json spaces" through the prototype chain,
    //      so an already-polluted Object.prototype["json spaces"] indents
    //      THIS response (pollution happened above, before res.json()).
    //    - user.isAdmin has no own value — it is read through the
    //      prototype chain (false before pollution, true after).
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

// The admin gate reads isAdmin through the prototype chain — polluted
// Object.prototype.isAdmin lets any logged-in user straight in.
app.get('/admin', (req, res) => {
    const session = getSession(req);
    if (!session.user) return res.redirect(302, '/login');
    if (!session.user.isAdmin) return res.redirect(302, '/');
    console.log('[lab][admin] access granted to:', session.user.username);
    res.type('html').send(adminPage(getSession(req)));
});

app.post('/admin/delete', (req, res) => {
    const session = getSession(req);
    if (!session.user || !session.user.isAdmin) return res.redirect(302, '/');
    const target = req.body.username;
    if (target && users[target]) {
        delete users[target];
        console.log('[lab][admin] deleted user:', target);
    }
    res.redirect(302, '/admin');
});

/*
 * Reset the in-memory state (users, sessions AND prototype pollution) —
 * the local equivalent of the real lab's "Restart the lab" banner button,
 * which PortSwigger provides because testing for prototype pollution can
 * break the app. The verify script calls this first so the whole chain is
 * replayable.
 */
app.post('/reset', (req, res) => {
    resetState();
    console.log('[lab][reset] state restored');
    res.redirect(302, '/');
});

// ────────────────────────────────────────────────────────────────────────────
// Views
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
    console.log('[lab] (VULNERABLE server — switch to secure-server.js to compare)');
});
