/*
 * server.js — Vulnerable blog server (port 5200)
 *
 * Lab: "Exploiting DOM clobbering to enable XSS" (EXPERT)
 *
 * This is a blog with posts and comments. Comments are sanitized with
 * DOMPurify before storage, but the page loads a script that uses the
 * dangerous pattern:
 *
 *   let defaultAvatar = window.defaultAvatar || {avatar: '/default.svg'};
 *
 * DOM clobbering allows an attacker to inject anchor tags that create
 * a global `defaultAvatar` variable, which is then used as the src of
 * an <img> tag. The cid: protocol in DOMPurify allows smuggling an
 * onerror handler through the clobbered avatar URL.
 *
 * VULNERABILITY SUMMARY:
 *   1. Comment HTML is sanitized with DOMPurify (strips on* attributes
 *      and <script> tags), BUT DOMPurify allows the cid: protocol.
 *   2. Anchor tags with id="defaultAvatar" clobber window.defaultAvatar.
 *   3. loadCommentsWithDomClobbering.js reads window.defaultAvatar.avatar
 *      and assigns it to <img src=...>.
 *   4. The cid: URL contains an encoded double-quote that breaks out of
 *      the attribute, injecting onerror=alert(1).
 */

const express = require('express');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 5200;

app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// In-memory blog data
const POSTS = {
    1: { id: 1, title: 'Welcome to the Blog', body: 'This is our first post. Feel free to leave a comment!' },
    2: { id: 2, title: 'Security Tips', body: 'Always sanitize your inputs. Or do you?' },
    3: { id: 3, title: 'Deep Dive: DOM Clobbering', body: 'DOM clobbering is a powerful technique...' },
};

const COMMENTS = {
    1: [],
    2: [],
    3: [],
};

// --- DOMPurify-equivalent server-side sanitization ---
// In the real lab, DOMPurify runs server-side. We replicate the key
// behaviour: strip <script> and on* attributes, but ALLOW cid: in href.
const BLOCKED_TAGS = ['script', 'iframe', 'object', 'embed'];
const BLOCKED_ATTRS = [
    'onerror', 'onclick', 'onload', 'onfocus', 'onblur', 'onmouseover',
    'onmouseout', 'onkeydown', 'onkeyup', 'onkeypress', 'onchange',
    'onsubmit', 'onreset', 'ondblclick', 'onmousedown', 'onmouseup',
    'onmousemove', 'oncontextmenu', 'oninput', 'oninvalid', 'onwheel',
    'onscroll', 'ontoggle',
];

function sanitizeHtml(dirty) {
    if (!dirty) return '';
    // Strip blocked tags
    let html = dirty;
    for (const tag of BLOCKED_TAGS) {
        const re = new RegExp(`<${tag}[^>]*>[\\s\\S]*?<\\/${tag}>`, 'gi');
        html = html.replace(re, '');
        const reSelf = new RegExp(`<${tag}[^>]*\\/?>`, 'gi');
        html = html.replace(reSelf, '');
    }
    // Strip blocked attributes (on* handlers)
    for (const attr of BLOCKED_ATTRS) {
        const re = new RegExp(`\\s${attr}\\s*=\\s*("[^"]*"|'[^']*'|[^\\s>]+)`, 'gi');
        html = html.replace(re, '');
    }
    // NOTE: We intentionally DO NOT strip cid: protocol in href attributes.
    // This replicates DOMPurify's real behaviour — cid: is considered safe.
    return html;
}

// --- Routes ---

// Blog home — list all posts
app.get('/', (req, res) => {
    let html = `<!DOCTYPE html>
<html>
<head><title>Security Blog</title></head>
<body>
  <h1>Security Blog</h1>
  <ul>`;
    for (const id of Object.keys(POSTS)) {
        html += `<li><a href="/post?postId=${id}">${POSTS[id].title}</a></li>`;
    }
    html += `</ul>
</body>
</html>`;
    res.send(html);
});

// Blog post page — shows comments (VULNERABLE: loads clobbering-prone script)
app.get('/post', (req, res) => {
    const postId = parseInt(req.query.postId) || 1;
    const post = POSTS[postId] || POSTS[1];
    const comments = COMMENTS[postId] || [];

    // Comments are stored pre-sanitized. We embed them as JSON for the
    // client-side script to render. The raw HTML of each comment body
    // is also placed in the page so DOM clobbering anchors take effect.
    const commentsJson = JSON.stringify(comments.map(c => ({
        author: c.author,
        body: c.body,
    })));

    // The raw comment HTML is placed in the page so that anchor tags
    // with id="defaultAvatar" create the global variable via DOM clobbering.
    const rawCommentsHtml = comments.map(c => c.rawHtml || '').join('\n');

    // Embed JSON in a <script type="application/json"> tag to avoid all escaping issues
    const html = `<!DOCTYPE html>
<html>
<head>
  <title>${post.title}</title>
  <script src="/dompurify.min.js"></script>
</head>
<body>
  <h1>${post.title}</h1>
  <p>${post.body}</p>

  <!-- Raw comment HTML — anchor tags here enable DOM clobbering -->
  <div id="raw-comments" style="display:none">
${rawCommentsHtml}
  </div>

  <!-- Comments data as JSON in a script tag (no escaping issues) -->
  <script type="application/json" id="comments-data">${commentsJson.replace(/<\/script>/gi, '<\\/script>')}</script>

  <!-- Comments rendered by JS -->
  <h2>Comments</h2>
  <div id="comments"></div>

  <!-- Comment form -->
  <h3>Leave a comment</h3>
  <form method="POST" action="/comment?postId=${postId}">
    <label>Author: <input type="text" name="author" value="Anonymous"></label><br>
    <label>Comment: <textarea name="body" rows="4" cols="50"></textarea></label><br>
    <button type="submit">Post Comment</button>
  </form>

  <!-- VULNERABLE: This script uses window.defaultAvatar || pattern -->
  <script src="/loadCommentsWithDomClobbering.js"></script>
</body>
</html>`;

    res.send(html);
});

// Submit a comment
app.post('/comment', (req, res) => {
    const postId = parseInt(req.query.postId) || 1;
    const author = (req.body.author || 'Anonymous').substring(0, 100);
    const rawBody = req.body.body || '';

    // Sanitize with DOMPurify-equivalent (strips on* and <script>, allows cid:)
    const sanitizedBody = sanitizeHtml(rawBody);

    if (!COMMENTS[postId]) COMMENTS[postId] = [];
    COMMENTS[postId].push({
        author: author,
        body: sanitizedBody,
        rawHtml: sanitizedBody, // stored for DOM clobbering to work
    });

    res.redirect(`/post?postId=${postId}`);
});

// Default avatar image (placeholder)
app.get('/resources/images/avatarDefault.svg', (req, res) => {
    res.setHeader('Content-Type', 'image/svg+xml');
    res.send(`<svg xmlns="http://www.w3.org/2000/svg" width="40" height="40"><circle cx="20" cy="20" r="18" fill="#ccc"/></svg>`);
});

app.listen(PORT, () => {
    console.log(`[VULNERABLE] Blog server running on http://localhost:${PORT}`);
});
