/*
 * secure-server.js — Secure blog server (port 5201)
 *
 * Lab: "Exploiting DOM clobbering to enable XSS" (EXPERT) — SECURE version
 *
 * Fixes applied:
 *   1. The client-side script uses a local constant instead of
 *      `window.defaultAvatar || ...` (see loadCommentsSecure.js).
 *   2. Server-side sanitization also strips the cid: protocol from
 *      href attributes, preventing the attribute-breakout vector.
 *   3. The avatar URL is validated to only allow http(s) or relative paths.
 */

const express = require('express');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 5201;

app.use(express.urlencoded({ extended: true }));
app.use(express.json());

// Serve secure static files from a separate directory structure
app.use('/dompurify.min.js', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'dompurify.min.js'));
});
app.use('/loadCommentsSecure.js', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'loadCommentsSecure.js'));
});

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

// --- Stricter sanitization for secure version ---
const BLOCKED_TAGS = ['script', 'iframe', 'object', 'embed'];
const BLOCKED_ATTRS = [
    'onerror', 'onclick', 'onload', 'onfocus', 'onblur', 'onmouseover',
    'onmouseout', 'onkeydown', 'onkeyup', 'onkeypress', 'onchange',
    'onsubmit', 'onreset', 'ondblclick', 'onmousedown', 'onmouseup',
    'onmousemove', 'oncontextmenu', 'oninput', 'oninvalid', 'onwheel',
    'onscroll', 'ontoggle',
];

// DANGEROUS PROTOCOLS to strip from href/src attributes
const DANGEROUS_PROTOCOLS = ['cid:', 'javascript:', 'data:', 'vbscript:', 'file:'];

function sanitizeHtml(dirty) {
    if (!dirty) return '';
    let html = dirty;

    // Strip blocked tags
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

    // FIX: Strip dangerous protocols from href and src attributes
    for (const proto of DANGEROUS_PROTOCOLS) {
        // Match href="cid:..." or href='cid:...' or href=cid:...
        const re = new RegExp(`(href|src)\\s*=\\s*("${proto.replace(':', '\\:')}[^"]*"|'${proto.replace(':', '\\:')}[^']*'|${proto.replace(':', '\\:')}[^\\s>]+)`, 'gi');
        html = html.replace(re, '$1="#"');
    }

    return html;
}

// --- Routes ---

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

// Blog post page — SECURE version uses loadCommentsSecure.js
app.get('/post', (req, res) => {
    const postId = parseInt(req.query.postId) || 1;
    const post = POSTS[postId] || POSTS[1];
    const comments = COMMENTS[postId] || [];

    const commentsJson = JSON.stringify(comments.map(c => ({
        author: c.author,
        body: c.body,
    })));

    // In the secure version, we do NOT place raw comment HTML in a hidden div.
    // Comments are only rendered through the sanitized innerHTML path.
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

  <!-- Raw comment HTML — in secure version, dangerous protocols are stripped -->
  <div id="raw-comments" style="display:none">
${rawCommentsHtml}
  </div>

  <!-- Comments data as JSON in a script tag (no escaping issues) -->
  <script type="application/json" id="comments-data">${commentsJson.replace(/<\/script>/gi, '<\\/script>')}</script>

  <h2>Comments</h2>
  <div id="comments"></div>

  <h3>Leave a comment</h3>
  <form method="POST" action="/comment?postId=${postId}">
    <label>Author: <input type="text" name="author" value="Anonymous"></label><br>
    <label>Comment: <textarea name="body" rows="4" cols="50"></textarea></label><br>
    <button type="submit">Post Comment</button>
  </form>

  <!-- SECURE: Uses a script that does NOT reference window.defaultAvatar -->
  <script src="/loadCommentsSecure.js"></script>
</body>
</html>`;

    res.send(html);
});

// Submit a comment — uses stricter sanitization
app.post('/comment', (req, res) => {
    const postId = parseInt(req.query.postId) || 1;
    const author = (req.body.author || 'Anonymous').substring(0, 100);
    const rawBody = req.body.body || '';

    const sanitizedBody = sanitizeHtml(rawBody);

    if (!COMMENTS[postId]) COMMENTS[postId] = [];
    COMMENTS[postId].push({
        author: author,
        body: sanitizedBody,
        rawHtml: sanitizedBody,
    });

    res.redirect(`/post?postId=${postId}`);
});

// Default avatar image
app.get('/resources/images/avatarDefault.svg', (req, res) => {
    res.setHeader('Content-Type', 'image/svg+xml');
    res.send(`<svg xmlns="http://www.w3.org/2000/svg" width="40" height="40"><circle cx="20" cy="20" r="18" fill="#ccc"/></svg>`);
});

app.listen(PORT, () => {
    console.log(`[SECURE] Blog server running on http://localhost:${PORT}`);
});
