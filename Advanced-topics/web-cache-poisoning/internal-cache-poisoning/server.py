#!/usr/bin/env python3
"""
Lab: Internal cache poisoning  (PortSwigger Web Security Academy — PRACTITIONER)

White-box reimplementation. The application sits behind TWO layers of cache:

  * an EXTERNAL (edge) cache, in front of everything, which keys on the full
    URL including the query string;
  * an INTERNAL (fragment) cache, inside the application, which caches only the
    HTML fragment that renders the `geolocate.js` <script> tag. It keys on the
    fragment NAME only — the query string is unkeyed.

The bug
=======

The home page template builds three absolute URLs from the `X-Forwarded-Host`
request header:

    <link rel="canonical" href='//<xfh>/'/>
    <script src="//<xfh>/resources/js/analytics.js"></script>
    <script src=//<xfh>/js/geolocate.js?callback=loadCountry></script>

`X-Forwarded-Host` is UNKEYED by the external cache (it is not in the cache key
and no `Vary` covers it), so any visitor can poison the entry for `/`. The third
URL — the `geolocate.js` script tag — is produced by a separate internal render
step whose output is cached by the internal cache under the fragment name only,
which is why the query string cannot be used as a cache buster against it.

The chain
=========

  1. Attacker hosts `/js/geolocate.js` on their own server, returning
     `alert(document.cookie)`.

  2. Attacker requests

         GET /?cb=123456
         X-Forwarded-Host: exploit.local:6912

     The external cache misses (unique `cb`), so the request reaches the
     application. Most of the time only the canonical link and the analytics.js
     import are rewritten — the geolocate.js tag still comes from the INTERNAL
     cache. Repeating the request eventually refreshes the internal fragment.

  3. Once the internal fragment has been refreshed with the attacker's host, a
     request WITHOUT `X-Forwarded-Host` still shows the attacker's
     `geolocate.js` src — proving that fragment is poisoned independently of the
     outer response.

  4. Attacker requests `GET /` (no cache buster) with `X-Forwarded-Host` set.
     The external cache stores that response for `/`.

  5. Victim visits `/`. The cached response imports
     `//exploit.local:6912/js/geolocate.js`, which executes
     `alert(document.cookie)`.

Ports:  LAB_PORT    (default 6910) — vulnerable build
        SECURE_PORT (default 6911) — hardened build (secure_server.py)
        EXPLOIT_PORT(default 6912) — the attacker's server (exploit_server.py)
"""

import asyncio
import os
import time
import urllib.parse

LAB_PORT = int(os.environ.get("LAB_PORT", "6910"))
SECURE = os.environ.get("SECURE", "0") == "1"

EXTERNAL_TTL = 45
# The internal fragment cache is keyed on the fragment NAME only.  A query-string
# cache-buster therefore cannot reach it, and the fragment is re-rendered only
# when its own short TTL lapses — which is exactly why the Academy lab tells you
# to "keep replaying the request" until geolocate.js finally flips to your host.
INTERNAL_TTL = float(os.environ.get("INTERNAL_TTL", "6"))

EXTERNAL = {}               # url (path+query) -> (stored_at, raw bytes)
INTERNAL = {}               # fragment name   -> (stored_at, html)


# --------------------------------------------------------------------------- #
# caches
# --------------------------------------------------------------------------- #
def ext_get(url):
    entry = EXTERNAL.get(url)
    if not entry:
        return None
    stored_at, raw = entry
    if time.time() - stored_at > EXTERNAL_TTL:
        del EXTERNAL[url]
        return None
    return raw


def ext_put(url, raw):
    EXTERNAL[url] = (time.time(), raw)


def int_get(name):
    entry = INTERNAL.get(name)
    if not entry:
        return None
    stored_at, html = entry
    if time.time() - stored_at > INTERNAL_TTL:
        del INTERNAL[name]
        return None
    return html


def int_put(name, html):
    INTERNAL[name] = (time.time(), html)


# --------------------------------------------------------------------------- #
# HTML
# --------------------------------------------------------------------------- #
POSTS = [
    ("The Future of Cybersecurity", "Cybersecurity is a constantly evolving field..."),
    ("Why You Should Learn Python", "Python is a versatile and powerful language..."),
    ("Understanding Web Cache Poisoning", "Web caches improve performance but..."),
    ("A Beginner's Guide to Burp Suite", "Burp Suite is the industry standard..."),
    ("The Importance of HTTPS", "HTTPS encrypts traffic between your browser..."),
    ("How to Stay Safe Online", "There are several simple steps you can take..."),
    ("Understanding SQL Injection", "SQL injection remains one of the most..."),
    ("The Rise of Ransomware", "Ransomware attacks have become increasingly..."),
    ("Why Password Managers Matter", "Reusing passwords is one of the biggest..."),
    ("Introduction to HTTP/2", "HTTP/2 introduced multiplexing..."),
]


def render_geolocate_fragment(host):
    """The INTERNAL cached fragment: just the geolocate.js script tag."""
    return "<script src=//%s/js/geolocate.js?callback=loadCountry></script>" % host


def geolocate_fragment(host):
    """Serve the fragment through the internal cache.

    VULNERABLE — keyed on the fragment NAME only, so the query string cannot be
                 used as a cache buster, and the value embeds the unkeyed host.
    SECURE     — the fragment is a constant (no request data), or keyed on host.
    """
    if SECURE:
        return render_geolocate_fragment("<lab-host>")

    cached = int_get("geolocate")
    if cached is not None:
        return cached
    fragment = render_geolocate_fragment(host)
    int_put("geolocate", fragment)
    return fragment


def home_page(host, xfh):
    """The home page template.

    `host` is the real Host header; `xfh` is X-Forwarded-Host, if present.
    Both are used to build absolute URLs — that is the injection point.
    """
    # SECURE: X-Forwarded-Host is never trusted, so the template always renders
    # the real Host.  (The external cache also varies on it, but ignoring it is
    # what actually removes the injection point.)
    url_host = host if SECURE else (xfh or host)

    # The template already prefixes each attribute with '//'.
    canonical = url_host
    analytics = url_host
    geo = geolocate_fragment(url_host)

    posts = "\n".join(
        '                    <div class="blog-post">\n'
        '                        <h2>%s</h2>\n'
        '                        <p>%s</p>\n'
        '                        <a href="/post?postId=%d">View post</a>\n'
        '                    </div>' % (title, blurb, i + 1)
        for i, (title, blurb) in enumerate(POSTS)
    )

    return """<!DOCTYPE html>
<html>
    <head>
        <link rel="canonical" href='//%s/'/>
        <link rel="stylesheet" type="text/css" href="/resources/css/labsBlog.css">
        <title>Home</title>
    </head>
    <body>
        <div class="container is-page">
            <header class="navigation-header">
                <a href=/>Home</a> <a href="/my-account">My account</a>
            </header>
            <div class="blog-header">
                <h1>Blog</h1>
            </div>
            <div class="blog-posts">
%s
            </div>
            <script type="text/javascript" src="//%s/resources/js/analytics.js"></script>
            %s
            <script>trackingID='Qyj2yRs9NZhyL0lw'</script>
        </div>
    </body>
</html>""" % (canonical, posts, analytics, geo)


ANALYTICS_JS = """(function () {
    var track = function () { return; };
    window.analytics = { track: track };
})();"""

GEOLOCATE_JS = """const setCountryCookie = (country) => { document.cookie = 'country=' + country; };
const setLangCookie = (lang) => { document.cookie = 'lang=' + lang; };
loadCountry({"country":"United Kingdom"});"""


# --------------------------------------------------------------------------- #
# responses
# --------------------------------------------------------------------------- #
def build_response(status, headers, body):
    if isinstance(body, str):
        body = body.encode()
    lines = ["HTTP/1.1 " + status]
    for k, v in headers.items():
        lines.append("%s: %s" % (k, v))
    lines.append("Content-Length: %d" % len(body))
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


def route(method, path, query, path_and_query, headers):
    host = headers.get("host", "localhost")
    xfh = headers.get("x-forwarded-host")
    if SECURE:
        # Only accept a syntactically valid host from a trusted proxy header.
        import re
        if xfh and not re.fullmatch(r"[A-Za-z0-9.\-]+(:\d+)?", xfh):
            xfh = None

    # ---- /reset ----------------------------------------------------------
    if path == "/reset":
        EXTERNAL.clear()
        INTERNAL.clear()
        return build_response("200 OK",
                              {"Content-Type": "text/plain",
                               "Cache-Control": "no-store"}, b"caches cleared")

    # ---- /resources/* and /js/* : plain static assets ---------------------
    if path == "/resources/js/analytics.js":
        return build_response("200 OK",
                              {"Content-Type": "application/javascript; charset=utf-8",
                               "Cache-Control": "max-age=3600"}, ANALYTICS_JS.encode())

    if path == "/js/geolocate.js":
        return build_response("200 OK",
                              {"Content-Type": "application/javascript; charset=utf-8",
                               "Cache-Control": "max-age=3600"}, GEOLOCATE_JS.encode())

    # ---- /post -----------------------------------------------------------
    if path == "/post":
        qs = urllib.parse.parse_qs(query)
        try:
            idx = int(qs.get("postId", ["1"])[0]) - 1
        except ValueError:
            idx = 0
        idx = max(0, min(idx, len(POSTS) - 1))
        title, blurb = POSTS[idx]
        body = ("<!DOCTYPE html><html><head><title>%s</title></head><body>"
                "<div class=container><a href=/>Home</a><h1>%s</h1><p>%s</p>"
                "</div></body></html>" % (title, title, blurb))
        return build_response("200 OK",
                              {"Content-Type": "text/html; charset=utf-8"}, body.encode())

    if path == "/my-account":
        return build_response("200 OK", {"Content-Type": "text/html; charset=utf-8"},
                              b"<html><body><h1>My Account</h1>"
                              b"<p>Logged in as wiener.</p></body></html>")

    # ---- / : the cacheable home page -------------------------------------
    if path == "/":
        # The external cache keys on path+query only.
        key = path_and_query
        cached = ext_get(key)
        if cached is not None:
            return cached.replace(b"X-Cache: miss", b"X-Cache: hit", 1)

        html = home_page(host, xfh)
        hdrs = {"Content-Type": "text/html; charset=utf-8",
                "X-Cache": "miss",
                "Cache-Control": "max-age=%d" % EXTERNAL_TTL}
        if SECURE:
            hdrs["Vary"] = "x-forwarded-host"
        raw = build_response("200 OK", hdrs, html.encode())
        ext_put(key, raw)
        return raw

    return build_response("404 Not Found", {"Content-Type": "text/plain"}, b"Not Found")


# --------------------------------------------------------------------------- #
# server
# --------------------------------------------------------------------------- #
async def handle(reader, writer):
    try:
        line = await reader.readline()
        if not line:
            return
        try:
            method, target, _version = line.decode("latin-1").split()
        except ValueError:
            writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            return

        headers = {}
        while True:
            h = await reader.readline()
            if h in (b"\r\n", b"\n", b""):
                break
            if b":" in h:
                k, v = h.decode("latin-1").split(":", 1)
                headers[k.strip().lower()] = v.strip()

        cl = headers.get("content-length", "")
        if cl.isdigit() and int(cl) > 0:
            await reader.readexactly(int(cl))

        split = urllib.parse.urlsplit(target)
        path = split.path
        query = split.query
        path_and_query = path + (("?" + query) if query else "")

        writer.write(route(method, path, query, path_and_query, headers))
        await writer.drain()
    except (ConnectionError, asyncio.IncompleteReadError):
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def main():
    server = await asyncio.start_server(handle, "0.0.0.0", LAB_PORT, limit=1 << 20)
    print("[lab] internal-cache-poisoning (%s) listening on :%d"
          % ("SECURE" if SECURE else "VULNERABLE", LAB_PORT), flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
