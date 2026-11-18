#!/usr/bin/env python3
"""
Lab: Cache key injection — HARDENED build.

Runs the exact same application with SECURE=1, which:

  * keys the cache on the URL exactly as received (no `utm_content` stripping,
    no `$$` truncation, no URL-decoding of the key);
  * URL-encodes `lang` before it is interpolated into the localize.js `src`
    (kills the client-side parameter pollution);
  * only echoes an `Origin` that matches a strict scheme/host regex, and never
    URL-decodes it (kills the CRLF injection);
  * adds `Vary: origin` to every cacheable response.

Everything else — routes, HTML, hit/miss accounting — is shared with server.py.
"""

import asyncio
import os

os.environ["SECURE"] = "1"
os.environ.setdefault("LAB_PORT", "6901")

import server  # noqa: E402  (SECURE / LAB_PORT are read at import time)


if __name__ == "__main__":
    try:
        asyncio.run(server.main())
    except KeyboardInterrupt:
        pass
