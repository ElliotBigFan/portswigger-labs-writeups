#!/usr/bin/env python3
"""
Lab: Internal cache poisoning — HARDENED build.

SECURE=1 makes the application:

  * key the external cache on `X-Forwarded-Host` (via `Vary: x-forwarded-host`)
    instead of trusting it blindly, so a poisoned response can never be served
    to a victim who did not send the header;
  * treat the geolocate.js fragment as a CONSTANT — no request data flows into a
    value that the internal cache stores, so the internal cache cannot be
    poisoned at all;
  * reject any `X-Forwarded-Host` that is not a bare host:port.

Routes, HTML and cache plumbing are shared with server.py.
"""

import asyncio
import os

os.environ["SECURE"] = "1"
os.environ.setdefault("LAB_PORT", "6911")

import server  # noqa: E402  (SECURE / LAB_PORT are read at import time)


if __name__ == "__main__":
    try:
        asyncio.run(server.main())
    except KeyboardInterrupt:
        pass
