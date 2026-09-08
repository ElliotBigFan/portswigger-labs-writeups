#!/usr/bin/env python3
"""
White-box reimplementation — PortSwigger Web Security Academy
Lab: "SameSite Strict bypass via sibling domain"   (PRACTITIONER)

SECURE server — the fixed variant, for side-by-side comparison.
Same two virtual hosts as the vulnerable server, but the reflected XSS on the
CMS sibling is output-encoded, which removes the same-site script primitive
the whole CSWSH chain depends on.

Run directly:  python secure_server.py   (host port 3001 via docker-compose)
"""
from aiohttp import web

from lab_common import CMS_HOST, MAIN_HOST, PORT, build_app


def main():
    app = build_app(secure=True)
    web.run_app(app, host="0.0.0.0", port=PORT, print=print)


if __name__ == "__main__":
    print("[lab-secure] SECURE server — SameSite Strict bypass via sibling domain (FIXED)")
    print(f"[lab-secure] main site  : http://{MAIN_HOST}:{PORT}")
    print(f"[lab-secure] sibling    : http://{CMS_HOST}:{PORT}")
    main()
