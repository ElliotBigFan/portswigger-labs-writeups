#!/usr/bin/env python3
"""
White-box reimplementation — PortSwigger Web Security Academy
Lab: "SameSite Strict bypass via sibling domain"   (PRACTITIONER)

VULNERABLE server. Serves BOTH virtual hosts from one process:
  • main site : academy.lvh.me:3000
  • sibling   : cms-academy.lvh.me:3000
(same registrable domain `lvh.me` ⇒ the same SITE, which is the whole point)

Run directly:  python server.py   (or `docker compose up --build`)
"""
from aiohttp import web

from lab_common import CMS_HOST, MAIN_HOST, PORT, build_app


def main():
    app = build_app(secure=False)
    web.run_app(app, host="0.0.0.0", port=PORT, print=print)


if __name__ == "__main__":
    print("[lab] VULNERABLE server — SameSite Strict bypass via sibling domain")
    print(f"[lab] main site  : http://{MAIN_HOST}:{PORT}")
    print(f"[lab] sibling    : http://{CMS_HOST}:{PORT}")
    main()
