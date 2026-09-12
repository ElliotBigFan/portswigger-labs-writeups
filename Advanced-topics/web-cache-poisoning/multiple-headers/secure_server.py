#!/usr/bin/env python3
"""
White-box reimplementation — PortSwigger Web Security Academy
Lab: "Web cache poisoning with multiple headers"   (PRACTITIONER)

SECURE server — the fixed variant (lab_common.build_app(secure=True)).
Run directly:  python secure_server.py   (host port 3201 via docker-compose)
"""
from aiohttp import web

from lab_common import MAIN_HOST, PORT, build_app


def main():
    app = build_app(secure=True)
    print(f"[lab-secure] SECURE server — web cache poisoning (FIXED)")
    print(f"[lab-secure] main site : http://{MAIN_HOST}:{PORT}")
    web.run_app(app, host="0.0.0.0", port=PORT, print=print)


if __name__ == "__main__":
    main()