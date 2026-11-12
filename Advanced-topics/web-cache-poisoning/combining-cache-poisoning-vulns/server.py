#!/usr/bin/env python3
"""
White-box reimplementation — PortSwigger Web Security Academy
Lab: "Combining web cache poisoning vulnerabilities"   (EXPERT)

VULNERABLE server (lab_common.build_app(secure=False)).
Run directly:  py server.py   (or `docker compose up --build`)
"""
import os

from aiohttp import web

from lab_common import MAIN_HOST, PORT, build_app


def main():
    app = build_app(secure=False)
    print(f"[lab] VULNERABLE server — combining web cache poisoning vulnerabilities")
    print(f"[lab] main site : http://{MAIN_HOST}:{PORT}")
    web.run_app(app, host="0.0.0.0", port=PORT, print=print)


if __name__ == "__main__":
    main()
