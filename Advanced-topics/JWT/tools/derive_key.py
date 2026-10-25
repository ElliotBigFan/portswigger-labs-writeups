import base64
import hashlib
import math
import sys
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def ub64(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def encoded_message(signing_input):
    digest = hashlib.sha256(signing_input.encode()).digest()
    digest_info = bytes.fromhex("3031300d060960864801650304020105000420") + digest
    return int.from_bytes(b"\x00\x01" + b"\xff" * (256 - len(digest_info) - 3) + b"\x00" + digest_info, "big")


def equation(jwt):
    head, body, sig = jwt.strip().split(".")
    return pow(int.from_bytes(ub64(sig), "big"), 65537) - encoded_message(f"{head}.{body}")


if len(sys.argv) != 3:
    raise SystemExit("usage: derive_key.py token1.txt token2.txt")
a = equation(open(sys.argv[1], encoding="utf-8").read())
b = equation(open(sys.argv[2], encoding="utf-8").read())
n = math.gcd(a, b)
key = rsa.RSAPublicNumbers(65537, n).public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
open("recovered-public.pem", "wb").write(key)
print("recovered-public.pem")
