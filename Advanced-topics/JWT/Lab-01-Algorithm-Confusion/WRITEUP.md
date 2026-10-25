# JWT authentication bypass via algorithm confusion

## 1. Origin and objective

This lab follows [PortSwigger's algorithm-confusion lab](https://portswigger.net/web-security/jwt/algorithm-confusion/lab-jwt-authentication-bypass-via-algorithm-confusion). The application issues RS256 tokens and exposes its RSA public key as a JWK. Its verifier also accepts HS256 and mistakenly uses the public key as the HMAC secret. Forge a token for administrator, open the admin panel, and delete Carlos.

## 2. Build and obtain a valid token

Run from this lab directory:

```powershell
docker compose up --build -d
```

Open http://localhost:8701 and sign in with wiener:peter. Copy the session cookie from Burp or the browser storage. Stop the lab here with docker compose down.

The lab helper scripts are inside this directory. Install their Python dependency if needed:

```powershell
python -m pip install -r requirements.txt
```

## 3. Source analysis and root cause

The vulnerable verifier is in [app/app.py](app/app.py). The excerpt follows the value from the attacker-controlled cookie through algorithm selection to the protected admin route. The numbered notes explain each boundary.

```python
def verify(value: str) -> dict | None:
    header, payload, signature = decode(value)                       # [1]
    signing_input = ".".join(value.split(".")[:2]).encode()
    signature_bytes = unb64(signature)

    if header.get("alg") == "HS256":                                # [2]
        expected = hmac.new(
            public_pem(), signing_input, hashlib.sha256              # [3]
        ).digest()
        if not hmac.compare_digest(expected, signature_bytes):
            return None
    elif header.get("alg") == "RS256":
        PUBLIC.verify(signature_bytes, signing_input,
                       padding.PKCS1v15(), hashes.SHA256())
    else:
        return None
    return payload

async def admin(request: web.Request) -> web.Response:
    supplied = request.cookies.get("session", "")                    # [4]
    user = verify(supplied) if supplied else None
    if not user or user.get("sub") != "administrator":               # [5]
        return web.Response(
            text=page("<section class='card'><h2>Access denied</h2>"
                      "<p>Administrator privileges are required.</p>"
                      "<a class='button' href='/'>Back</a></section>"),
            status=403,
            content_type="text/html",
        )
```

1. The client supplies the `session` cookie. `decode()` parses header and claims; parsing does not make either value trusted.
2. The verifier uses the untrusted `alg` header to choose the cryptographic algorithm.
3. The vulnerable HS256 branch uses the RSA public-key PEM as an HMAC secret. Since `/jwks.json` exposes that public key, an attacker can compute the HMAC after changing `sub`.
4. The admin route passes the cookie directly to the verifier.
5. The authorization decision trusts the verified `sub` claim. The forged token therefore crosses from signature verification into administrator authorization.

| Stage | Local implementation |
| --- | --- |
| Source | The client supplies the session JWT cookie. |
| Untrusted control | decode() parses the token header, including alg. |
| Algorithm sink | verify() branches to HMAC when alg is HS256 or RSA verification when alg is RS256. |
| Key confusion | The HS256 branch uses public_pem() as its HMAC key; /jwks.json exposes the matching RSA public key. |
| Authorization sink | /admin trusts the verified sub claim; sub=administrator is treated as an administrator session. |
| Impact | /admin/delete?username=carlos changes solved state. |

A public RSA key is not secret, so it cannot safely serve as an HMAC secret. The critical flaw is allowing attacker-controlled metadata to choose a different cryptographic verification mode while reusing key bytes. Signature verification alone is insufficient unless the server pins the expected algorithm and key type.

```mermaid
flowchart LR
    A["Session JWT cookie"] --> B["Decode untrusted alg and sub"]
    B --> C["Verifier selects HS256"]
    D["Public RSA key from JWKS"] --> E["Reused as HMAC secret"]
    C --> E
    E --> F["Forged signature accepted"]
    F --> G["sub=administrator authorization"]
    G --> H["Delete Carlos"]
```

## 4. Reproduce step by step

### Step 1 — Inspect the issued token and public key

Log in as wiener and capture the RS256 session token. Fetch GET /jwks.json and save its JSON response as jwks.json in this lab folder. The JWK publishes the RSA modulus and exponent needed to reconstruct the SubjectPublicKeyInfo PEM bytes.

### Step 2 — Create the confused-algorithm token

Run:

```powershell
python tools/forge_from_jwks.py jwks.json forged.jwt
```

The helper reconstructs the RSA public key in PEM form, creates a JWT header with alg=HS256, sets sub=administrator, and computes an HMAC-SHA256 signature using those public-key bytes. That is possible because the public key is public.

### Step 3 — Replay the forged cookie

Replace the session cookie in Burp Repeater or the browser with the value from forged.jwt and request GET /admin. The local verifier accepts it because its HS256 branch uses the same PEM bytes as the HMAC key.

### Step 4 — Complete the objective

Follow the admin action or request GET /admin/delete?username=carlos. The lab displays Solved after this authorized action.

## 5. Safe implementation

Pin the algorithm in server configuration and select a key of the corresponding type from a trusted key map:

```python
if header.get("alg") != "RS256":
    raise Unauthorized()
PUBLIC_KEY.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
```

Do not let the JWT header choose an arbitrary verification algorithm. Keep symmetric and asymmetric keys separate, and validate issuer, audience, expiry, and intended subject/role before authorization.

## 6. Conclusion

The token header controls the verification branch, and the public RSA key is reused as a symmetric secret. The forged subject then reaches the authorization check. Pinning the algorithm and key type closes the confusion path.
