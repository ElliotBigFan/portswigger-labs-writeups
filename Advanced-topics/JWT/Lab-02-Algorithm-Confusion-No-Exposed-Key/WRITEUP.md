# JWT authentication bypass via algorithm confusion with no exposed key

## 1. Origin and objective

This lab follows [PortSwigger's no-exposed-key algorithm-confusion lab](https://portswigger.net/web-security/jwt/algorithm-confusion/lab-jwt-authentication-bypass-via-algorithm-confusion-with-no-exposed-key). The server does not publish a JWKS endpoint, but it issues valid RS256 tokens. Recover the public key from two signatures, reuse it as an HS256 secret, and forge an administrator token.

The local app models the same verifier flaw. Its key is stable only while that container process runs; restarting the container generates a new RSA key.

## 2. Build and collect tokens

Run from this lab directory:

```powershell
docker compose up --build -d
```

Open http://localhost:8702 and log in twice using wiener:peter. Save both distinct session tokens as token1.txt and token2.txt in this lab folder. Confirm GET /jwks.json returns 404: this is the no-exposed-key variant.

Install the helper dependency if needed:

```powershell
python -m pip install -r requirements.txt
```

## 3. Source analysis and root cause

In [app/app.py](app/app.py), `login()` issues RS256 tokens while `verify()` trusts the token header to select the verification algorithm. The excerpt follows the untrusted cookie to the authorization sink; the numbered notes identify each boundary.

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

1. The cookie is attacker-controlled. Decoding exposes its header and claims but does not validate them.
2. `alg` selects the verifier branch, so the token controls security policy.
3. The HS256 branch uses the RSA public-key PEM as the HMAC secret. This lab omits `/jwks.json`, but the public key can be recovered from valid signatures; it is not a secret key.
4. `/admin` obtains the untrusted cookie and sends it to `verify()`.
5. After verification, the route grants access based on `sub=administrator`; this is the authorization sink reached by the forged token.

| Stage | Source and effect |
| --- | --- |
| Token source | The client can obtain valid RS256 session tokens from /login. |
| Missing public key | The app does not expose /jwks.json in this mode. |
| Mathematical recovery | Two signatures over different signing inputs provide equations involving the same RSA modulus. The helper computes a GCD candidate for that modulus. |
| Algorithm sink | verify() accepts HS256 and uses the corresponding RSA public-key PEM bytes as the HMAC key. |
| Authorization sink | /admin trusts the verified sub claim. |
| Impact | The forged administrator token authorizes deletion of Carlos. |

The lack of a key endpoint does not fix algorithm confusion. RSA signatures provide public mathematical structure, and even when a public key is recovered, the underlying application flaw is still the verifier accepting an attacker-selected symmetric algorithm and reusing asymmetric key material.

```mermaid
flowchart LR
    A["Two valid RS256 tokens"] --> B["Recover RSA public key"]
    B --> C["Forge HS256 token"]
    D["Untrusted alg header"] --> C
    C --> E["Verifier uses RSA public PEM as HMAC key"]
    E --> F["Accept sub=administrator"]
    F --> G["Delete Carlos"]
```

## 4. Reproduce step by step

### Step 1 — Obtain two distinct signatures

Log in twice. The local issuer varies iat for each token, so the signed input differs while the RSA key remains the same. Save each complete cookie value separately.

### Step 2 — Recover the public key

Run:

```powershell
python tools/derive_key.py token1.txt token2.txt
```

The helper removes JWT padding, reconstructs the RS256 encoded message, computes the RSA signature equation for each token, then takes their greatest common divisor as a modulus candidate. It writes recovered-public.pem in the current directory. If key import fails, obtain another token pair and retry; real signature equations can leave a small cofactor in the GCD.

### Step 3 — Forge an administrator token

```powershell
python tools/forge_from_pem.py recovered-public.pem forged.jwt
```

The helper sets alg=HS256 and sub=administrator, then HMAC-signs the token using the recovered PEM bytes. This works only because the vulnerable verifier uses those same bytes as its HMAC secret.

### Step 4 — Replay and solve

Replace the session cookie with forged.jwt and request GET /admin. Then request GET /admin/delete?username=carlos. The local lab displays Solved.

## 5. Safe implementation

The server should accept only the configured algorithm and key type. For this lab, reject HS256 entirely and verify the signature with the trusted RSA public key. Do not derive verification policy from the untrusted JWT header. Validate standard claims and authorization separately from signature verification.

```python
if header.get("alg") != "RS256":
    raise Unauthorized()
PUBLIC_KEY.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
```

## 6. Conclusion

An undisclosed public key may slow the attack but does not remove the algorithm-confusion flaw. The decisive bug is the untrusted algorithm choice reaching a verifier that reuses an RSA public key as an HMAC secret.
