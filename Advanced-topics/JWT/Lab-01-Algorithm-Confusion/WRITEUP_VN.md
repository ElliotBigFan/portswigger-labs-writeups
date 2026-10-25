# JWT authentication bypass via algorithm confusion

## 1. Origin and objective

Lab này dựa trên [PortSwigger algorithm-confusion lab](https://portswigger.net/web-security/jwt/algorithm-confusion/lab-jwt-authentication-bypass-via-algorithm-confusion). Ứng dụng phát hành token RS256 và công khai RSA public key dưới dạng JWK. Verifier cũng nhận HS256 nhưng dùng nhầm public key làm HMAC secret. Mục tiêu là giả mạo token administrator, mở admin panel rồi xóa Carlos.

## 2. Build and obtain a valid token

Chạy trong thư mục lab:

```powershell
docker compose up --build -d
```

Mở http://localhost:8701, đăng nhập wiener:peter. Lấy session cookie từ Burp hoặc browser storage. Dừng lab tại đây bằng docker compose down.

Helper script nằm trong chính thư mục này. Cài dependency Python nếu cần:

```powershell
python -m pip install -r requirements.txt
```

## 3. Source code analysis and root cause

Verifier dễ lỗi nằm trong [app/app.py](app/app.py). Các chú thích tiếng Việt ngay trong code lần theo dữ liệu từ cookie do client kiểm soát, qua bước chọn thuật toán, đến route admin.

```python
def verify(value: str) -> dict | None:
    header, payload, signature = decode(value)  # Parse token; dữ liệu parse vẫn chưa đáng tin.
    signing_input = ".".join(value.split(".")[:2]).encode()
    signature_bytes = unb64(signature)

    if header.get("alg") == "HS256":  # Header do client ký gửi điều khiển nhánh xác minh.
        expected = hmac.new(
            public_pem(), signing_input, hashlib.sha256  # Lỗi: RSA public key bị dùng làm HMAC secret.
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
    supplied = request.cookies.get("session", "")  # Source: session cookie do client gửi.
    user = verify(supplied) if supplied else None
    if not user or user.get("sub") != "administrator":  # Sink phân quyền tin claim sau verify.
        return web.Response(
            text=page("<section class='card'><h2>Access denied</h2>"
                      "<p>Administrator privileges are required.</p>"
                      "<a class='button' href='/'>Back</a></section>"),
            status=403,
            content_type="text/html",
        )
```

| Giai đoạn | Trong ứng dụng local |
| --- | --- |
| Source | Client gửi session JWT cookie. |
| Điều khiển không tin cậy | decode() parse header token, gồm alg. |
| Algorithm sink | verify() chọn HMAC khi alg là HS256 hoặc RSA khi alg là RS256. |
| Nhầm key | Nhánh HS256 dùng public_pem() làm HMAC key; /jwks.json công khai đúng RSA public key đó. |
| Authorization sink | /admin tin claim sub sau verify; sub=administrator được xem là phiên admin. |
| Tác động | /admin/delete?username=carlos cập nhật trạng thái solved. |

RSA public key không phải secret nên không thể dùng an toàn làm HMAC secret. Lỗi cốt lõi là cho metadata do attacker kiểm soát chọn cơ chế xác minh khác, đồng thời dùng lại bytes của key. Chữ ký hợp lệ chưa đủ; server phải cố định algorithm và loại key được phép.

```mermaid
flowchart LR
    A["Session JWT cookie"] --> B["Đọc alg và sub không tin cậy"]
    B --> C["Verifier chọn HS256"]
    D["RSA public key từ JWKS"] --> E["Dùng lại làm HMAC secret"]
    C --> E
    E --> F["Chữ ký giả được chấp nhận"]
    F --> G["Authorization sub=administrator"]
    G --> H["Xóa Carlos"]
```

## 4. Reproduce the lab step by step

### Step 1 — Inspect the issued token and public key

Đăng nhập wiener, bắt token RS256. Gửi GET /jwks.json và lưu JSON response thành jwks.json trong thư mục lab. JWK công khai modulus và exponent để dựng lại PEM SubjectPublicKeyInfo.

### Step 2 — Forge a token using the confused algorithm

Chạy:

```powershell
python tools/forge_from_jwks.py jwks.json forged.jwt
```

Helper dựng RSA public key từ JWK, tạo header JWT alg=HS256, đặt sub=administrator và ký HMAC-SHA256 bằng bytes của public key. Làm được vì public key vốn công khai.

### Step 3 — Replay the forged cookie

Thay session cookie trong Burp Repeater hoặc browser bằng nội dung forged.jwt, rồi gửi GET /admin. Verifier local chấp nhận vì nhánh HS256 dùng chính PEM public key làm HMAC key.

### Step 4 — Complete the objective

Dùng action trong admin page hoặc gửi GET /admin/delete?username=carlos. Lab hiển thị Solved sau hành động này.

## 5. Secure fix

Cố định thuật toán trong cấu hình server và chọn key cùng loại từ key map đáng tin cậy:

```python
if header.get("alg") != "RS256":
    raise Unauthorized()
PUBLIC_KEY.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
```

Không để JWT header tự chọn thuật toán xác minh. Tách key symmetric và asymmetric; kiểm tra issuer, audience, expiry và role/subject cần thiết trước authorization.

## 6. Conclusion

Header token điều khiển nhánh xác minh, còn RSA public key bị dùng lại làm symmetric secret. Subject giả mạo sau đó đi tới kiểm tra quyền. Pin algorithm và key type sẽ chặn đường nhầm lẫn này.
