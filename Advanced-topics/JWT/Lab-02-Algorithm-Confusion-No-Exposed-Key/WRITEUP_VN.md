# JWT authentication bypass via algorithm confusion with no exposed key

## 1. Origin and objective

Lab này dựa trên [PortSwigger no-exposed-key algorithm-confusion lab](https://portswigger.net/web-security/jwt/algorithm-confusion/lab-jwt-authentication-bypass-via-algorithm-confusion-with-no-exposed-key). Server không công khai JWKS endpoint nhưng vẫn phát hành token RS256 hợp lệ. Khôi phục public key từ hai chữ ký, dùng lại key làm HS256 secret rồi tạo token administrator.

Ứng dụng local mô phỏng lỗi verifier tương tự. Key chỉ ổn định trong vòng đời container; restart container sẽ tạo RSA key mới.

## 2. Build and obtain tokens

Chạy trong thư mục lab:

```powershell
docker compose up --build -d
```

Mở http://localhost:8702 và đăng nhập hai lần bằng wiener:peter. Lưu hai session token khác nhau lần lượt thành token1.txt và token2.txt trong thư mục lab. Xác nhận GET /jwks.json trả 404 để thấy đây là biến thể không public key.

Cài dependency cho helper nếu cần:

```powershell
python -m pip install -r requirements.txt
```

## 3. Source code analysis and root cause

Trong [app/app.py](app/app.py), `login()` phát hành token RS256, còn `verify()` tin header token khi chọn thuật toán xác minh. Chú thích tiếng Việt được đặt trực tiếp trên các dòng quan trọng để thể hiện luồng cookie không tin cậy tới sink phân quyền.

```python
def verify(value: str) -> dict | None:
    header, payload, signature = decode(value)  # Parse token; chưa xác minh độ tin cậy của header/claims.
    signing_input = ".".join(value.split(".")[:2]).encode()
    signature_bytes = unb64(signature)

    if header.get("alg") == "HS256":  # Metadata không tin cậy chọn thuật toán xác minh.
        expected = hmac.new(
            public_pem(), signing_input, hashlib.sha256  # RSA public key bị tái sử dụng làm HMAC secret.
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
    supplied = request.cookies.get("session", "")  # Source: cookie session do client gửi.
    user = verify(supplied) if supplied else None
    if not user or user.get("sub") != "administrator":  # Sink phân quyền tin claim sub.
        return web.Response(
            text=page("<section class='card'><h2>Access denied</h2>"
                      "<p>Administrator privileges are required.</p>"
                      "<a class='button' href='/'>Back</a></section>"),
            status=403,
            content_type="text/html",
        )
```

1. Cookie do client kiểm soát. Decode chỉ đọc header và claims, không xác minh độ tin cậy của chúng.
2. `alg` quyết định nhánh verifier, tức token đang điều khiển chính sách bảo mật.
3. Nhánh HS256 dùng RSA public-key PEM làm HMAC secret. Bài này không có `/jwks.json`, nhưng public key có thể khôi phục từ chữ ký hợp lệ; nó không phải secret key.
4. `/admin` lấy cookie không tin cậy và chuyển vào `verify()`.
5. Sau xác minh, route cấp quyền dựa trên `sub=administrator`; đây là sink phân quyền mà token giả mạo đi tới.

| Giai đoạn | Source và tác động |
| --- | --- |
| Token source | Client lấy được token RS256 hợp lệ từ /login. |
| Không có public key endpoint | Chế độ này không cung cấp /jwks.json. |
| Khôi phục bằng toán học | Hai chữ ký trên hai signing input khác nhau tạo phương trình có chung RSA modulus. Helper tính GCD làm ứng viên modulus. |
| Algorithm sink | verify() chấp nhận HS256 và dùng PEM bytes của RSA public key làm HMAC key. |
| Authorization sink | /admin tin claim sub sau khi verify. |
| Tác động | Token administrator giả mạo cho phép xóa Carlos. |

Không có endpoint public key không sửa lỗi algorithm confusion. RSA signature vẫn chứa cấu trúc toán học công khai. Dù khôi phục được public key, lỗi gốc vẫn là verifier nhận thuật toán symmetric do attacker chọn và dùng lại asymmetric key material.

```mermaid
flowchart LR
    A["Hai token RS256 hợp lệ"] --> B["Khôi phục RSA public key"]
    B --> C["Tạo token HS256"]
    D["Header alg không tin cậy"] --> C
    C --> E["Verifier dùng RSA public PEM làm HMAC key"]
    E --> F["Chấp nhận sub=administrator"]
    F --> G["Xóa Carlos"]
```

## 4. Reproduce the lab step by step

### Step 1 — Obtain two distinct signatures

Đăng nhập hai lần. Issuer local thay đổi iat ở mỗi token nên signed input khác nhau trong khi RSA key giữ nguyên. Lưu toàn bộ cookie token vào hai file riêng.

### Step 2 — Recover the public key

Chạy:

```powershell
python tools/derive_key.py token1.txt token2.txt
```

Helper bỏ JWT padding, dựng lại RS256 encoded message, tính phương trình RSA cho mỗi token rồi lấy greatest common divisor làm modulus candidate. Kết quả ghi vào recovered-public.pem trong thư mục hiện tại. Nếu import key thất bại, lấy thêm một cặp token rồi thử lại; GCD đôi khi còn cofactor nhỏ.

### Step 3 — Forge an administrator token

```powershell
python tools/forge_from_pem.py recovered-public.pem forged.jwt
```

Helper đặt alg=HS256 và sub=administrator rồi ký HMAC bằng PEM bytes vừa khôi phục. Việc này chỉ thành công vì verifier lỗi dùng chính bytes đó làm HMAC secret.

### Step 4 — Replay the token and solve the lab

Thay session cookie bằng nội dung forged.jwt, gửi GET /admin rồi GET /admin/delete?username=carlos. Lab local hiển thị Solved.

## 5. Secure fix

Server chỉ chấp nhận thuật toán và loại key đã cấu hình. Với lab này, từ chối HS256 và xác minh bằng RSA public key đáng tin cậy. Không lấy policy xác minh từ JWT header không tin cậy. Kiểm tra standard claims và authorization riêng biệt sau verify.

```python
if header.get("alg") != "RS256":
    raise Unauthorized()
PUBLIC_KEY.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
```

## 6. Conclusion

Không công khai public key có thể làm chậm khai thác nhưng không loại bỏ algorithm-confusion. Lỗi quyết định là lựa chọn thuật toán không tin cậy đi đến verifier dùng RSA public key làm HMAC secret.
