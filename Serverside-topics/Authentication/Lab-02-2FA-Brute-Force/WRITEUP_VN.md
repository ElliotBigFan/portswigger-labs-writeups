# 2FA bypass using a brute-force attack

## 1. Origin and objective

Lab local này mô phỏng bài [2FA bypass using a brute-force attack](https://portswigger.net/web-security/authentication/multi-factor/lab-2fa-bypass-using-a-brute-force-attack) của PortSwigger Web Security Academy.

Mục tiêu là truy cập tài khoản `carlos` bằng credential `carlos:montoya`, sau đó vượt qua mã MFA 4 chữ số. Bài gốc giới hạn hai lần nhập sai trên mỗi phiên đăng nhập, nhưng việc tạo một phiên pre-authentication mới lại làm bộ đếm quay về 0. Kết quả là attacker có thể thử toàn bộ không gian `0000`–`9999` bằng cách lặp lại login flow.

## 2. Build and start the lab

Mở terminal tại chính thư mục `Lab-02-2FA-Brute-Force` (thư mục có `docker-compose.yml` riêng của lab) rồi chạy:

```powershell
docker compose up --build -d
```

Mở lab tại:

```text
http://localhost:3215/login
```

Dừng lab:

```powershell
docker compose down
```

Credential seed sẵn của lab là:

```text
Username: carlos
Password: montoya
```

Để việc test local có kết quả ổn định, container đặt MFA code cố định là `0427`. Hosted lab chính thức có flow sinh code riêng; con số này chỉ là giá trị mặc định của bản mô phỏng local.

## 3. Source code analysis and root cause

Source vulnerable nằm trong [`app/auth_labs.py`](app/auth_labs.py), ở các handler `twofa_login()`, `login2_page()` và `login2()`.

### Source and untrusted input

Sau khi kiểm tra username/password, server tạo một pre-authentication state:

```python
preauth = token("preauth")
PREAUTH[preauth] = {
    "username": "carlos",
    "attempts": 0,
    "code": MFA_CODE,
}
```

Mã MFA do client gửi vào là untrusted input:

```python
data = await request.post()
submitted_code = data.get("mfa-code", "")
```

Trong code local, giá trị này được so sánh tại:

```python
if submitted_code == state["code"]:
    session = token("session")
    SESSIONS[session] = "carlos"
    PREAUTH.pop(preauth, None)
    response = web.HTTPFound("/my-account")
    response.set_cookie("session", session, httponly=True, samesite="Lax")
    response.del_cookie("preauth")
    return response
```

### Root cause

Khi code sai, server tăng counter của state hiện tại. Nhưng sau hai lần sai, server xóa state và redirect về `/login`:

```python
state["attempts"] += 1

if state["attempts"] >= 2:
    PREAUTH.pop(preauth, None)
    response = web.HTTPFound("/login")
    response.del_cookie("preauth")
    return response
```

Lỗi nằm ở chỗ giới hạn attempt gắn với một cookie/state có thể bị thay thế, thay vì gắn với account hoặc một challenge bền vững. Mỗi lần login lại tạo state mới với `attempts: 0`.

### Security-sensitive sink

Authentication sink nằm trong nhánh mã đúng:

```python
session = token("session")
SESSIONS[session] = "carlos"
response = web.HTTPFound("/my-account")
response.set_cookie("session", session, httponly=True, samesite="Lax")
```

Nếu một trong 10.000 candidate đúng, attacker nhận session cookie đã xác thực và được chuyển tới account page.

### Data flow

```mermaid
flowchart LR
    A["Known credentials carlos:montoya"] --> B["POST /login"]
    B --> C["Create pre-auth cookie with attempts = 0"]
    C --> D["GET /login2"]
    D --> E["Submit one 4-digit MFA candidate"]
    E --> F["Wrong candidate increments state counter"]
    F --> G["Second wrong candidate deletes pre-auth state"]
    G --> H["Macro logs in again and creates fresh state"]
    H --> E
    E --> I["Correct candidate"]
    I --> J["Create authenticated session"]
    J --> K["302 /my-account"]
```

### Vulnerable code and secure code comparison

| Thành phần | Code vulnerable | Code an toàn |
| --- | --- | --- |
| Vị trí counter | Trong pre-auth cookie/state có thể thay mới | Gắn với account/challenge phía server |
| Sau khi sai | Sau 2 lần xóa state rồi cho login lại | Giữ counter qua các phiên và áp dụng lockout/cooldown |
| Brute-force | Có thể reset bộ đếm bằng macro | Không reset được bằng cookie mới |
| Tham khảo | [`app/auth_labs.py`](app/auth_labs.py) | [`secure-reference/lab-02.py`](../secure-reference/lab-02.py) |

## 4. Reproduce the lab step by step

### Step 1 — Confirm valid credentials and reach MFA

Mở `http://localhost:3215/login`, gửi:

```http
POST /login HTTP/1.1
Host: localhost:3215
Content-Type: application/x-www-form-urlencoded

username=carlos&password=montoya
```

Server trả về redirect tới `/login2` và đặt cookie `preauth`. Bước này chứng minh username/password đã đúng nhưng chưa tạo authenticated session cuối cùng.

### Step 2 — Confirm that MFA is enabled

Gửi request tới `/login2` và quan sát form yêu cầu `mfa-code`. Thử một mã bất kỳ, ví dụ:

```http
POST /login2 HTTP/1.1
Host: localhost:3215
Content-Type: application/x-www-form-urlencoded
Cookie: preauth=...

mfa-code=1111
```

Server trả lỗi `Incorrect security code`. Điều này cho thấy mã MFA được kiểm tra ở server-side và cần giữ nguyên cookie pre-auth trong các request tiếp theo.

### Step 3 — Confirm the two-attempt limit

Gửi thêm một mã sai khác với cùng cookie:

```text
mfa-code=2222
```

Sau lần sai thứ hai, server redirect về `/login` và xóa cookie `preauth`. Đây là bằng chứng rằng rate limit tồn tại, nhưng cần kiểm tra xem nó có sống qua lần login mới hay không.

### Step 4 — Check whether the attempt counter can be reset

Đăng nhập lại bằng `carlos:montoya`. Server cấp một cookie `preauth` mới và state mới có `attempts = 0`.

Mục đích của bước này là phân biệt hai cách triển khai:

- Cách an toàn: counter thuộc về account/challenge và không đổi khi cookie đổi.
- Cách vulnerable của lab: counter thuộc về pre-auth state; xóa state đồng nghĩa reset giới hạn.

Nếu có thể thử thêm hai mã sau mỗi lần login lại, attacker có thể bao phủ toàn bộ 10.000 mã bằng nhiều phiên ngắn.

### Step 5 — Configure a Burp session-handling macro

Trong Burp, tạo một macro gồm đúng thứ tự request sau:

1. `GET /login`
2. `POST /login` với `username=carlos&password=montoya`
3. `GET /login2`

Macro này có nhiệm vụ tạo lại pre-authentication state trước mỗi candidate. Trong Intruder, cấu hình Session Handling Rule để chạy macro trước mỗi request tấn công.

Không cần Email client hoặc Exploit server; bài gốc dùng Burp Intruder và Session Handling Macro.

### Step 6 — Brute-force the MFA code with Intruder

Gửi request `POST /login2` tới Intruder, đánh dấu giá trị `mfa-code` làm payload position:

```http
POST /login2 HTTP/1.1
Host: localhost:3215
Content-Type: application/x-www-form-urlencoded
Cookie: preauth=...

mfa-code=§0000§
```

Cấu hình payload type là **Numbers**:

```text
From: 0
To: 9999
Step: 1
Min integer digits: 4
```

Đặt concurrency là `1` để mỗi request có thứ tự rõ ràng và Session Handling Macro được thực thi ổn định. Mỗi request sẽ thử một mã, còn macro tạo lại state nếu hai request trước đó đã làm phiên bị logout.

Trong bản local, mã `0427` sẽ trả về:

```http
HTTP/1.1 302 Found
Location: /my-account
Set-Cookie: session=...
```

Có thể chạy script tương đương tại [`tests/bruteforce.py`](tests/bruteforce.py). Cài dependency test bằng `python -m pip install -r tests/requirements.txt`. Script này chỉ dành cho container local và thực hiện lại chuỗi macro trước mỗi candidate.

### Step 7 — Verify account access

Gửi response thành công tới browser hoặc truy cập `/my-account` với session cookie. Nếu response hiển thị tài khoản `carlos`, lab đã hoàn thành.

## 5. Why do the payload and macro work?

Một mã MFA 4 chữ số có 10.000 khả năng, từ `0000` đến `9999`. Payload Numbers tạo ra đầy đủ không gian candidate và padding 4 chữ số để request giữ đúng format.

Chỉ gửi 10.000 request liên tiếp với cùng cookie sẽ không đủ, vì server logout sau hai lần sai. Macro giải quyết điểm này bằng cách tạo một pre-auth state mới trước mỗi candidate. Do server khởi tạo counter bằng 0 trong state mới, mỗi candidate lại được cấp hai cơ hội trước khi state bị hủy.

Đây là lý do lỗi không nằm ở việc MFA code ngắn. Root cause là server triển khai lockout theo một state tạm thời mà attacker có thể chủ động hủy và tạo lại.

## 6. Remediation

1. Lưu số lần MFA thất bại theo account hoặc challenge ID phía server, không chỉ theo cookie pre-auth.
2. Không reset counter khi người dùng bắt đầu lại login flow.
3. Áp dụng cooldown/lockout theo account, IP và device fingerprint với ngưỡng hợp lý.
4. Hủy toàn bộ pre-auth state sau khi vượt ngưỡng nhưng vẫn giữ lockout record độc lập.
5. Dùng mã có thời hạn ngắn, single-use và ràng buộc với đúng phiên đăng nhập.
6. Không tạo authenticated session trước khi MFA thành công.
7. Dùng constant-time comparison và log các chuỗi thử bất thường để phát hiện automation.

Ví dụ dưới đây minh họa phần cốt lõi: bộ đếm thất bại gắn với account phía server nên việc cấp pre-auth cookie mới không reset được giới hạn. `attempt_store` đại diện cho kho dữ liệu atomic dùng chung giữa các app instance:

```python
if await attempt_store.is_locked(account.id):
    return generic_locked_response()

if not hmac.compare_digest(submitted_code, challenge.code):
    attempt_count = await attempt_store.record_failure(
        account.id,
        window_seconds=600,
    )
    if attempt_count >= MAX_MFA_ATTEMPTS:
        await attempt_store.lock(account.id)
    return generic_mfa_failure()

await challenge_store.mark_used(challenge.id)
return create_authenticated_session(account)
```

Khác biệt quan trọng so với code lỗi: bộ đếm không lấy từ cookie `preauth`; counter tiếp tục tồn tại khi người dùng đăng nhập lại. Trong production cần thực hiện cập nhật atomically, đặt TTL/window hợp lý, và bảo đảm consume challenge cùng tạo session theo thứ tự an toàn.

> Bản tham khảo kiểm soát MFA nằm tại [`secure-reference/lab-02.py`](../secure-reference/lab-02.py). File này minh họa counter theo account/challenge và lockout độc lập với cookie.
