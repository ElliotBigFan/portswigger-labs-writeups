# 2FA broken logic — Xác thực 2 lớp bị lỗi logic (Bản tiếng Việt)

Bản tái hiện white-box của lab PortSwigger Web Security Academy
["2FA broken logic"](https://portswigger.net/web-security/authentication/multi-factor-authentication/lab-2fa-broken-logic).

2FA của lab này lỗi vì tham số `verify` trong `POST /login2` — chứ không
phải session — quyết định mã MFA được check với tài khoản **nào**. Kẻ tấn
công đăng nhập bằng tài khoản của chính mình rồi set `verify=carlos` để
server sinh mã 2FA cho carlos, rồi brute-force mã 4 chữ số (10 000 tổ hợp)
để vào tài khoản carlos.

## 1. TL;DR — chạy nhanh

```bash
docker compose up --build -d
py tests/verify_2fa_broken_logic.py   # RESULT: SOLVED
```

## 2. Thử thách

- Truy cập được trang account của Carlos.
- Credential của bạn: `wiener:peter`. Victim: `carlos`.
- Có quyền truy cập "email server" để nhận mã 2FA của chính mình.

## 3. Giải từng bước (bám sát solution chính thức)

1. `POST /login` với `wiener:peter` -> nhận session cookie (giai đoạn 1, chờ 2FA).
2. `GET /login2?verify=carlos` -> server sinh mã 2FA tạm cho **carlos**
   (gửi vào inbox của carlos, xem được ở `GET /email?user=carlos`).
3. `POST /login2` với `verify=carlos` + brute-force `mfa-code` từ 0000-9999
   -> server bản lỗi check mã với `verify` (carlos) thay vì session user
   (wiener) -> `302` khi đúng mã.
4. `GET /my-account` với cùng session cookie -> trang account của carlos.

## 4. White-box: code lỗ hổng

Trong `server.py`, `do_POST /login2`:

```python
verify = post.get('verify', [''])[0]          # do client kiểm soát!
expected = MFA_CODES.get(verify, ('', 0))[0]  # mã của `verify`, không phải session user
if verify in USERS and mfa and mfa == expected:
    AUTHED[sid] = verify                       # cấp quyền như `verify`
```

Cookie session (`sid`) chỉ định danh *session*, nhưng quyền truy cập lại
được cấp cho `verify` — một tham số riêng do client gửi. Server không bao
giờ kiểm tra `verify == SESSIONS[sid]`.

## 5. Cách khắc phục

Trong `secure-server.py`, `POST /login2` lấy user **chỉ** từ session và bỏ
hoàn toàn tham số `verify`:

```python
session_user = SESSIONS.get(sid)              # nguồn sự thật duy nhất = session
if not session_user:
    redirect('/login')
expected = MFA_CODES.get(session_user, ('', 0))[0]
```

Bổ sung: rate-limit số lần nhập mã MFA, dùng mã dài hơn, mã chỉ dùng một
lần rồi hết hạn, và không bao giờ tin tham số định danh do client gửi.

## 6. Checklist học tập

- [ ] Hiểu vì sao `verify` param client-controlled là nguy hiểm trong flow 2FA.
- [ ] Biết brute-force mã 4 chữ số (10 000) là khả thi nếu không rate-limit.
- [ ] Phân biệt "session identity" (server-side) và "client-supplied identity".
- [ ] Nguyên tắc vá: chỉ tin dữ liệu server-side (session), bỏ qua mọi tham số định danh của client.

*Tái hiện white-box cho bộ [PortSwigger Labs write-ups](../../../README.md). Nguồn: PortSwigger Web Security Academy — [2FA broken logic](https://portswigger.net/web-security/authentication/multi-factor-authentication/lab-2fa-broken-logic).*
