# Partial construction race conditions (Bản tiếng Việt)

Tái hiện white-box lab
[Partial construction race conditions](https://portswigger.net/web-security/race-conditions/lab-race-conditions-partial-construction)
(EXPERT), dựng bằng **PHP 8.2 (PHP-FPM) + Nginx HTTP/2 TLS + SQLite (WAL)**.

Ứng dụng tạo bản ghi user và cập nhật token xác thực email qua hai câu SQL tách
biệt. Trong khoảng thời gian giữa hai câu lệnh đó, bản ghi user đã tồn tại
trong database nhưng cột `token` vẫn là `NULL`. Kết hợp với cơ chế parse tham
số mảng của PHP (`?token[]=`), `array_filter()` trả về mảng rỗng `[]`, và phép
so sánh lỏng của PHP (`[] == null` trả về `true`), một request
`POST /confirm?token[]=` gửi đồng thời có thể xác thực tài khoản
`@ginandjuice.shop` để mở khóa `/admin` và xóa user `carlos`.

## 1. TL;DR — chạy nhanh

```bash
docker compose up --build -d
# bản lỗi https://localhost:6930   bản vá https://localhost:6931
```

Cả hai container chạy **Nginx (TLS + HTTP/2 `h2` + HTTP/1.1)** đứng trước
**PHP-FPM 8.2** (`pm.max_children = 120`) với chứng chỉ self-signed và SQLite
WAL đặt trên `tmpfs`.

Chạy toàn bộ kiểm chứng tự động (khi container đang chạy):

```bash
py tests/verify_partial_construction.py
```

Kết quả mong đợi:

```text
22 passed, 0 failed
RESULT: SOLVED
```

Transcript HTTP/2 chi tiết được ghi tại
[`evidence/raw-verify-transcript.txt`](evidence/raw-verify-transcript.txt).

## 2. Cấu trúc thư mục

```text
partial-construction/
  app/
    common.php                      # PDO SQLite (WAL), session/CSRF, giao diện HTML
    init_db.php                     # Khởi tạo schema và user mẫu (carlos)
    index.php
    register.php                    # Bản lỗi: 2 bước INSERT (token=NULL) -> usleep -> UPDATE
    confirm.php                     # Bản lỗi: array_filter + so sánh lỏng (==)
    login.php
    logout.php
    my-account.php
    admin.php
    delete.php
    mailbox.php                     # Email client local cho domain ngoài @ginandjuice.shop
    reset.php                       # POST /reset để đưa lab về trạng thái ban đầu
    resources/static/users.js       # renderRegisterForm() & confirmEmail()
  secure/
    register.php                    # Bản vá: sinh token trước khi INSERT nguyên tử
    confirm.php                     # Bản vá: kiểm tra is_string() + hash_equals()
  docker/
    nginx.conf.template             # TLS + http2 on + http2_max_concurrent_streams 1000
    php-fpm.conf                    # pm = dynamic, max_children = 120, start_servers = 40
    php.ini
    entrypoint.sh
  Dockerfile                        # php:8.2-fpm-alpine + nginx + openssl
  docker-compose.yml
  tests/verify_partial_construction.py
  evidence/raw-verify-transcript.txt
  README.md
  README.vi.md
```

## 3. Các bước tái hiện (Burp Suite / Turbo Intruder)

1. **Kiểm tra logic xác thực trong JS:**
   Mở `https://localhost:6930/register` qua Burp Proxy và đọc file
   `/resources/static/users.js`. Hàm `confirmEmail()` cho thấy endpoint xác nhận
   tài khoản là `POST /confirm?token=...`.
2. **Thử luồng đăng ký thông thường (tuỳ chọn):**
   Đăng ký với email ngoài domain công ty (ví dụ `alice@example.org`) rồi mở
   `/email`. Tài khoản này chỉ có quyền `user`. Mail tới `@ginandjuice.shop`
   không hiển thị ở `/email`.
3. **Thăm dò parser ở `/confirm`:**
   Gửi `POST /confirm?token[]=` trong Burp Repeater. Server trả về
   `400 Bad Request` với `"Incorrect token: Array"`.
4. **Chạy single-packet attack bằng Turbo Intruder (`Engine.BURP2`):**
   Đưa `POST /register` vào Turbo Intruder, đặt `%s` cho `username` và `email`,
   dùng script `Engine.BURP2` (`concurrentConnections=1`) gom 1 request
   `POST /register` cùng 100 request `POST /confirm?token[]=` vào cùng `gate`
   với tên tài khoản mới ở mỗi vòng (`thuan1_{i}`).
5. **Hoàn thành mục tiêu:**
   Sắp xếp bảng kết quả theo `Length` / `Status`. Request `POST /confirm?token[]=`
   rơi đúng cửa sổ race sẽ trả về `200 OK` với nội dung
   `Account registration for user <name> is successful!`. Đăng nhập bằng tài
   khoản `@ginandjuice.shop` đó, vào `/admin` và xóa `carlos` để hiện banner
   `Congratulations, you solved the lab!`.

## 4. Phân tích white-box (`app/register.php` & `app/confirm.php`)

Trong `app/register.php`, bản ghi user được ghi vào SQLite với `token = NULL`
trước khi sinh token:

```php
// Bước 1 (Bản lỗi): user đã tồn tại trong DB với token = NULL
$stmt = $pdo->prepare(
    'INSERT INTO users (username, email, password, role, confirmed, token) '
    . 'VALUES (?, ?, ?, ?, 0, NULL)'
);
$stmt->execute([$data['username'], $data['email'], $data['password'], $data['role']]);

usleep(race_window_us());

// Bước 2: sinh token và UPDATE sau
$token = bin2hex(random_bytes(16));
$upd = $pdo->prepare('UPDATE users SET token = ? WHERE username = ? AND confirmed = 0');
$upd->execute([$token, $data['username']]);
```

Ở `app/confirm.php`, server lọc các phần tử rỗng trong mảng và dùng phép so
sánh lỏng `==` của PHP:

```php
$normalized = is_array($rawToken)
    ? array_filter($rawToken, static fn ($v): bool => $v !== '')
    : $rawToken;

foreach ($stmt->fetchAll() as $row) {
    // Trong PHP, [] == null cho ra true
    if ($normalized == $row['token']) {
        ...
    }
}
```

Lưu ý thêm: `app/register.php` dùng `read_and_close` khi đọc session cho
request `POST`, tránh tình trạng session file lock của PHP tuần tự hóa các
request dùng chung `phpsessionid`.

## 5. Cách khắc phục (`secure/register.php` & `secure/confirm.php`)

Bản vá (`https://localhost:6931`) xử lý triệt để cả hai điều kiện:

1. **Khởi tạo object nguyên tử:** `secure/register.php` sinh `$token` trước khi
   chèn vào DB trong một câu `INSERT` duy nhất, đi kèm ràng buộc
   `token TEXT NOT NULL DEFAULT ''`.
2. **Kiểm tra kiểu dữ liệu & so sánh an toàn:** `secure/confirm.php` từ chối mọi
   `token` không phải chuỗi hoặc rỗng (`!is_string($rawToken) || $rawToken === ''`)
   và đối chiếu bằng `hash_equals()`.

---

*Tái hiện white-box cho bộ [PortSwigger Labs write-ups](../../../README.md).*
