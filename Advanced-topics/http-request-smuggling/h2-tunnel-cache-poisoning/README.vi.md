# Web cache poisoning qua HTTP/2 request tunnelling (Bản tiếng Việt)

Tái hiện white-box lab PortSwigger Web Security Academy:
**"Web cache poisoning via HTTP/2 request tunnelling"**
https://portswigger.net/web-security/request-smuggling/advanced/request-tunnelling/lab-request-smuggling-h2-web-cache-poisoning-via-request-tunnelling

## 1. TL;DR — chạy nhanh

```bash
docker compose up --build
# FE vulnerable ở :6300, FE secure ở :6301
cd tests && python3 verify_h2_tunnel_cache.py
```

Kết quả mong đợi: `RESULT: SOLVED (13 passed, 0 failed)`.

## 2. Thử thách

Front-end nhận HTTP/2, có một web cache (TTL 30 giây) cho các path không
bắt đầu bằng `/resources`, rồi downgrade mỗi request xuống HTTP/1.1 trên
một kết nối back-end **mới** (nên classic smuggling không dùng được — chỉ
có tunnelling). Mục tiêu: poison cache để mọi victim `GET /` trong 30s
nhận được nội dung chứa `<script>alert(1)</script>`.

## 3. Giải từng bước (bám sát solution chính thức)

1. **Prime cache** — `GET /` → cache trang chủ sạch (CL=165).
2. **Poison** — gửi `HEAD` với `:path` được craft như sau:

   ```
   :path = / HTTP/1.1\r\nHost: localhost\r\n\r\nGET /resources?x=<script>alert(1)</script>AAA… HTTP/1.1\r\nFoo: bar
   ```

   Khi downgrade, request line trở thành:

   ```
   HEAD / HTTP/1.1
   Host: localhost

   GET /resources?x=<script>alert(1)</script>AAA… HTTP/1.1
   Foo: bar
   ```

   Back-end xử lý `HEAD /` (200, CL=165, không body) rồi xử lý tiếp
   request bị tunnel `GET /resources?x=<script>…` — trả về **302** với
   query được reflect nguyên văn (chưa encode) trong header `Location`.
   Front-end đọc hết dữ liệu từ back-end, nối response 302 bị tunnel vào
   body của HEAD rồi **cache toàn bộ** dưới key `/`.
3. **Victim** — mọi `GET /` trong vòng 30s nhận `x-cache: HIT` kèm body
   đã bị poison chứa `<script>alert(1)</script>` → trình duyệt thực thi vì
   response được phục vụ với `Content-Type: text/html`.

   Phần padding (`AAA…`) đảm bảo response bị tunnel lớn hơn Content-Length
   của HEAD bên ngoài để front-end không dừng đọc sớm.

## 4. White-box: code lỗ hổng

`build_http1_request()` trong `frontend.py` viết `:path` **nguyên văn** vào
request line HTTP/1.1 downgrade:

```python
lines = [f'{method} {path} HTTP/1.1\r\n']
```

HTTP/2 cho phép byte tùy ý (kể cả `\r\n`) trong `:path` (hpack không
validate, và front-end config dùng `validate_inbound_headers=False`). Bằng
cách chèn `\r\n\r\n` vào `:path`, attacker kết thúc sớm phần header của
request đầu và nhét một **request HTTP/1.1 thứ hai do chính mình kiểm
soát** lên cùng kết nối back-end — đó là **HTTP/2 request tunnelling**.

Front-end đọc **toàn bộ** byte từ back-end (response đầu + response bị
tunnel thêm), nối vào body, rồi **cache kết quả gộp** dưới path của
request bên ngoài. Nếu request bị tunnel sinh ra response có nội dung của
attacker (body hoặc header bị reflect), nội dung đó được lưu vào cache và
phục vụ cho mọi victim tiếp theo trong TTL.

## 5. Cách khắc phục

Trong `secure-frontend.py`, loại bỏ `\r` và `\n` khỏi `:path` và tên của
mọi header trước khi downgrade:

```python
def sanitize(s):
    return s.replace('\r', '').replace('\n', '')
```

Ngoài ra, cache production không bao giờ được lưu một response mà body bị
cộng thêm byte từ tunnel — phải validate rằng mỗi request downgrade chỉ
sinh ra đúng một HTTP response.

## 6. Checklist học tập

- [ ] Vì sao `:path` trong HTTP/2 có thể chứa `\r\n` nhưng request line của HTTP/1.1 thì không
- [ ] CRLF injection vào `:path` (pseudo-header) khi downgrade H2 → H1
- [ ] Request tunnelling: `\r\n\r\n` trong `:path` để tách hai request trên một kết nối back-end
- [ ] Dùng `HEAD` làm request mồi để response bên ngoài không có body
- [ ] Padding để response bị tunnel lớn hơn Content-Length của request ngoài
- [ ] Front-end nối response bị tunnel vào body rồi cache → cache poisoning
- [ ] Cache phải validate đúng một response mỗi request downgrade

*Tái hiện white-box cho bộ [PortSwigger Labs write-ups](../../../README.md). Nguồn: PortSwigger Web Security Academy — [Web cache poisoning via HTTP/2 request tunnelling](https://portswigger.net/web-security/request-smuggling/advanced/request-tunnelling/lab-request-smuggling-h2-web-cache-poisoning-via-request-tunnelling).*
