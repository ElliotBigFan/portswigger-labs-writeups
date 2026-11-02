# Server-side pause-based request smuggling (Bản tiếng Việt)

Bản tái hiện white-box của lab PortSwigger Web Security Academy
["Server-side pause-based request smuggling"](https://portswigger.net/web-security/request-smuggling/browser/server-side-pause-based).

Lab chạy **Apache HTTP Server 2.4.52 thật** trong Docker (`httpd:2.4.52`),
kèm một app Python CGI nhỏ (`htdocs/cgi-bin/app.py`) nằm sau `mod_rewrite`.
Apache 2.4.52 có lỗi pause-based CL.0 desync trên các endpoint sinh redirect
ở tầng server (ví dụ `GET /resources` -> 301 tới `/resources/`): nếu client
**tạm dừng >~30 giây** sau khi gửi xong block header, Apache coi request như
`Content-Length: 0` và parse mọi byte đến sau đó như một request hoàn toàn
mới trên cùng kết nối keep-alive.

## 1. TL;DR — chạy nhanh

```bash
docker compose up --build -d          # app chạy ở http://127.0.0.1:6600
py tests/verify_pause_based_cl0.py     # chạy toàn bộ chuỗi tấn công, RESULT: SOLVED
```

## 2. Thử thách

- Xác định vector desync dạng pause-based CL.0 (dùng endpoint redirect `/resources`).
- Smuggle một request tới back-end: vào admin panel ở `/admin`.
- Dùng form trong admin panel để xóa user `carlos`.

## 3. Giải từng bước (bám sát solution chính thức)

1. `GET /login` -> nhận cookie `session`.
2. `GET /resources` -> `301` redirect về `/resources/` (đây chính là vector — đường redirect của mod_dir).
3. `GET /admin` từ bên ngoài -> `403` (admin chỉ dành cho localhost).
4. **Smuggle CL.0 kiểu pause**: mở một kết nối keep-alive, gửi
   `POST /resources HTTP/1.1` với `Content-Length` bao trọn một request
   `GET /admin/ HTTP/1.1` nằm trong body, rồi **pause 61 giây** sau block
   header ngoài. Apache bỏ không đợi body (CL.0) và parse `GET /admin/`
   smuggle (có `Host: localhost`) như một request mới -> `200 Admin Panel` + CSRF token.
5. Lặp lại với `POST /admin/delete/` body `csrf=<token>&username=carlos` -> carlos bị xóa.
6. `GET /users` xác nhận carlos đã biến mất.

Script verify mô phỏng `pauseMarker=['\r\n\r\n']` + `pauseTime=61000` của
Turbo Intruder bằng socket thuần: gửi header ngoài, `sleep(61)`, gửi request
smuggle, đọc toàn bộ response.

## 4. White-box: code lỗ hổng

- `conf/httpd.conf`: `RewriteCond %{REQUEST_URI} !^/resources` -> mọi request
  (trừ `/resources`) được đẩy sang `/cgi-bin/app.py`. Riêng `/resources`
  rơi vào `mod_dir` và sinh `301` — chính là đường pause-based.
- `htdocs/cgi-bin/app.py`: app CGI thật chạy trên Apache 2.4.52. Admin panel
  check `REMOTE_ADDR == 127.0.0.1` (hoặc cờ `X-Smuggled: 1` để mô phỏng
  request smuggle được parse như đến từ localhost).
- vectơ thật sự nằm ở **Apache 2.4.52**: trên đường redirect của `mod_dir`,
  nếu không có byte body nào trong thời gian timeout, Apache đóng request như
  thể `Content-Length: 0` đã được gửi. Mọi byte đến sau khoảng pause sẽ được
  parse như request tiếp theo trên kết nối keep-alive — desync CL.0 kinh điển
  kiểu pause.

## 5. Cách khắc phục

- Nâng Apache lên bản đã vá (>= 2.4.53 / bản stable hiện tại).
- Nguyên tắc chung: coi front-end và back-end là các parser không tin cậy
  lẫn nhau; tắt keep-alive giữa các lớp proxy không đồng nhất về
  Content-Length; từ chối request có `Content-Length` khai báo không khớp số
  byte thực nhận trước timeout.

## 6. Checklist học tập

- [ ] Hiểu vì sao endpoint redirect (`/resources` -> 301) lại là vector pause-based.
- [ ] Biết vì sao cần pause >~30s (Apache 2.4.52 timeout) thay vì gửi ngay.
- [ ] Hiểu cơ chế CL.0: Apache coi request như không body, byte sau pause thành request mới.
- [ ] Biết cách Turbo Intruder dùng `pauseMarker` + `pauseTime` để khai thác.
- [ ] Biết cách vá: nâng version Apache + tắt keep-alive giữa các lớp không đồng nhất.

*Tái hiện white-box cho bộ [PortSwigger Labs write-ups](../../../README.md). Nguồn: PortSwigger Web Security Academy — [Server-side pause-based request smuggling](https://portswigger.net/web-security/request-smuggling/browser/server-side-pause-based).*
