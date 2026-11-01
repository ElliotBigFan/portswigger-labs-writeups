# Bỏ qua kiểm soát truy cập qua HTTP/2 request tunnelling (Bản tiếng Việt)

Tái hiện white-box lab PortSwigger Web Security Academy:
**"Bypassing access controls via HTTP/2 request tunnelling"**
https://portswigger.net/web-security/request-smuggling/advanced/bypassing-access-controls-via-http2-tunnelling

## 1. TL;DR — chạy nhanh

```bash
docker compose up --build
# FE vulnerable ở :6000, FE secure ở :6001
cd tests && python3 verify_h2_tunnel.py
```

Kết quả mong đợi: `RESULT: SOLVED (12 passed, 0 failed)`.

## 2. Thử thách

Front-end nhận HTTP/2 rồi downgrade xuống HTTP/1.1 để nói chuyện với back-end
qua một kết nối chung. Front-end tự thêm các header xác thực
(`X-SSL-VERIFIED`, `X-SSL-CLIENT-CN`, `X-FRONTEND-KEY`) vào mỗi request.
Mục tiêu: dùng HTTP/2 tunnelling để vượt qua kiểm soát truy cập ở back-end và
xóa user `carlos` qua `/admin/delete?username=carlos`.

## 3. Giải từng bước (bám sát solution chính thức)

1. **Phát hiện CRLF injection**: tên header trong HTTP/2 được phép chứa byte
   tùy ý (kể cả `\r\n`) vì hpack không validate. Gửi header name chứa `\r\n`
   xuống, front-end viết nguyên vào request HTTP/1.1 downgrade.
2. **Leak header xác thực của front-end**: chèn một `Content-Length` giả lớn
   hơn body thật để back-end đọc cả phần header auth do front-end nối thêm vào
   trong body — giá trị bị reflect trong kết quả tìm kiếm.
3. **Tunnel request thứ hai**: chèn `\r\n\r\n` vào tên header để kết thúc
   sớm phần header của request đầu, rồi đặt nguyên một request thứ hai
   (`GET /admin HTTP/1.1` với `X-SSL-VERIFIED: 1`, `X-SSL-CLIENT-CN:
   administrator`, `X-FRONTEND-KEY: <key vừa leak>`) ngay sau đó. Dùng
   `HEAD /login` làm request đầu để back-end không phải đợi body. Hậu tố
   `: value` của header độc hại được điều hướng vào một header giả
   (`X-Dummy:`) để không làm hỏng `X-FRONTEND-KEY`.
4. **Leo thang đặc quyền**: tunnel `GET /admin/delete?username=carlos` theo
   cách tương tự → carlos bị xóa.

## 4. White-box: code lỗ hổng

`build_http1_request()` trong `frontend.py` viết tên header **nguyên văn** vào
request HTTP/1.1 downgrade:

```python
for h in headers:
    name, value = h[0], h[1]
    lines.append(f'{name}: {value}\r\n')
```

Vì tên header có thể chứa `\r\n`, attacker chèn được cả một request HTTP/1.1
thứ hai lên cùng kết nối back-end (request tunnelling). Back-end tin các
header `X-SSL-VERIFIED` / `X-SSL-CLIENT-CN` / `X-FRONTEND-KEY` để quyết định
quyền admin — request bị tunnel mang theo bản giả mạo của chính nó.

## 5. Cách khắc phục

Trong `secure-frontend.py`, loại bỏ `\r` và `\n` khỏi tên header và `:path`
trước khi downgrade:

```python
name = name.replace('\r', '').replace('\n', '')
```

Back-end cũng chỉ nên tin giá trị **cuối cùng** của các header do proxy nối
thêm, không bao giờ tin bản trùng do attacker gửi.

## 6. Checklist học tập

- [ ] Hiểu vì sao HTTP/2 cho phép `\r\n` trong header name nhưng HTTP/1.1 thì không
- [ ] CRLF injection trong header name khi downgrade H2 → H1
- [ ] Request tunnelling: chèn `\r\n\r\n` để tách hai request trên một kết nối
- [ ] Dùng `HEAD` làm request mồi để back-end không đợi body
- [ ] Kỹ thuật `X-Dummy:` để hậu tố `: value` không làm hỏng header quan trọng
- [ ] Back-end phải chỉ tin header do chính proxy thêm (last occurrence wins)

*Tái hiện white-box cho bộ [PortSwigger Labs write-ups](../../../README.md). Nguồn: PortSwigger Web Security Academy — [Bypassing access controls via HTTP/2 request tunnelling](https://portswigger.net/web-security/request-smuggling/advanced/bypassing-access-controls-via-http2-tunnelling).*
