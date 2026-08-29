# XXE labs

Chạy toàn bộ chủ đề:

```powershell
docker compose up --build
```

## Lab 1 - Basic XXE

- URL: http://localhost:8001
- Mục tiêu: dùng XML external entity để đọc một file local của ứng dụng.
- Tài khoản: không yêu cầu.

## Lab 2 - XXE to internal service

- URL: http://localhost:8002
- Mục tiêu: dùng XML external entity để truy cập dịch vụ quản trị chỉ tồn tại trong Docker network.
- Tài khoản: không yêu cầu.

## Lab 3 - XInclude file retrieval

- URL: http://localhost:8003
- Mục tiêu: chèn một XInclude element vào giá trị `productId` để đọc file local.
- Tài khoản: không yêu cầu.

## Lab 4 - Repurposing a local DTD

- URL: http://localhost:8004
- Mục tiêu: dùng DTD local `/usr/share/yelp/dtd/docbookx.dtd`, redefine entity `ISOamso`, rồi trigger XML parser error chứa `/etc/passwd`.
- Tài khoản: không yêu cầu.

Các lab cố ý bật XML external entity resolution để phục vụ white-box testing.
