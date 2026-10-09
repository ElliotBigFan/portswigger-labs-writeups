# Lab: SSRF via OpenID dynamic client registration (Bản tiếng Việt)

> **PortSwigger Web Security Academy — PRACTITIONER** · tái hiện white-box (Python/aiohttp + Docker)
>
> **Mục tiêu:** đăng ký ứng dụng client của riêng bạn qua endpoint dynamic registration (đăng ký client động) của OAuth service, rồi lạm dụng thuộc tính `logo_uri` (URL logo của app) để buộc server fetch `http://169.254.169.254/latest/meta-data/iam/security-credentials/admin/`, đánh cắp secret access key (khóa truy cập bí mật) của môi trường cloud.

Bản tái hiện white-box: một tiến trình aiohttp đóng đồng thời hai vai **blog** (`blog.lvh.me:4100`) và **OAuth service** (`oauth.lvh.me:4100`), định tuyến theo Host header — giống lab thật, nơi chúng là hai site tách biệt.

---

## 1. TL;DR — chạy nhanh

```bash
docker compose up --build
```

| Site | URL | Vai trò |
|---|---|---|
| OAuth service | http://oauth.lvh.me:4100 | OIDC provider có dynamic registration (đăng ký client động) `/reg` |
| Blog | http://blog.lvh.me:4100 | client app + endpoint "Submit solution" |

```bash
python tests/verify_ssrf.py      # full chain (thuần Python, không cần dependency)
```

---

## 2. Thử thách

**Dynamic client registration** (đăng ký client động) của OIDC (`POST /reg`) cho phép *bất kỳ ai* đăng ký một client application mà không cần xác thực. Trong số metadata được chấp nhận có `logo_uri` — URL logo của ứng dụng, thứ mà OAuth service fetch **phía server** để hiển thị trên trang consent — trang đồng ý (`GET /client/<id>/logo`).

Chính phép fetch đó là điểm phát sinh SSRF (SSRF sink): mọi URL đều được chấp nhận, kể cả cloud instance-metadata endpoint tại `http://169.254.169.254/...` (được giả lập trong container).

---

## 3. Giải từng bước (bám sát solution chính thức)

1. `GET /.well-known/openid-configuration` — tài liệu OIDC discovery (khám phá OIDC) → `registration_endpoint` là `/reg`.
2. `POST /reg` với `{"redirect_uris": ["https://example.com"]}` → `201`, nhận một `client_id` mới.
3. `GET /client/<id>/logo` → server fetch `logo_uri` của client phía server.
4. Đăng ký lại với `"logo_uri": "<OOB probe URL>"` (URL thăm dò out-of-band) → xác nhận server thực hiện outbound request tới URL do bạn kiểm soát.
5. Đăng ký lại với `"logo_uri": "http://169.254.169.254/latest/meta-data/iam/security-credentials/admin/"`, rồi `GET /client/<new-id>/logo` → response **chính là cloud metadata**, gồm cả `SecretAccessKey`.
6. Submit key tại `/submit-solution` → solved.

Transcript thô ([evidence/raw-ssrf-transcript.txt](evidence/raw-ssrf-transcript.txt)).

---

## 4. White-box: code lỗ hổng trông thế nào

**Phần đăng ký không xác thực** (`server.py` → `reg`): chấp nhận JSON client metadata tùy ý, bao gồm `logo_uri`, và lưu nguyên văn.

**SSRF sink** (`server.py` → `client_logo`): fetch `logo_uri` phía server (trong một worker thread) rồi stream response về — không có allowlist, không hạn chế scheme/host. Chỉ host `169.254.169.254` của lab được remap sang fake metadata endpoint chạy cùng tiến trình để tấn công hoạt động được cục bộ.

**Fake cloud metadata** (`server.py` → `metadata`): phục vụ document `iam/security-credentials/admin/` chứa `SecretAccessKey` mà endpoint submit của lab sẽ kiểm tra.

Luồng dữ liệu:

```
POST /reg {"logo_uri": "http://169.254.169.254/..."}
   → client_id được lưu
GET /client/<id>/logo
   → server urlopen(logo_uri)   ← SSRF (server fetch URL của attacker)
   → response body trả về cho attacker
   → SecretAccessKey bị lộ
```

Khai thác cần ba điều kiện: dynamic registration (đăng ký client động) mở + một URL do client kiểm soát mà server fetch + không có lọc egress trên phép fetch đó.

---

## 5. Cách khắc phục

| Tầng | Lỗ hổng | Khắc phục |
|---|---|---|
| Đăng ký (registration) | `/reg` không xác thực | yêu cầu registration token / initial access token |
| Fetch (lấy tài nguyên) | server fetch `logo_uri` tùy ý | allowlist scheme + host, hoặc chỉ fetch từ CDN nằm trong allowlist |
| Egress (lưu lượng ra) | IP metadata tiếp cận được từ app | chặn dải link-local 169.254.0.0/16 ở tầng network; IMDSv2 |
| Client metadata | URL lưu nguyên văn (verbatim) | validate mọi thuộc tính *_uri (chỉ https, host đã đăng ký) |

---

## 6. Checklist học tập

- [ ] Tìm registration endpoint qua tài liệu OIDC discovery (khám phá OIDC).
- [ ] Đăng ký client không cần credential và xác nhận logo được fetch từ `logo_uri`.
- [ ] Biến `logo_uri` thành SSRF (Server-Side Request Forgery — request giả mạo phía server) nhắm vào cloud metadata endpoint.
- [ ] Giải thích vì sao `/reg` không xác thực cộng với một phép fetch phía server tạo thành chuỗi SSRF hoàn chỉnh.

---

*Tái hiện white-box cho bộ [PortSwigger Labs write-ups](../../../README.md). Nguồn: PortSwigger Web Security Academy — [SSRF via OpenID dynamic client registration](https://portswigger.net/web-security/oauth/lab-oauth-ssrf-via-openid-dynamic-client-registration).*
