# Lab: Forced OAuth profile linking (Bản tiếng Việt)

> **PortSwigger Web Security Academy — PRACTITIONER** · tái hiện white-box (Python/aiohttp + Docker)
>
> **Mục tiêu:** dùng tấn công CSRF (Cross-Site Request Forgery) để gắn hồ sơ mạng xã hội (social media profile) CỦA BẠN vào tài khoản blog của admin, rồi "Log in with social media" (đăng nhập bằng mạng xã hội) với chính tài khoản của mình và rơi thẳng vào tài khoản admin. Xóa carlos.
>
> **Tài khoản:** blog `wiener:peter` · mạng xã hội `peter.wiener:hotdog`

Bản tái hiện white-box: một tiến trình đóng cả hai vai **blog** (`blog.lvh.me:4200`) và **mạng xã hội** (`social.lvh.me:4200`), định tuyến theo header Host.

---

## 1. Tóm tắt (TL;DR) — chạy nhanh

```bash
docker compose up --build
```

| Trang | URL | Vai trò |
|---|---|---|
| Blog | http://blog.lvh.me:4200 | ứng dụng client có "Attach a social profile" (gắn hồ sơ xã hội) |
| Mạng xã hội | http://social.lvh.me:4200 | nhà cung cấp OAuth (OAuth provider) |

```bash
python tests/verify_forced_link.py   # toàn bộ chuỗi khai thác (Python thuần, không cần dependency)
```

---

## 2. Thử thách

Luồng "Attach a social profile" của blog là một luồng mã OAuth chuẩn (OAuth code flow) có callback là `GET /oauth-linking?code=...`. Request cấp quyền (authorization request) **không mang tham số `state`**, nên không có gì ràng buộc callback với người dùng đã khởi tạo luồng:

- Nếu kẻ tấn công lấy được **mã cấp quyền (authorization code) hợp lệ cho tài khoản mạng xã hội của chính mình**, rồi khiến trình duyệt của nạn nhân truy cập `/oauth-linking?code=ATTACKER-CODE`, tài khoản của nạn nhân sẽ bị liên kết với hồ sơ mạng xã hội của kẻ tấn công.
- Kẻ tấn công sau đó dùng "Log in with social media" — xác thực bằng **chính** thông tin đăng nhập mạng xã hội của mình — và được đăng nhập vào tài khoản của nạn nhân.

Đây chính là dạng liên kết hồ sơ cưỡng ép (forced profile linking) — một biến thể CSRF nhắm vào luồng OAuth.

---

## 3. Giải từng bước (bám sát solution chính thức)

1. Đăng nhập blog với `wiener:peter`; để ý tùy chọn "Attach a social profile".
2. Hoàn tất luồng gắn kết một lần với thông tin đăng nhập mạng xã hội (`peter.wiener:hotdog`) — quan sát thấy callback `GET /oauth-linking?code=...` **không có state**.
3. Chạy lại luồng nhưng **drop** (hủy) request `/oauth-linking?code=...` (để mã còn hiệu lực). Sao chép URL của nó.
4. Gửi `https://blog.../oauth-linking?code=STOLEN-CODE` bên trong một iframe đến nạn nhân (admin). Trình duyệt của họ hoàn tất luồng, gắn hồ sơ **của bạn** vào tài khoản **của họ**.
5. Đăng xuất, bấm "Log in with social media" → bạn trở thành admin. Xóa carlos.

Transcript thô ([evidence/raw-forced-link-transcript.txt](evidence/raw-forced-link-transcript.txt)).

---

## 4. White-box: code lỗ hổng

**Request cấp quyền thiếu `state`** (`server.py` → `attach_social`): dựng `/auth?client_id=...&redirect_uri=.../oauth-linking&response_type=code` mà **không có tham số state**.

**Callback có thể bị CSRF** (`server.py` → `oauth_linking`):

```python
async def oauth_linking(request):
    blog_user = BLOG_SESSIONS.get(request.cookies.get("blog_session"))
    code = request.query.get("code", "")
    entry = CODES.pop(code)
    LINKS[blog_user] = entry["social_user"]   # ← gắn hồ sơ vào tài khoản của session HIỆN TẠI
```

Không có gì ràng buộc `code` với người dùng đã khởi tạo — trình duyệt của ai trình diện một mã hợp lệ thì hồ sơ mạng xã hội bị gắn vào tài khoản **của người đó**. Mô hình một-chủ-sở-hữu (`OWNER_OF[social] = blog_user`) phản chiếu lab thật: một khi tài khoản admin bị ép gắn hồ sơ của bạn, hồ sơ đó thuộc về tài khoản admin — và bạn có thể đăng nhập bằng chính nó.

Luồng dữ liệu:

```
attacker: luồng attach → drop /oauth-linking?code=ATTACKER   (mã vẫn còn hiệu lực)
victim (admin, đang đăng nhập): iframe → GET /oauth-linking?code=ATTACKER
   → OWNER_OF[hồ sơ social của attacker] = tài khoản admin
attacker: /social-login → luồng OAuth → code → /social-callback
   → đăng nhập với tư cách CHỦ SỞ HỮU hồ sơ đó = admin
```

---

## 5. Cách khắc phục

| Tầng | Lỗ hổng | Khắc phục |
|---|---|---|
| Request cấp quyền | không có tham số `state` | gửi `state` ngẫu nhiên mật mã học (cryptographically random) ràng buộc với session |
| Callback | chấp nhận bất kỳ mã hợp lệ nào | xác minh `state` trước khi liên kết; từ chối mã được cấp cho session khác |
| Liên kết | chiếm đoạt tài khoản âm thầm qua quyền sở hữu hồ sơ | yêu cầu xác thực lại (re-authentication) / xác nhận email trước khi liên kết hoặc đăng nhập qua hồ sơ |
| Vòng đời mã | mã bị drop vẫn còn hiệu lực | TTL ngắn + cưỡng chế dùng-một-lần (single-use) ở phía server |

---

## 6. Checklist học tập

- [ ] Nhận ra `state` bị thiếu trong luồng gắn kết.
- [ ] Lấy mã hợp lệ cho tài khoản mạng xã hội của mình mà không tiêu thụ nó.
- [ ] Ép gắn hồ sơ của bạn vào tài khoản nạn nhân qua iframe.
- [ ] Đăng nhập "with social media" với tư cách chính mình và rơi vào tài khoản nạn nhân.

---

*Tái hiện white-box cho bộ [PortSwigger Labs write-ups](../../../README.md). Nguồn: PortSwigger Web Security Academy — [Forced OAuth profile linking](https://portswigger.net/web-security/oauth/lab-oauth-forced-oauth-profile-linking).*
