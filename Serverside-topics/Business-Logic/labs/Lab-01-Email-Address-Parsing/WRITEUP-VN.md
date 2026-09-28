# Bypass access control bằng khác biệt khi parse địa chỉ email

## 1. Nguồn gốc và mục tiêu

Lab local này dựa trên [lab chính thức của PortSwigger: Bypassing access controls using email address parsing discrepancies](https://portswigger.net/web-security/logic-flaws/examples/lab-logic-flaws-bypassing-access-controls-using-email-address-parsing-discrepancies) và kỹ thuật được mô tả trong bài nghiên cứu [Splitting the Email Atom: Exploiting Parsers to Bypass Access Controls](https://portswigger.net/research/splitting-the-email-atom).

Mục tiêu là đăng ký tài khoản, vượt qua giới hạn domain email, nhận quyền truy cập **Admin panel** và xóa tài khoản `carlos`.

Bài lab mô phỏng một **parser differential**: cùng một chuỗi email nhưng các thành phần khác nhau lại parse theo các quy tắc khác nhau. Bộ lọc và logic phân quyền nhìn email raw, còn bộ phận delivery lại decode UTF-7 trước khi quyết định mailbox nhận email.

## 2. Build và khởi động lab

Mở terminal tại thư mục `Business-Logic`, nơi chứa `docker-compose.yml`:

```powershell
docker compose up --build -d
```

Mở lab tại:

```text
http://localhost:8301
```

Dừng topic:

```powershell
docker compose down
```

Endpoint local [`/mailbox.php`](app/mailbox.php) mô phỏng Email client/Exploit Server của lab gốc. Nó chỉ hiển thị các message mà delivery parser đã route tới mailbox mô phỏng `local-exploit`.

## 3. Phân tích source và root cause

### 3.1. Data flow tổng quát

```text
Email do attacker kiểm soát
        |
        +--> Registration validation: kiểm tra raw email
        |
        +--> Authorization: gán role từ raw suffix
        |
        +--> Email delivery: decode UTF-7 và đổi địa chỉ nhận
        |
        +--> Activation: kích hoạt tài khoản
        |
        +--> Admin panel: dùng role sai để xóa carlos
```

Relevant source:

- [`app/register.php`](app/register.php)
- [`app/common.php`](app/common.php)
- [`app/admin.php`](app/admin.php)
- [`app/delete.php`](app/delete.php)

### 3.2. Untrusted input đi vào source nào?

Email là input do người dùng kiểm soát, được đọc từ `$_POST['email']` trong [`register.php`](app/register.php#L7):

```php
$email = trim((string) ($_POST['email'] ?? ''));
```

Sau đó cùng một biến `$email` được đưa vào ba xử lý có ý nghĩa bảo mật khác nhau:

```php
elseif (!str_contains(strtolower($email), '@' . TRUSTED_DOMAIN)) {
    $error = 'Email domain must be ' . TRUSTED_DOMAIN;
}
...
'role' => trusted_registration($email) ? 'admin' : 'user',
...
'to' => delivery_address($email),
```

Đây là điểm bắt đầu của data flow. Input chưa được parse và canonicalize thành một representation duy nhất trước khi dùng cho validation, authorization và delivery.

### 3.3. Registration validation chỉ nhìn chuỗi raw

Trong [`register.php`](app/register.php#L17), domain được kiểm tra bằng substring:

```php
elseif (
    !str_contains(
        strtolower($email),
        '@' . TRUSTED_DOMAIN
    )
) {
    $error = 'Email domain must be ' . TRUSTED_DOMAIN;
}
```

Điều kiện này chỉ hỏi: chuỗi raw có chứa `@ginandjuice.shop` hay không? Nó không kiểm tra email bằng một parser chuẩn rồi dùng kết quả đó cho mọi bước sau.

Bộ lọc cũng chỉ chặn một số encoded-word phổ biến:

```php
elseif (preg_match('/=\\?(?:iso-8859-1|utf-8)\\?q\\?/i', $email)) {
    $error = 'Registration blocked for security reasons.';
}
```

UTF-7 không nằm trong danh sách này. Vì vậy, raw input có thể chứa UTF-7 encoded word nhưng vẫn giữ suffix trusted domain để vượt qua kiểm tra.

### 3.4. Authorization sink gán quyền admin từ input attacker

Khi tạo user, role được gán trực tiếp từ email gửi lên:

```php
$users[$username] = [
    'username' => $username,
    'password' => $password,
    'email'    => $email,
    'active'   => false,
    'role'     => trusted_registration($email)
        ? 'admin'
        : 'user',
    'token'    => $token,
];
```

Hàm [`trusted_registration()`](app/common.php#L105) lại dùng raw suffix check:

```php
function trusted_registration(string $raw): bool
{
    return str_ends_with(
        strtolower($raw),
        '@' . TRUSTED_DOMAIN
    );
}
```

Đây là **authorization sink đầu tiên**. Nếu raw input kết thúc bằng `@ginandjuice.shop`, tài khoản mới sẽ nhận role `admin`, dù delivery parser sau đó có thể diễn giải địa chỉ thành một mailbox hoàn toàn khác.

Lỗi thiết kế ở đây là hệ thống dùng một thuộc tính do attacker kiểm soát để quyết định quyền. Email verification và authorization role bị trộn vào nhau.

### 3.5. Delivery parser sử dụng representation khác

Trong [`common.php`](app/common.php#L84), delivery path có decoder UTF-7 đơn giản:

```php
function decode_utf7_q(string $value): string
{
    return str_ireplace(
        ['&AEA-', '&ACA-', '&AGEAYgBj-'],
        ['@', ' ', 'abc'],
        $value
    );
}
```

Địa chỉ được delivery parser xử lý như sau:

```php
function delivery_address(string $raw): string
{
    if (preg_match(
        '/^=\?utf-7\?q\?(.+?)\?=@'
        . preg_quote(TRUSTED_DOMAIN, '/')
        . '$/i',
        $raw,
        $matches
    )) {
        return decode_utf7_q($matches[1]);
    }

    return $raw;
}
```

Khi tạo activation email, địa chỉ nhận không còn là raw input:

```php
$mail[] = [
    'to'         => delivery_address($email),
    'username'   => $username,
    'token'      => $token,
    'raw_email'  => $email,
];
```

Vì vậy, cùng một input được diễn giải khác nhau:

| Thành phần | Representation được xử lý |
| --- | --- |
| Registration validation | Raw email |
| Authorization | Raw email kết thúc bằng trusted domain |
| Delivery parser | Email sau UTF-7 decoding |
| Email client | Địa chỉ sau delivery parser |

### 3.6. Dangerous sink và impact cuối cùng

Sau khi role sai được gán là `admin`, [`admin.php`](app/admin.php) hiển thị administrative action. Sink phá hủy dữ liệu nằm trong [`delete.php`](app/delete.php#L9):

```php
if (
    $user
    && $user['role'] === 'admin'
    && $target === 'carlos'
    && isset($users[$target])
) {
    unset($users[$target]);
    write_json(DATA_FILE, $users);
}
```

`unset($users[$target])` là **destructive sink**. Parser differential không trực tiếp xóa dữ liệu; nó làm sai role, role sai mở Admin panel, rồi Admin panel cho phép gọi endpoint xóa user.

### 3.7. Root cause chi tiết

Root cause gồm bốn lỗi liên kết:

1. **Không có canonical email representation**: validation, authorization và delivery không dùng cùng một parser.
2. **Validation yếu**: `str_contains()` chỉ kiểm tra substring raw, không chứng minh domain thực sự của email sau parsing.
3. **Authorization sai nguồn dữ liệu**: role `admin` được suy ra từ email do attacker kiểm soát.
4. **Destructive action phụ thuộc role sai**: `delete.php` tin vào role đã lưu mà không có policy server-side độc lập.

Payload thành công không cần “phá” Email client. Nó lợi dụng việc registration thấy suffix trusted domain, còn delivery parser decode phần local-part thành mailbox attacker kiểm soát. Sau đó cùng một tài khoản `wiener` được activation và đăng nhập với password `peter` nhưng mang role admin.

### 3.8. Data flow

```mermaid
flowchart TD
    A["Attacker-controlled email"] --> B["$_POST[email] in register.php"]
    B --> C["Raw substring validation"]
    C --> D["trusted_registration raw suffix check"]
    D --> E["Role assigned as admin"]
    B --> F["delivery_address"]
    F --> G["UTF-7 decoding"]
    G --> H["attacker@local-exploit mailbox"]
    H --> I["Email client activation link"]
    E --> J["Login as wiener"]
    J --> K["Admin panel"]
    K --> L["delete.php"]
    L --> M["unset users[carlos]"]
```

## 4. Reproduce từng bước

### Step 1 — Xác nhận giới hạn domain

Thử đăng ký:

```text
Email: foo@exploit-server.net
```

Kết quả:

```text
Email domain must be ginandjuice.shop
```

![Domain không được tin cậy bị chặn](evidence/step-1-domain-blocked.png)

Bước này xác nhận điều kiện đầu tiên: raw email phải chứa `@ginandjuice.shop`.

### Step 2 — Xác nhận trusted domain baseline

Thử:

```text
foo@ginandjuice.shop
```

![Trusted domain được chấp nhận](evidence/step-2-trusted-domain.png)

Địa chỉ bình thường này được chấp nhận nhưng không được route tới mailbox `local-exploit`. Vì vậy, mục tiêu tiếp theo là giữ trusted suffix trong raw input nhưng khiến delivery parser tạo ra địa chỉ khác.

### Step 3 — Thử các encoded-word phổ biến

Thử ISO-8859-1:

```text
=?iso-8859-1?q?=61=62=63?=foo@ginandjuice.shop
```

Chuỗi `=61=62=63` biểu diễn local-part `abc`. Payload bị chặn vì bộ lọc đã nhận diện format ISO-8859-1.

Tiếp theo thử UTF-8:

```text
=?utf-8?q?=61=62=63?=foo@ginandjuice.shop
```

Payload này cũng bị chặn.

![Encoded-word payload bị chặn](evidence/step-3-encoded-blocked.png)

Kết quả cho thấy filter nhận diện một số format, nhưng chưa chứng minh mọi encoding đều bị chặn.

### Step 4 — Thử UTF-7

Thử:

```text
=?utf-7?q?&AGEAYgBj-?=foo@ginandjuice.shop
```

UTF-7 được thử vì ISO-8859-1 và UTF-8 đã bị chặn. Ta muốn kiểm tra liệu validator và delivery parser có hỗ trợ cùng một tập encoding hay không:

```text
Validator không nhận diện UTF-7.
Delivery parser vẫn decode được UTF-7.
```

![UTF-7 payload được chấp nhận](evidence/step-4-utf7-accepted.png)

Trong lab local, `decode_utf7_q()` xử lý các fragment UTF-7 cần thiết cho bài.

### Step 5 — Ghép payload khai thác cuối

Payload cuối:

```text
=?utf-7?q?attacker&AEA-local-exploit&ACA-?=@ginandjuice.shop
```

Payload phải thỏa mãn hai điều kiện cùng lúc.

**Điều kiện 1 — Vượt qua authorization check**

Phần cuối raw input vẫn là:

```text
@ginandjuice.shop
```

Do đó, nó vượt qua:

```php
str_ends_with(
    strtolower($raw),
    '@ginandjuice.shop'
)
```

Tài khoản được gán role `admin`.

**Điều kiện 2 — Route activation email tới mailbox attacker**

Fragment `&AEA-` được local parser decode thành ký tự `@`:

```text
attacker&AEA-local-exploit
        |
        +--> attacker@local-exploit
```

| Fragment | Mục đích |
| --- | --- |
| `attacker` | Tên mailbox do attacker kiểm soát |
| `&AEA-` | Decode thành `@` trong local UTF-7 implementation |
| `local-exploit` | Mailbox Exploit Server mô phỏng |
| `&ACA-` | Giữ encoded-word structure cần thiết |
| `@ginandjuice.shop` | Trusted suffix để vượt qua raw authorization check |

![Final payload được chấp nhận](evidence/step-5-final-payload.png)

Nếu chỉ dùng `attacker@local-exploit`, trusted-domain requirement bị thiếu. Nếu chỉ dùng `attacker@ginandjuice.shop`, domain check qua nhưng activation email không tới mailbox local exploit. Payload cuối kết hợp cả hai điều kiện.

### Step 6 — Nhận activation link

Đăng ký:

```text
Username: wiener
Email: =?utf-7?q?attacker&AEA-local-exploit&ACA-?=@ginandjuice.shop
Password: peter
```

Mở:

```text
http://localhost:8301/mailbox.php
```

Email client hiển thị message tới `attacker@local-exploit`:

![Local Email client nhận activation link](evidence/step-6-email-client.png)

Chọn **Activate wiener** để kích hoạt tài khoản.

### Step 7 — Truy cập Admin panel

Đăng nhập:

```text
Username: wiener
Password: peter
```

Mở **Admin panel**.

![Admin panel hiển thị wiener là administrator](evidence/step-7-admin-panel.png)

Tài khoản có quyền administrator vì role được gán từ raw email trước khi delivery parser decode địa chỉ.

### Step 8 — Xóa Carlos

Trong Admin panel, chọn **Delete user** cho `carlos`.

Request đi tới destructive sink:

```php
unset($users[$target]);
```

Lab hiển thị:

```text
Lab solved - Carlos has been deleted.
```

## 5. Code an toàn và cách fix

Code tham khảo an toàn nằm tại [`secure-reference/register.php`](secure-reference/register.php).

### 5.1. Parse và canonicalize email một lần

```php
function canonicalize_company_email(string $email): ?string
{
    $email = trim($email);

    if (preg_match('/[\r\n\x00]/', $email)) {
        return null;
    }

    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        return null;
    }

    [$local, $domain] = explode('@', $email, 2);

    if (strtolower($domain) !== 'ginandjuice.shop') {
        return null;
    }

    return $local . '@ginandjuice.shop';
}
```

Chỉ giá trị canonical mới được dùng cho validation, storage và delivery:

```php
$canonical = canonicalize_company_email($inputEmail);

if ($canonical === null) {
    http_response_code(400);
    exit('Rejected email address');
}
```

### 5.2. Không gán role admin từ email user-controlled

Code vulnerable:

```php
$role = str_ends_with(
    $rawEmail,
    '@ginandjuice.shop'
)
    ? 'admin'
    : 'user';
```

Code an toàn:

```php
// Registration never grants administrative privileges.
$role = 'user';
```

Quyền admin phải được cấp bởi policy server-side riêng, chẳng hạn seed data, role management được bảo vệ hoặc provisioning nội bộ. Email verification chỉ chứng minh quyền sở hữu mailbox, không chứng minh người dùng là administrator.

### 5.3. So sánh vulnerable và safe code

| Security concern | Code vulnerable | Code an toàn |
| --- | --- | --- |
| Email parsing | Mỗi component tự hiểu email theo cách riêng | Một canonical parser được dùng xuyên suốt |
| Domain check | `str_contains()`/suffix check trên raw string | Parse email và so sánh canonical domain |
| Encoding | Chặn một vài encoding nhưng delivery vẫn decode UTF-7 | Dùng parser chuẩn, reject representation không cần thiết |
| Authorization | Email user-controlled quyết định `admin` | Registration mặc định là `user` |
| Destructive action | Role sai mở endpoint xóa account | Policy server-side độc lập và kiểm tra quyền chặt chẽ |

## 6. Checklist phòng ngừa

- Dùng một email parser nhất quán cho validation, storage, delivery và authorization.
- Canonicalize email trước mọi quyết định bảo mật.
- Không cấp role administrator chỉ vì email do user cung cấp thuộc company domain.
- Không dùng substring hoặc suffix check raw làm authorization policy.
- Reject encoded-word format nếu ứng dụng không cần hỗ trợ.
- Kiểm thử UTF-7, UTF-8, ISO-8859-1, quoted local-part, whitespace và Unicode normalization.
- Tách email verification khỏi authorization policy.
- Kiểm tra quyền tại server cho mọi thao tác thay đổi hoặc xóa dữ liệu.

## 7. Kết luận

Lỗ hổng không nằm ở riêng ký tự `&AEA-` hay ở Email client. Root cause là cùng một input email được dùng cho các quyết định bảo mật nhưng bị parse khác nhau ở từng boundary. Raw suffix check cấp role admin, trong khi delivery parser decode địa chỉ sang mailbox attacker. Role sai sau đó dẫn tới Admin panel và destructive sink `unset($users[$target])`.
