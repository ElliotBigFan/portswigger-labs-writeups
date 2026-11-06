# Exploiting NoSQL injection to extract data

## 1. Origin and objective

Lab này mô phỏng [bài PortSwigger NoSQL data extraction](https://portswigger.net/web-security/nosql-injection/lab-nosql-injection-extract-data). Username được đưa vào predicate MongoDB kiểu JavaScript. Response cho biết document có match hay không, từ đó suy ra password administrator bằng các điều kiện boolean.

Bản local chỉ mô phỏng predicate cần cho bài; không chạy MongoDB và không thực thi JavaScript tùy ý.

## 2. Build and access the lab

Chạy trong thư mục lab:

```powershell
docker compose up --build -d
```

Mở http://localhost:8601. Dừng bằng docker compose down tại cùng thư mục. Credential seed là wiener:peter; password administrator là security.

## 3. Source code analysis and root cause

Trong [app/app.py](app/app.py), query parameter được đọc tại `lookup()` rồi truyền tới `lookup_match()`. Chú thích tiếng Việt trong code đánh dấu source không tin cậy và sink đánh giá predicate của mô phỏng local. Lab là simulator Python có giới hạn, không chạy MongoDB thật; nó mô phỏng việc dựng `$where` dễ lỗi cùng boolean oracle.

```python
async def lookup(request: web.Request) -> web.Response:
    raw = request.query.get("user", "")  # Source: attacker kiểm soát query parameter user.
    for user in USERS.values():
        if lookup_match(raw, user):  # Input được chuyển đến logic đánh giá predicate.
            return page(
                f"<section class='card'><h2>User: {esc(user['username'])}</h2>"
                "<p>Role: registered user</p></section>"
            )  # Response tiết lộ document có match hay không.
    return page("Could not find user")

def lookup_match(raw: str, user: dict) -> bool:
    name = user["username"]
    prefix = name + "' && "  # Mô phỏng chuỗi input được nối vào predicate $where.
    if not raw.startswith(prefix):
        return raw == name
    condition = raw[len(prefix):].split(" || 'a'=='b", 1)[0]
    return expression_matches(condition, user)  # Sink mô phỏng đánh giá điều kiện trên document.
```

Tại `lookup()`, parameter `user` do attacker kiểm soát được truyền vào `lookup_match()`. Hàm này nhận phần điều kiện trong input rồi chuyển tới `expression_matches(condition, user)` để kiểm tra trên document, mô phỏng việc input bị diễn giải thành cú pháp `$where` thay vì chỉ là username.

Nếu điều kiện về password đúng, endpoint trả `User: administrator`; nếu sai, trả `Could not find user`. Khác biệt này tạo boolean oracle để dò độ dài và từng ký tự password, sau đó dùng password tại `/login`. Root cause là input có thể điều khiển predicate đọc dữ liệu bí mật, còn response tiết lộ kết quả đánh giá. Bản local chỉ mô phỏng các probe hỗ trợ, không thực thi JavaScript hay truy vấn MongoDB thật.

```mermaid
flowchart LR
    A["Query parameter user"] --> B["Dựng $where predicate"]
    B --> C["Đánh giá predicate"]
    C --> D{"Điều kiện password đúng?"}
    D -->|Có| E["Trả record administrator"]
    D -->|Không| F["Response không match"]
    E --> G["Suy ra password"]
    F --> G
    G --> H["Đăng nhập administrator"]
```

## 4. Reproduce the lab step by step

### Step 1 — Record the baseline response

Mở /user/lookup?user=wiener hoặc gửi qua Burp. Response nhận diện user nhưng không hiển thị password. Có thể đăng nhập wiener:peter trước để làm giống workflow gốc. Khi đặt payload trong URL, URL-encode khoảng trắng và dấu cộng (ví dụ space thành %20, + thành %2B), hoặc sửa parameter đã decode trong Burp để Burp tự encode.

### Step 2 — Check whether input changes predicate syntax

Thử riêng wiener' khiến simulator báo syntax error do quote chưa cân bằng. Sau đó gửi giá trị nguyên văn wiener'+'. Việc biểu thức nối chuỗi được chấp nhận cho thấy input tác động đến expression syntax chứ không chỉ được so sánh như username.

### Step 3 — Test a boolean condition against the administrator

Dùng giá trị sau cho parameter user:

```text
administrator' && this.password.length < 9 || 'a'=='b
```

Điều kiện hỏi password administrator có ngắn hơn chín ký tự không. Phép so sánh false cuối tránh phần đuôi vô tình luôn đúng. Nếu response có User: administrator thì điều kiện đúng. Thay ngưỡng để tìm độ dài.

### Step 4 — Infer the password characters

Thử ký tự đầu:

```text
administrator' && this.password[0] == 's' || 'a'=='b
```

Index bắt đầu từ 0. Thay vị trí và ký tự dự đoán, dùng khác biệt response làm oracle. Password seed local là security.

### Step 5 — Complete the objective

Gửi username administrator và password khôi phục được đến /login. Đăng nhập thành công sẽ đánh dấu solved.

## 5. Secure fix

Không dựng $where từ request. Parse username thành string và dùng equality query:

```javascript
const username = usernameSchema.parse(req.query.user);
const user = await db.collection("users").findOne({ username });
```

Từ chối giá trị không phải string và tránh predicate JavaScript phía server. Response lỗi chung chỉ giảm oracle, không thay thế query an toàn.

## 6. Conclusion

Query parameter đi vào predicate có thể thực thi, còn response match/no-match trở thành oracle lấy password. Hãy coi username là dữ liệu query, không phải code.
