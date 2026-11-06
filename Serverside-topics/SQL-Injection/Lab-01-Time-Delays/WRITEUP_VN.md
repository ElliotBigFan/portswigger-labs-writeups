# Blind SQL injection with time delays and information retrieval

## 1. Origin and objective

Lab white-box này dựa trên [bài gốc của PortSwigger](https://portswigger.net/web-security/sql-injection/blind/lab-time-delays-info-retrieval). Shop đưa cookie `TrackingId` vào query analytics. Kết quả query và lỗi không xuất hiện trong response, nhưng delay có điều kiện vẫn làm thay đổi thời gian phản hồi. Mục tiêu là tìm password của `administrator` rồi đăng nhập bằng tài khoản đó.

Lab local dùng adapter mô phỏng những biểu thức PostgreSQL cần cho bài, không chạy PostgreSQL thật. Delay được rút còn **hai giây**. Khi phân tích source, cần gọi đúng sink của bản này là `truth_from_condition(query)`.

## 2. Build and access the lab

Mở terminal ngay trong thư mục lab này: 

```powershell
docker compose up --build -d
docker compose ps
```

Truy cập `http://localhost:8501`. Khi hoàn tất, chạy `docker compose down` từ cùng thư mục lab.

## 3. Source code analysis and root cause

Đoạn xử lý trong `visit()` của [app/app.py](app/app.py):

```python
tracking = unquote_plus(
    request.cookies.get("TrackingId", "demo")  # Source: cookie do client kiểm soát.
)
query = f"SELECT tracking_id FROM analytics WHERE tracking_id = '{tracking}'"  # Ghép input vào cú pháp SQL.
if MODE == "time" and "pg_sleep" in tracking:
    if truth_from_condition(query):  # Sink mô phỏng đánh giá điều kiện trên secret.
        await asyncio.sleep(2)  # Delay chỉ xuất hiện khi điều kiện đúng.
```

Tại `visit()`, cookie `TrackingId` được decode rồi ghép trực tiếp vào SQL bằng f-string. Input đáng ra chỉ là giá trị analytics lại có thể thay đổi cú pháp query. Bản local không chạy PostgreSQL: `truth_from_condition(query)` nhận diện các probe về độ dài hoặc ký tự password và mô phỏng kết quả điều kiện.

Nếu điều kiện đúng, `await asyncio.sleep(2)` trì hoãn response; nếu sai, trang trả về ngay với cùng nội dung. Timing oracle này cho phép suy ra password rồi dùng tại `/login`. Root cause được mô phỏng là nối input không tin cậy vào SQL; việc ẩn kết quả query không loại bỏ kênh rò qua thời gian.

```mermaid
flowchart TD
    A["TrackingId do attacker kiểm soát"] --> B["unquote_plus"]
    B --> C["SQL f-string trong visit"]
    C --> D["truth_from_condition(query)"]
    D -->|Đúng| E["Delay hai giây"]
    D -->|Sai| F["Response ngay"]
    E --> G["Suy ra ký tự password"]
    F --> G
    G --> H["Đăng nhập administrator"]
```

## 4. Reproduce the lab step by step

### Step 1 — Measure the baseline

Mở trang chủ hoặc một sản phẩm. Trong Burp Repeater, gửi request có `Cookie: TrackingId=demo` vài lần để biết thời gian thông thường trước khi thử delay.

### Step 2 — Compare true and false conditions

Đổi cookie thành:

```http
TrackingId=x'%3BSELECT+CASE+WHEN+(1=1)+THEN+pg_sleep(2)+ELSE+pg_sleep(0)+END--
```

`%3B` encode semicolon; `CASE WHEN` chọn nhánh; `pg_sleep(2)` làm nhánh đúng đo được; `--` vô hiệu phần SQL phía sau. Request này mất khoảng hai giây. Đổi `1=1` thành `1=2` thì response gần như ngay lập tức. Cặp phép thử giúp loại trừ khả năng trang vốn chậm.

### Step 3 — Confirm the user and password length

Đưa `username='administrator'` vào `CASE WHEN`. Sau đó thử:

```http
TrackingId=x'%3BSELECT+CASE+WHEN+(username='administrator'+AND+LENGTH(password)>10)+THEN+pg_sleep(2)+ELSE+pg_sleep(0)+END+FROM+users--
```

Đổi ngưỡng để tìm độ dài chính xác. Password local dài 20 ký tự. Điều kiện `>N` đúng khi `N` nhỏ hơn độ dài và sai khi `N` bằng hoặc lớn hơn độ dài.

### Step 4 — Extract the password one character at a time

```http
TrackingId=x'%3BSELECT+CASE+WHEN+(username='administrator'+AND+SUBSTRING(password,1,1)='c')+THEN+pg_sleep(2)+ELSE+pg_sleep(0)+END+FROM+users--
```

`SUBSTRING(...,1,1)` chọn ký tự đầu bằng index bắt đầu từ 1. Đổi vị trí và ký tự dự đoán. Trong Burp Intruder, dùng danh sách chữ thường và số, so thời gian nhận response, giới hạn request đồng thời để giảm nhiễu. Password seed trong bản local là `c0ffee1234567890abcd`.

### Step 5 — Complete the objective

Đăng nhập `administrator` bằng password vừa suy ra. `login()` mới đánh dấu solved; các timing probe chỉ giúp tìm credential.

## 5. Secure implementation and fix

Điểm khác biệt nằm tại database boundary:

```python
# Dễ lỗi: cookie thay đổi cấu trúc SQL.
query = f"SELECT tracking_id FROM analytics WHERE tracking_id = '{tracking}'"
db.execute(query)

# An toàn: cookie luôn là value.
db.execute(
    "SELECT tracking_id FROM analytics WHERE tracking_id = %s",
    (tracking,),
)
```

Parameterized query giữ `tracking` là value nên quote, semicolon và comment không thể tạo biểu thức SQL. Database account dành cho analytics cũng không nên có quyền đọc bảng `users`. Đó là defense in depth bên cạnh parameterization.

## 6. Conclusion

Response body bình thường không chứng minh query an toàn. Cookie không tin cậy đi tới query có thể thực thi; vì query chạy đồng bộ, conditional delay trở thành kênh để trích xuất password administrator.
