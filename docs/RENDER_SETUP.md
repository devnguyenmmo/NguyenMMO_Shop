# Triển khai & Chuyển vùng Singapore (< 100ms) trên Render

Triển khai từ nhánh `main` của GitHub (`https://github.com/devnguyenmmo/NguyenMMO_Shop`).

## 1. Cấu hình Render Web Service chuẩn tốc độ cao (Singapore)

> **Lưu ý quan trọng:** Render không cho đổi Region trên service cũ (`Virginia / US-East` mất ~250ms khứ hồi xuyên Thái Bình Dương về Việt Nam). Để đạt phản hồi **`< 100ms`**, cần tạo Web Service ở **Singapore** đi kèm database Neon **Singapore** đã được đồng bộ sẵn. Không bao giờ trỏ Render Virginia sang DB Singapore (hoặc ngược lại) vì mỗi truy vấn SQL sẽ bị cộng thêm ~200ms chéo châu lục.

| Trường | Giá trị khuyến nghị |
| --- | --- |
| Name | `nguyenmmo-shop-sg` |
| Language | Python 3 |
| Branch | `main` |
| Region | **Singapore (Southeast Asia)** — khớp với Neon `aws-ap-southeast-1` |
| Root Directory | Để trống |
| Build Command | `pip install -r requirements.txt` |
| Start Command | `gunicorn -c gunicorn.conf.py wsgi:app` |

`.python-version` giữ Python 3.12 cho các dependency hiện tại.

## 2. Environment Variables trên Render Singapore

- `DATABASE_URL`: lấy giá trị `SG_DATABASE_URL` (kết nối `-pooler` của project Neon Singapore) từ cấu hình cục bộ `.env.singapore`. **Tuyệt đối không đưa mật khẩu lên GitHub.**
- `SECRET_KEY`: dùng nút Generate của Render (hoặc copy từ service cũ nếu muốn giữ nguyên phiên đăng nhập hiện tại).
- `PREFERRED_URL_SCHEME`: `https`.

## 3. Đồng bộ dữ liệu lần cuối trước khi chuyển tên miền `nguyenmmo.store`

Database Neon Singapore (`ep-<endpoint>.ap-southeast-1.aws.neon.tech`) hỗ trợ khởi tạo toàn bộ bảng, sao chép dữ liệu và kiểm tra toàn vẹn SHA-256. Nếu giữa thời điểm chuẩn bị và cắt DNS có phát sinh đơn hàng/nạp tiền mới trên cụm cũ, chạy lệnh sau tại thư mục gốc dự án để đồng bộ lại toàn bộ dữ liệu sang Singapore (chỉ đọc ở nguồn, ghi atomic ở đích):

```powershell
python scripts/sync_postgres_region.py --resync
```

Kiểm tra đối chiếu bất cứ lúc nào (không ghi DB):

```powershell
python scripts/sync_postgres_region.py --check
```

Sau khi service `nguyenmmo-shop-sg` lên xanh:
1. Gỡ custom domain `nguyenmmo.store` khỏi service US-East cũ và gắn vào `nguyenmmo-shop-sg` (cập nhật CNAME trên Cloudflare sang `<service-moi>.onrender.com` nếu Render yêu cầu).
2. Nếu muốn chạy/quản trị local trực tiếp vào DB Singapore, thay giá trị `DATABASE_URL` trong `.env` bằng `SG_DATABASE_URL` trong `.env.singapore`.

## 4. (Tùy chọn) Cloudflare Edge Cache Rule cho khách chưa đăng nhập (~20–40ms)

Trong Cloudflare Dashboard của `nguyenmmo.store` -> **Caching -> Cache Rules -> Create rule**:
- **When incoming requests match**:
  - `(http.request.method eq "GET")`
  - `and (http.request.uri.path in {"/" "/policy" "/api-docs/"})`
  - `and (not http.cookie contains "session=")`
  - `and (not http.cookie contains "remember_token=")`
- **Then**:
  - Cache eligibility: **Eligible for cache**
  - Edge TTL: **Override origin -> 10 seconds**

Quy tắc này chỉ cache cho khách vãng lai chưa có cookie đăng nhập trong 10 giây tại PoP Cloudflare Việt Nam (~20–40ms TTFB), tuyệt đối không ảnh hưởng số dư ví hay phiên đăng nhập của người dùng.

## 5. Giới hạn gói Free của Render

- Gói Free ngủ sau 15 phút không có truy cập; tác vụ đối soát nạp tiền nền cũng dừng khi ngủ (gói Starter $7/tháng tại Singapore sẽ luôn thức 24/7).
- File upload mới trên ổ đĩa container Render không lưu bền qua các lần deploy; dữ liệu chính nằm hoàn toàn trên Neon PostgreSQL.
