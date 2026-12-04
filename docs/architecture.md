# Kiến trúc hệ thống — NguyenMMO Shop

Tài liệu mô tả cấu trúc phân tầng, luồng xử lý giao dịch, cơ chế bảo mật và hạ tầng vận hành của **NguyenMMO Shop**.

## 1. Sơ đồ kiến trúc tổng quan

```mermaid
flowchart TD
    Client["Trình duyệt / Reseller API / Telegram User"]
    CF["Cloudflare Edge & Failover Worker (cloudflare/worker.mjs)"]
    Web["Flask App & 12 Blueprints (app.py, routes/)"]
    API["Reseller REST API (api/__init__.py)"]
    TG["Telegram Bot Webhook & QR (telegram_bot/)"]
    Svc["Domain Services (services/)"]
    Sec["Security & Rate Limiting (utils/)"]
    DB["PostgreSQL Neon / SQLite (models.py, app/utils/database.py)"]
    Ext["External APIs (Graph OAuth2, Bank Webhook, Facebook)"]

    Client --> CF
    CF --> Web
    CF --> API
    CF --> TG
    Web --> Sec
    API --> Sec
    Web --> Svc
    API --> Svc
    TG --> Svc
    Web --> DB
    API --> DB
    TG --> DB
    Svc --> Ext
```

## 2. Phân tầng mã nguồn

| Tầng | Đường dẫn | Trách nhiệm |
| --- | --- | --- |
| Khởi tạo & WSGI | `app.py`, `wsgi.py`, `gunicorn.conf.py` | Application factory `create_app()`, cấu hình extension, auto-migration nhẹ, scheduler nền (đối soát nạp tiền, giao đơn đặt trước) và cấu hình Gunicorn (`gthread`). |
| Dữ liệu & ORM | `models.py`, `app/utils/database.py`, `app/utils/pg8000_speedups.py`, `app/utils/datetime_utils.py` | Định nghĩa 25+ bảng SQLAlchemy (`User`, `Category`, `Product`, `AccountItem`, `Order`, `OrderItem`, `PrivateAccountDelivery`, `WalletTransaction`, `UserToolVip`, `Setting`, `AuditLog`...), chuẩn hóa DSN sang `postgresql+pg8000` kèm SSL context và cache bước `convert_paramstyle`. |
| Web Blueprints | `routes/` (12 module) | Tách biệt rõ `main.py` (storefront + in-memory snapshot cache TTL 15s), `auth.py`, `account.py`, `products.py`, `orders.py`, `wallet.py`, `discounts.py`, `tools.py`, `admin.py`, `api_docs.py`, `facebook_api.py`, `weather_api.py`. |
| Reseller REST API | `api/__init__.py` | Cung cấp endpoint xác thực Bearer API Key cho mua hàng, kiểm tra tồn kho, đặt trước, đọc OTP email OAuth2 và tra cứu số dư. |
| Domain Services | `services/`, `appcmt.py`, `check_email.py`, `read_email.py`, `getauth_lib.py` | Xử lý kiểm tra live tài khoản OAuth2 theo luồng (`email_check_stream.py`, `email_inventory_checks.py`), kiểm tra bình luận Facebook (`facebook_comment_checker.py`) và bình luận đa luồng (`appcmt.py`). |
| Telegram Bot | `telegram_bot/` (8 module) | Tích hợp webhook inline trong cùng tiến trình Flask (`/telegram/webhook/<secret>`), tạo mã VietQR nạp tiền (`qr.py`), cache phiên (`cache.py`) và ánh xạ người dùng web–Telegram (`models.py`, `services.py`). |
| Bảo mật & Hạ tầng ứng dụng | `utils/` (9 module) | Rate limiting cửa sổ cố định (`rate_limit.py`), kiểm tra URL chống SSRF (`url_safety.py`), xử lý proxy/IP tin cậy (`ip_helper.py`), đánh giá chất lượng IP (`ip_quality.py`), xác thực header failover (`failover.py`), nhật ký kiểm toán (`audit.py`) và giới hạn đơn hàng (`order_limits.py`). |
| Giao diện & Đa ngôn ngữ | `templates/`, `templates_cmt/`, `static/`, `translations/` | Giao diện Jinja2 + Bootstrap 5.3 (Dark/Light theme, hỗ trợ tiếng Việt và tiếng Anh qua Flask-Babel `.po`/`.mo`). |
| Tiện ích vận hành & Benchmark | `scripts/`, `tools/`, `migrate_to_neon.py`, `locustfile.py` | Chuyển dữ liệu SQLite → Neon, đồng bộ liên vùng PostgreSQL, sao lưu cục bộ, biên dịch i18n và đo tải p50/p95/p99 (`tools/perf_bench.py`, `locustfile.py`). |
| Dịch vụ phụ & Failover | `cloudflare/`, `checkv1/` | Cloudflare Worker chuyển mạch chủ động/dự phòng giữa origin chính và Render, kèm dịch vụ phụ `checkv1/` (tách biệt hoàn toàn bằng biến môi trường `CHECKV1_*`). |

## 3. Luồng nghiệp vụ cốt lõi

### 3.1 Mua hàng nguyên tử & Giao tài khoản
1. Kiểm tra tồn kho thực tế trực tiếp trên database trong transaction (không dựa vào cache hiển thị storefront).
2. Áp dụng chiết khấu theo số lượng (`ProductQuantityDiscount`), mã giảm giá (`DiscountCode`) hoặc bảng giá riêng theo user (`UserProductPrice`).
3. Nếu danh mục bật kiểm tra live (OAuth2 / Facebook), hệ thống xác thực từng item trước khi bàn giao; item lỗi được đánh dấu `die` và bù item `live` hợp lệ.
4. Trừ số dư ví (`User.balance`), đánh dấu `AccountItem.is_sold = True`, ghi bản chụp bàn giao (`PrivateAccountDelivery`) và phát sinh `AuditLog` trong cùng một transaction.

### 3.2 Nạp tiền tự động & Đặt trước (Pre-order)
- Tác vụ nền (chỉ kích hoạt ở instance đặt `RUN_BACKGROUND_JOBS=1`) đối chiếu giao dịch ngân hàng với `WalletTransaction` qua ràng buộc duy nhất `uq_wallet_tx_credited_ref` để chống cộng trùng (idempotent).
- Khi quản trị viên nạp thêm kho hàng, scheduler tự động khớp đơn đặt trước theo thứ tự thời gian và thông báo qua Telegram Bot.

### 3.3 Cơ chế bộ nhớ đệm & Tối ưu độ trễ
- Storefront công khai (`routes/main.py`) sử dụng in-memory snapshot cache với TTL 15 giây kết hợp background refresh có khóa tuần tự; mọi thao tác ghi kho/giá hủy cache ngay lập tức.
- Driver `pg8000` được gắn bộ đệm `convert_paramstyle` (`app/utils/pg8000_speedups.py`) nhằm loại bỏ chi phí phân tích cú pháp SQL lặp lại trên mỗi truy vấn.
- Ghi access log bất đồng bộ qua hàng đợi giới hạn 10.000 dòng để không chặn luồng phục vụ HTTP.

## 4. Thiết kế bảo mật

- **Chống SSRF**: `utils/url_safety.py` chặn loopback, RFC1918, CGNAT (`100.64.0.0/10`), link-local và dải IP nội bộ trước khi thực hiện request ra ngoài.
- **Rate limiting**: `utils/rate_limit.py` áp dụng `FixedWindowLimiter` có giới hạn LRU bộ nhớ cho đăng nhập, API và các tool tiêu tốn tài nguyên.
- **Xác thực API**: Chỉ chấp nhận API key qua header `Authorization: Bearer <token>`, từ chối và không phản hồi lại token truyền qua query string.
- **Cô lập Origin Failover**: Khi `FAILOVER_ENABLED=1`, chỉ chấp nhận lưu lượng đi qua Cloudflare Worker kèm header bí mật `FAILOVER_ORIGIN_SECRET` (`utils/failover.py`).
- **Tách biệt bí mật**: Toàn bộ khóa kết nối DB, `SECRET_KEY`, token Telegram/Facebook và cấu hình `checkv1` đều nạp qua biến môi trường (`.env.example`).

## 5. Tài liệu vận hành liên quan

- [Triển khai Render Singapore & Cloudflare Cache](RENDER_SETUP.md)
- [Thiết lập & Migrate Neon PostgreSQL](NEON_SETUP.md)
- [Cấu hình Cloudflare Worker Failover](../cloudflare/FAILOVER.md)
- [Báo cáo đo hiệu năng & Tái lập benchmark](PERFORMANCE.md)
- [Đặc tả giao diện UI](design.md)
