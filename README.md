# NguyenMMO Shop

Nền tảng thương mại điện tử tài khoản số và bộ công cụ tự động hóa viết bằng **Flask**, **SQLAlchemy** và **PostgreSQL (Neon / `pg8000`)**, hỗ trợ giao hàng nguyên tử, kiểm tra live tài khoản OAuth2 trước khi xuất đơn, đặt trước (Pre-order), đối soát nạp tiền tự động, Reseller REST API, Telegram Bot webhook và chuyển mạch dự phòng qua Cloudflare Worker.

![NguyenMMO Shop — Giao diện trang chủ](docs/assets/ui-preview.png)

## Điểm nổi bật kỹ thuật

- **Giao dịch nguyên tử & Kiểm tra live tự động**: Khấu trừ ví, khóa tồn kho, kiểm tra live tài khoản (Hotmail/Outlook OAuth2 Graph API, Facebook) và lưu snapshot bàn giao trong một transaction nhất quán; hỗ trợ chống cộng trùng nạp tiền bằng partial unique index.
- **Tối ưu độ trễ thực đo**: Kết hợp snapshot cache storefront (TTL 15 giây, hủy tức thì khi có ghi), cache `convert_paramstyle` cho driver `pg8000` (`app/utils/pg8000_speedups.py`) và access log bất đồng bộ; đạt p95 `8–25 ms` trên các route web tuần tự và `7–18 ms` trên Telegram inline webhook (xem [docs/PERFORMANCE.md](docs/PERFORMANCE.md)).
- **Reseller REST API & Telegram Bot cùng tiến trình**: API xác thực `Bearer` key (tài liệu tích hợp tại `/api-docs`), kết hợp Telegram Bot webhook inline trả lời trực tiếp qua HTTP response và sinh mã VietQR nạp tiền.
- **Bảo mật nhiều lớp**: Chống SSRF (`utils/url_safety.py`), giới hạn tốc độ LRU fixed-window (`utils/rate_limit.py`), CSRF protection, che giấu lỗi nội bộ trên API công khai, nhật ký kiểm toán (`utils/audit.py`) và xác thực origin secret cho kiến trúc failover.
- **Bộ kiểm thử hồi quy quy mô lớn**: 67 file kiểm thử trong `tests/` (Python `pytest`/`unittest` chạy độc lập trên SQLite tạm và kiểm thử Node.js cho Cloudflare Worker).

## Kiến trúc tổng quan

```mermaid
flowchart LR
    U["Người dùng / Reseller / Telegram"] --> CF["Cloudflare Edge & Failover Worker"]
    CF --> APP["Flask Application (12 Blueprints + REST API + Telegram Webhook)"]
    APP --> SEC["Rate Limiter / SSRF Guard / Audit Log"]
    APP --> SVC["OAuth2 Live Checker & Automation Services"]
    APP --> DB["PostgreSQL (Neon / pg8000) hoặc SQLite Dev"]
```

Chi tiết phân tầng module, luồng giao dịch và thiết kế bảo mật nằm tại [docs/architecture.md](docs/architecture.md).

## Cấu trúc thư mục

```text
NguyenMMO_Shop/
├── app.py                     # Application factory create_app(), auto-migrate nhẹ & scheduler nền
├── wsgi.py                    # WSGI entrypoint cho Gunicorn / Render
├── gunicorn.conf.py           # Cấu hình Gunicorn (gthread workers)
├── models.py                  # Mô hình dữ liệu SQLAlchemy (User, Product, AccountItem, Order, Wallet...)
├── forms.py                   # Biểu mẫu & kiểm tra hợp lệ WTForms
├── appcmt.py                  # Engine bình luận Facebook đa luồng
├── check_email.py             # Tiện ích kiểm tra trạng thái email
├── read_email.py              # Đọc hộp thư & trích xuất mã OTP qua Microsoft OAuth2
├── getauth_lib.py             # Thư viện hỗ trợ phiên xác thực cho bộ công cụ
├── migrate_to_neon.py         # Di trú dữ liệu SQLite -> Neon PostgreSQL có đối chiếu SHA-256
├── setup_local.py             # Khởi tạo môi trường phát triển cục bộ
├── locustfile.py              # Kịch bản kiểm thử tải Locust
├── render.yaml                # Render Blueprint cấu hình deploy (region Singapore)
├── requirements.txt           # Danh sách phụ thuộc Python
├── api/                       # Reseller REST API & xác thực API Key
├── app/utils/                 # Kết nối PostgreSQL (pg8000 + SSL), pg8000_speedups, chuẩn hóa UTC+7
├── routes/                    # 12 Flask Blueprints (main, auth, products, orders, wallet, tools, admin...)
├── services/                  # Xử lý kiểm tra live OAuth2 theo luồng & check bình luận
├── telegram_bot/              # Bot webhook, tạo VietQR, cache và đồng bộ tài khoản Telegram
├── utils/                     # Rate limiting, chống SSRF, IP helper, failover auth, audit log
├── templates/                 # 61 template Jinja2 (Dark/Light theme, Bootstrap 5.3)
├── templates_cmt/             # Giao diện chuyên biệt cho module bình luận
├── static/                    # CSS, JavaScript và tài nguyên giao diện
├── translations/              # Bản dịch đa ngôn ngữ VI/EN (Flask-Babel)
├── scripts/                   # Công cụ vận hành (đồng bộ vùng DB, sao lưu, biên dịch i18n, benchmark)
├── tools/                     # Bộ đo hiệu năng perf_bench.py & script quản trị
├── cloudflare/                # Cloudflare Worker failover (worker.mjs, wrangler.jsonc, config.example.yml)
├── checkv1/                   # Dịch vụ phụ kiểm tra comment độc lập (cấu hình qua biến môi trường)
├── docs/                      # Kiến trúc, hướng dẫn Neon/Render, thiết kế UI và dữ liệu benchmark
└── tests/                     # 67 file kiểm thử tự động (chức năng, bảo mật E2E, failover, hiệu năng)
```

## Công nghệ sử dụng

| Thành phần | Công nghệ |
| --- | --- |
| Backend Web & API | Python 3.12, Flask 3, Flask-Login, Flask-WTF, Flask-Babel |
| Cơ sở dữ liệu & ORM | SQLAlchemy 2, PostgreSQL (Neon), driver thuần Python `pg8000`, SQLite (dev/test) |
| WSGI & Triển khai | Gunicorn (`gthread`), Waitress (Windows), Render (Singapore), Cloudflare Worker |
| Giao diện | Jinja2, Bootstrap 5.3, Bootstrap Icons, CSS biến chủ đề Dark/Light |
| Kiểm thử & Đo tải | `pytest`, `unittest`, Node.js test runner (`test_failover_worker.mjs`), Locust |

## Cài đặt và chạy cục bộ

### 1. Tạo môi trường ảo và cài đặt phụ thuộc

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Linux / macOS:
source .venv/bin/activate

pip install -r requirements.txt
```

### 2. Cấu hình biến môi trường

Sao chép mẫu cấu hình từ [.env.example](.env.example) thành `.env` và điền thông tin phù hợp:

```bash
cp .env.example .env
```

Các biến môi trường quan trọng:

- `SECRET_KEY`: Chuỗi bí mật ký session/CSRF (bắt buộc thiết lập khóa mạnh khi chạy production).
- `DATABASE_URL`: Chuỗi kết nối PostgreSQL (`postgresql://...`). Để trống khi phát triển cục bộ để dùng SQLite (`instance/shop.db`).
- `RUN_BACKGROUND_JOBS`: Đặt `1` trên duy nhất một instance phụ trách đối soát nạp tiền và xử lý đơn đặt trước; các instance còn lại đặt `0`.
- `TELEGRAM_BOT_TOKEN`, `TELEGRAM_MODE`, `TELEGRAM_WEBHOOK_BASE`, `TELEGRAM_WEBHOOK_SECRET`: Cấu hình Telegram Bot (webhook hoặc polling).
- `FAILOVER_ENABLED`, `FAILOVER_ORIGIN_SECRET`: Bật chế độ kiểm tra header từ Cloudflare Worker khi chạy dự phòng hai origin.

### 3. Khởi chạy ứng dụng

```bash
# Phát triển cục bộ
python app.py

# Production (Linux / Render)
gunicorn -c gunicorn.conf.py wsgi:app
```

Ứng dụng mặc định lắng nghe tại `http://127.0.0.1:5000`.

## Kiểm thử tự động

Bộ kiểm thử tự động sử dụng cơ sở dữ liệu SQLite tạm thời, cô lập hoàn toàn khỏi dữ liệu thật:

```bash
# Chạy toàn bộ test suite Python
python -m pytest -q

# Chạy riêng kiểm thử bảo mật & failover
python -m pytest tests/test_rate_limiter.py tests/test_ssrf.py tests/test_failover.py -q

# Kiểm thử Cloudflare Worker failover (yêu cầu Node.js)
node tests/test_failover_worker.mjs
```

## Triển khai & Tài liệu mở rộng

- [docs/architecture.md](docs/architecture.md) — Kiến trúc phân tầng, luồng giao dịch và thiết kế bảo mật.
- [docs/NEON_SETUP.md](docs/NEON_SETUP.md) — Thiết lập Neon PostgreSQL và quy trình chuyển dữ liệu từ SQLite.
- [docs/RENDER_SETUP.md](docs/RENDER_SETUP.md) — Triển khai trên Render Singapore (`aws-ap-southeast-1`) và đồng bộ liên vùng qua `scripts/sync_postgres_region.py`.
- [cloudflare/FAILOVER.md](cloudflare/FAILOVER.md) — Quy trình vận hành chuyển mạch chủ động/dự phòng bằng Cloudflare Worker.
- [docs/PERFORMANCE.md](docs/PERFORMANCE.md) — Phương pháp tái lập benchmark và kết quả đo độ trễ p50/p95/p99.
- [docs/design.md](docs/design.md) — Quy ước thiết kế giao diện Dark/Light và component storefront.
