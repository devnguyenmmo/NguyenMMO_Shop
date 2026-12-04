# Hiệu năng web + Telegram bot — mục tiêu < 50 ms

Cập nhật: 2026-11-19. Dữ liệu thô: `docs/perf/*.json`, `docs/perf/locust_*.csv`.

## 1. Kết luận ngắn

| Hạng mục | Điều kiện tải | Kết quả p95 (sau) | < 50 ms? |
|---|---|---|---|
| Web, mọi trang đo (/, /products/2, /policy, /auth/login, /api-docs/) | tuần tự (c=1) | 8–25 ms | ĐẠT |
| Web, tải người dùng thật (Locust 20 user, nghỉ 1–3 s, ≈10 req/s) | tổng hợp | 44 ms (p99 61) | ĐẠT tổng hợp; **/products/<id> 55 ms: KHÔNG ĐẠT** |
| Web, stress đóng vòng c=5 (không nghỉ) | / và /products/2 | 57 / 90 ms | **KHÔNG ĐẠT** (giới hạn GIL 1 tiến trình) |
| Telegram webhook (xử lý phía server, trả lời inline) | c=1 | 7–18 ms | ĐẠT |
| Telegram webhook | c=4 user đồng thời | 21–52 ms (/start 52) | ĐẠT trừ /start (52 ms) |
| Truy cập công khai https://nguyenmmo.store (qua Cloudflare Tunnel) | 1 request | ~175–190 ms | KHÔNG ĐẠT — do mạng/tunnel (edge HKG), không phải app |

Telegram: thời gian end-to-end người dùng thấy = mạng Telegram → Cloudflare → server (không kiểm soát được) + xử lý server (đo ở trên).

## 2. Đã thay đổi gì (đợt này)

* `app/utils/pg8000_speedups.py` (mới) + gọi trong `app/utils/database.py::postgres_config`: cache bước
  `convert_paramstyle` của pg8000 (driver thuần Python quét SQL từng ký tự, ~1.5 ms/câu SQL). Kết quả
  quét chỉ phụ thuộc (style, SQL); tham số vẫn ghép mới mỗi lần như code gốc. Test: `tests/test_pg8000_speedups.py`.
* `app.py`: access log bất đồng bộ — worker khởi động lười ở lần log đầu (import app.py không còn tạo
  thread → sửa `tests/test_render_startup.py`), queue giới hạn 10 000 dòng, đầy thì bỏ log thay vì chặn request.
* `routes/tools.py`: gỡ bản "M4 async" lỗi ở 2 luồng SSE check-cmt (thread không có app context → treo
  vĩnh viễn ở `queue.get()`; test `tests/test_check_cmt_stream.py` fail) → quay lại vòng lặp trong generator.
* Xoá `telegram_bot/run_bot.py` (bot tách tiến trình — hỏng: không SECRET_KEY, không cấu hình pg8000
  → crash với `postgresql://` vì không có psycopg2, dùng dev server Flask, tunnel vẫn trỏ cổng 5000) và
  `utils/async_tasks.py` (không được dùng ở đâu).
* `tools/perf_bench.py` (mới): công cụ đo p50/p95/p99 web + Telegram webhook; `tools/run_perf_suite.ps1`; `locustfile.py` sửa endpoint hợp lệ.

## 3. Cách chạy server (hiện tại: 1 tiến trình)

`start_shop.bat` → `setup_local.py` (Postgres local 127.0.0.1:55432) → `app.py` (Waitress 127.0.0.1:5000,
threads=64) + Cloudflare Tunnel + bot Telegram **webhook** trong cùng tiến trình
(`/telegram/webhook/<secret>`, trả lời inline trong HTTP response → không thêm round-trip ra Bot API).
Biến `RUN_TELEGRAM_BOT_IN_APP` (mặc định `1`) vẫn giữ; đặt `0` sẽ tắt bot và cả đăng nhập Telegram trên web.

## 4. Tái lập số liệu

```powershell
# 1) DB clone để không ghi vào DB thật (Postgres local phải đang chạy)
.venv-local\postgres-runtime\pgsql\bin\psql.exe -h 127.0.0.1 -p 55432 -U <user> -d postgres -c "CREATE DATABASE shop_bench TEMPLATE shop_local"
# (CREATE ... TEMPLATE cần không có kết nối nào tới shop_local -> tắt server trước)
# 2) baseline = git HEAD (9b9af2b) ở worktree riêng
git worktree add --detach ..\NguyenMMO_Shop_baseline HEAD
#    HEAD chưa hỗ trợ sslmode=disable cho Postgres local -> vá đúng 2 dòng ssl trong
#    ..\NguyenMMO_Shop_baseline\app\utils\database.py (dòng có "# BENCH SHIM"), không đổi gì khác.
# 3) 2 bench server (rate limit tắt, Telegram client stub không gọi mạng, Server-Timing bật)
$env:BENCH_DATABASE_URL = "postgresql://<user>:<pass>@127.0.0.1:55432/shop_bench?sslmode=disable"
.venv-local\Scripts\python.exe tools\perf_bench.py serve --root . --port 5100
.venv-local\Scripts\python.exe tools\perf_bench.py serve --root ..\NguyenMMO_Shop_baseline --port 5101
# 4) toàn bộ phép đo (web c=1, c=5; Telegram c=1, c=4; Locust 20 user 60s) -> docs/perf
powershell -ExecutionPolicy Bypass -File tools\run_perf_suite.ps1            # -Targets after để chỉ đo bản mới
# Gate tự động:  python tools\perf_bench.py web --base-url http://127.0.0.1:5100 --concurrency 1 --requests 200 --max-p95 50
```

Máy đo: Xeon E5-2686 v4 36 luồng, Windows, Python 3.12, client và server cùng máy (loopback).
Lưu ý: số liệu "before" và "after" chạy tuần tự trên cùng máy; dao động ±1–3 ms giữa các lần chạy là nhiễu.

## 5. Số liệu (ms, client-side round trip)

### Web, tuần tự c=1, 200 request/endpoint
| endpoint | before p50 / p95 / p99 | after p50 / p95 / p99 |
|---|---|---|
| / | 9.7 / 13.4 / 14.1 | 11.9 / 13.9 / 14.4 |
| /products/2 | 21.9 / 30.9 / 35.7 | 18.4 / **24.6** / 26.1 |
| /policy | 5.8 / 7.4 / 7.7 | 7.6 / 8.9 / 9.5 |
| /auth/login | 9.4 / 11.1 / 11.6 | 9.8 / 11.4 / 12.6 |
| /api-docs/ | 6.4 / 7.2 / 8.0 | 7.2 / 8.2 / 9.0 |

### Web, stress đóng vòng c=5, 300 request/endpoint
| endpoint | before p95 / p99 | after p95 / p99 |
|---|---|---|
| / | 54.9 / 58.8 | 56.9 / 147.2 |
| /products/2 | 112.5 / 163.2 | **90.2** / 120.6 |
| /policy | 27.6 / 32.6 | 33.0 / 46.3 |
| /auth/login | 44.6 / 48.7 | 44.8 / 50.1 |
| /api-docs/ | 27.1 / 32.8 | 31.7 / 36.6 |

### Locust 20 user, nghỉ 1–3 s, 60 s (≈9.7 req/s, 0 lỗi)
| endpoint | before p50 / p95 / p99 | after p50 / p95 / p99 |
|---|---|---|
| Tổng hợp | 14 / 42 / 130 | 15 / 44 / 61 |
| / | 14 / 58 / 150 | 15 / 40 / 61 |
| /products/<id> | 27 / 51 / 60 | 27 / 55 / 67 |

### Telegram webhook (8 luồng hội thoại; 200 update/luồng)
| flow | before c=1 p95 | after c=1 p95 | before c=4 p95 | after c=4 p95 |
|---|---|---|---|---|
| /start | 21.0 | 17.7 | 56.0 | 52.2 |
| /menu | 8.0 | 7.4 | 24.2 | 23.2 |
| nav:catalog | 7.9 | 7.5 | 24.2 | 21.0 |
| ví (wal) | 7.6 | 7.2 | 25.5 | 21.9 |
| đơn hàng (ord:0) | 14.2 | 11.7 | 41.9 | 34.3 |
| tin nhắn tự do | 7.9 | 7.6 | 25.9 | 22.6 |
| cat:2 | 8.1 | 7.4 | 23.6 | 22.5 |
| prod:2 | 8.0 | 7.5 | 22.8 | 22.5 |

### Production sau khi restart (127.0.0.1:5000, c=1, 50 req, rate limit BẬT, chạy song song với pytest)
/ p95 13.8 · /products/2 p95 33.9 · /policy p95 8.8 · /auth/login p95 11.3 (`docs/perf/prod_local_c1_after.json`).

## 6. Giới hạn còn lại / việc tiếp theo
* Một tiến trình Python (GIL) bão hoà ~110–200 req/s/endpoint; khi có ≥5 request đồng thời liên tục,
  / và /products/<id> vượt 50 ms. Muốn đạt ở tải đó cần nhiều tiến trình (Waitress không fork trên
  Windows → chạy N instance + load balancer, hoặc Linux + gunicorn `gunicorn.conf.py`).
* /products/<id>: còn ~4 câu SQL + render ~7 ms; có thể cache snapshot giá/tồn kho như trang chủ.
* Độ trễ công khai bị chi phối bởi Cloudflare Tunnel (~170 ms từ máy này), không xử lý được ở app.

## 7. Telegram admin (đợt bổ sung)

* **Số dư admin**: Telegram admin `6999458691` (@devnguyen_mmo) dùng chung tài khoản web `nguyenmmo` (id 1)
  qua `telegram_links`. Đã hợp nhất bằng `tools/merge_telegram_admin.py --apply` (2026-11-19 04:45, audit
  `telegram.admin_merge`): user tự tạo `tg_6999458691` 18.940đ + admin web 50.000đ → 68.940đ (user cũ còn 0đ,
  giữ lịch sử). Admin mua miễn phí nên bot hiển thị số dư **"Vô hạn"** giống web
  (`telegram_bot/services.py::balance_text`, dùng ở menu, ví, tài khoản, xác nhận mua, kết quả mua, thông báo nạp,
  danh sách user trong Quản trị).
  Test: `tests/test_telegram_bot.py::test_22_admin_balance_shows_unlimited_like_web`.
* **Thống kê hôm nay**: `/today` (alias `/homnay`, `/doanhthu`) hoặc ⚙️ Quản trị → 📊 Thống kê → Hôm nay.
  Doanh thu = SUM(orders.total_amount) trong ngày (giờ VN, trừ đơn đặt trước đang chờ); Chi phí = vốn hàng đã bán
  (order_items có cost_snapshot) + acc DIE bị xoá trong ngày; Lợi nhuận = Doanh thu − Chi phí — cùng công thức
  trang web admin "Quản lý Đơn hàng" lọc 1 ngày. Có thêm nút 7 ngày / 30 ngày / Tất cả.
  Thời gian tính trên DB thật (đã ấm): `finance` 7–10 ms, cả màn thống kê 17–22 ms.
  Test: `tests/test_telegram_bot.py::test_21_admin_today_finance_matches_web_orders_formula`.
