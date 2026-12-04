# Local chính + Render Free dự phòng

Chưa được kích hoạt bằng việc thêm các file này. Không đổi gói trả phí.
Worker dùng gói Free trong hạn mức tài khoản; khi hết quota hoặc Render ngủ/OOM, website vẫn có thể gián đoạn. Không có cam kết 10–30 giây. Không tạo cron ping để giữ Render Free thức.

## Điều kiện trước khi bật

- Hai nơi dùng cùng PostgreSQL từ xa, cùng SECRET_KEY, cùng phiên bản code/schema. Không dùng SQLite local. Sao lưu DB trước khi chuyển.
- Có hostname thật của Render (`TEN-DICH-VU.onrender.com`). Không dùng domain public làm origin vì sẽ lặp Worker.
- Session Flask dùng cookie nên giữ đăng nhập được với cùng SECRET_KEY; dữ liệu trong RAM, tiến trình tool, file tải lên local không được chuyển sang Render. Hoàn tất hoặc dừng tác vụ tool trước thử nghiệm. Bản này chỉ chuyển tuyến web, không phục hồi tác vụ đang chạy.
- File tĩnh phải có trên cả hai bản deploy. Không coi file tạm local là kho chung.
- Render hiện vượt RAM: cần khắc phục/đo lại trước khi coi là dự phòng sẵn sàng.

## Chuẩn bị, chưa chuyển traffic

1. Deploy cùng code lên hai nơi, ban đầu giữ `FAILOVER_ENABLED=0`.
2. Tạo secret ngẫu nhiên ít nhất 32 ký tự. Đặt cùng giá trị trong Worker secret `ORIGIN_SECRET` và hai server `FAILOVER_ORIGIN_SECRET`. Không commit secret.
3. Local đặt `RUN_BACKGROUND_JOBS=0`; Render đặt `RUN_BACKGROUND_JOBS=1`. Cả hai giữ cùng token bot, `TELEGRAM_MODE=webhook`, `TELEGRAM_WEBHOOK_BASE=https://nguyenmmo.store`, cùng `TELEGRAM_WEBHOOK_SECRET` nếu có. Local vẫn hỗ trợ Telegram Login nhưng không chạy polling/notifier. Chỉ Render sở hữu tác vụ nền; khi Render ngủ, đối soát tự động/notifier cũng dừng cho đến khi thức. Đây là giới hạn của phương án miễn phí, không phải HA tác vụ nền.
4. Thêm ingress vào `cloudflare/config.yml` **trước dòng `service: http_status:404`**:
   ```yaml
   - hostname: local-origin.nguyenmmo.store
     service: http://127.0.0.1:5000
   ```
   Tạo proxied DNS CNAME `local-origin` tới `<TUNNEL_ID>.cfargotunnel.com` của tunnel hiện tại. Restart cloudflared. Giữ bản sao cấu hình cũ.
5. Điền BACKUP_ORIGIN thật trong `cloudflare/wrangler.jsonc`. PRIMARY_ORIGIN là `https://local-origin.nguyenmmo.store`.
6. Tạo Worker bằng dashboard Cloudflare (module `worker.mjs`) hoặc Wrangler. Chọn gói Free, đặt vars theo wrangler.jsonc và secret ORIGIN_SECRET. Route chỉ `nguyenmmo.store/*` và `www.nguyenmmo.store/*`; **không dùng `*.nguyenmmo.store/*`**. Không gắn Worker vào hostname origin. Giữ DNS public proxied hiện có.

## Cutover có giám sát

1. Chuẩn bị cửa sổ bảo trì: bật `FAILOVER_ENABLED=1` và `PREFERRED_URL_SCHEME=https` trên cả hai app, restart. Khi bật, truy cập origin trực tiếp không có secret trả 403; đây là chủ đích.
2. Gắn hai Worker routes ở trên. Worker thêm secret và forwarded host/protocol; redirect, CSRF và cookie vẫn dùng domain public. Worker không cache response của shop. Cloudflare không được có Cache Everything cho nội dung động.
3. Kiểm tra `/health/ready` qua Worker trả `ready` và `Cache-Control: no-store`. Nếu dùng Render health check, không đặt vào endpoint đã khóa mà không có header secret; bản này chưa thay cấu hình health check của Render.
4. Kiểm tra trang chủ, đăng nhập, giỏ/mua hàng bằng tài khoản thử. POST không tự retry dù timeout; nếu trạng thái chưa rõ phải xem lịch sử trước khi thử lại.
5. Dừng **app local**, giữ tunnel: GET phải chuyển Render. Sau đó thử dừng tunnel. Kiểm tra session còn dùng được, giá/đơn/số dư đồng nhất. Không thử bằng giao dịch tiền thật.
6. Bật local lại: Worker kiểm tra lại sau tối đa khoảng 15 giây mỗi isolate, cộng thời gian probe. Cache sức khỏe không đồng bộ toàn cầu. Không có chuyển tuyến tất cả người dùng cùng một thời điểm.

## Cách hoạt động và giới hạn

- Probe local tối đa 8 giây (Tunnel/app tắt trả 530/502 ngay); kết quả tốt và lỗi đều cache 15 giây trong mỗi Worker isolate.
- Local đã được coi là tốt nhưng GET lỗi/502/503/504/530: chờ response headers tối đa 20 giây rồi thử Render. Render cho tối đa 65 giây để trả headers. Thời gian tải body không bị giới hạn bởi timer này; mất kết nối giữa body không được tự retry.
- POST/PUT/PATCH/DELETE chọn origin theo probe trước khi gửi, sau đó chỉ gửi một lần. Các response lỗi nghiệp vụ 4xx/500 không tự retry.
- Telegram webhook luôn đi Render, không đi local. Telegram có thể retry update; cơ chế này không bảo đảm exactly-once.
- GET endpoint phải không tạo giao dịch; Worker không thể tự chứng minh tính idempotent của từng route.
- Tác vụ nền chỉ chạy trên Render. Free sleep đồng nghĩa không có lịch nền luôn chạy. Không có distributed failover cho job owner trong phiên bản này.
- Worker và Render Free có quota, timeout, cold start và không SLA; tra hạn mức hiện tại trên dashboard trước khi bật.

## Rollback

Trong cửa sổ bảo trì: đặt `FAILOVER_ENABLED=0` trên local và restart, gỡ hai Worker routes để domain dùng tunnel như trước. Tắt job nền Render trước khi đặt `RUN_BACKGROUND_JOBS=1` trên local. Khôi phục Telegram mode/webhook cũ nếu cần. Không đổi/xóa DB hoặc SECRET_KEY. Origin phụ có thể bỏ sau khi rollback ổn định.

## Kiểm thử local

```sh
node tests/test_failover_worker.mjs
python -B -m unittest discover -s tests -p test_failover.py
```
