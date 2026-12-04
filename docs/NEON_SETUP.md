# Thiết lập Neon PostgreSQL cho database chính

## Tổng quan kết nối

- `app.py` đọc `DATABASE_URL` từ biến môi trường hệ thống hoặc file `.env` tại thư mục gốc dự án (biến môi trường hệ thống ưu tiên hơn `.env`).
- Khi `DATABASE_URL` để trống trong môi trường phát triển cục bộ, ứng dụng tự dùng SQLite tại `instance/shop.db`.
- Production dùng chuỗi kết nối **pooled** (`-pooler`) cho `DATABASE_URL` và chuỗi kết nối **direct** (`DATABASE_URL_UNPOOLED`) cho tác vụ migrate/đồng bộ dữ liệu.
- `.env` và `.neon` đều nằm trong `.gitignore`, không đưa lên Git.

## Quy trình chuyển dữ liệu từ SQLite lên Neon

1. Tạo project Neon PostgreSQL tại https://console.neon.tech (khuyến nghị vùng `aws-ap-southeast-1` Singapore để đồng bộ vùng với Render).
2. Lưu chuỗi kết nối pooled vào `DATABASE_URL` và chuỗi kết nối direct vào `DATABASE_URL_UNPOOLED` trong `.env`. Đảm bảo database đích chưa có bảng.
3. Dừng ứng dụng đang chạy trước khi chuyển để tránh phát sinh giao dịch mới trên SQLite trong quá trình sao chép.
4. Kiểm tra read-only rồi chạy chuyển dữ liệu bằng `migrate_to_neon.py`:

   ```powershell
   python -B migrate_to_neon.py --check
   python -B migrate_to_neon.py
   ```

Lệnh `--check` chỉ đọc bản sao tạm của SQLite. Lệnh chuyển dữ liệu tự động lưu bản dự phòng tại `instance/backups/`, kiểm tra schema và toàn vẹn dữ liệu, nhập toàn bộ bảng trong một giao dịch duy nhất, đối chiếu số lượng bản ghi cùng hash nội dung từng bảng, sau đó đồng bộ lại `SERIAL` sequence để bản ghi mới không trùng ID cũ.

Nếu database đích đã có bảng, script tự dừng và không ghi đè. Chuỗi kết nối, mật khẩu và nội dung bản ghi không được in ra stdout/stderr.

Sau khi chuyển thành công, lần khởi động tiếp theo của ứng dụng sẽ kết nối trực tiếp tới Neon PostgreSQL. Database độc lập `checkv1/users.db` thuộc dịch vụ phụ `checkv1/` không bị tác động bởi lệnh này.

## Quay lại SQLite khi phát triển cục bộ

Trước khi phát sinh dữ liệu production mới trên Neon, có thể để trống `DATABASE_URL` (trong cả `.env` và biến môi trường hệ thống) để quay về SQLite cục bộ. Nếu Neon đã ghi nhận dữ liệu mới, cần sao lưu/xuất dữ liệu trước khi đổi lại. Lệnh migrate không xóa file SQLite gốc hay database Neon.
