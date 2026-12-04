"""
Đăng ký tác vụ tự khởi động cho Flask Shop trên Windows.

Sau khi chạy script này (nên chạy với quyền Administrator), mỗi lần Windows
đăng nhập lại Task Scheduler sẽ tự động chạy app.py sau khoảng 30 giây.

Cách dùng:
    python scripts/setup_autostart.py            # tạo / cập nhật tác vụ
    python scripts/setup_autostart.py --remove   # gỡ tác vụ tự khởi động
"""

import sys
import subprocess
from pathlib import Path

# ------------------------------------------------------------------
# Cấu hình
# ------------------------------------------------------------------
TASK_NAME = "NguyenMMO_Shop_Autostart"
APP_FOLDER = Path(__file__).resolve().parent.parent
APP_FILE = APP_FOLDER / "app.py"
STARTER_FILE = APP_FOLDER / "start_app_autostart.bat"
LOG_FILE = APP_FOLDER / "autostart.log"
STARTUP_DELAY = "0000:30"  # trễ 30 giây sau khi đăng nhập Windows


def get_python_exe():
    """Dùng đúng Python đang chạy script này để tránh sai môi trường package."""
    return Path(sys.executable).resolve()


def write_starter_file(python_exe):
    """Tạo file .bat để Task Scheduler chạy app.py đúng thư mục và ghi log."""
    content = f"""@echo off
cd /d "{APP_FOLDER}"
echo ================================================== >> "{LOG_FILE}"
echo [%date% %time%] Starting NguyenMMO Shop... >> "{LOG_FILE}"
"{python_exe}" "{APP_FILE}" >> "{LOG_FILE}" 2>&1
"""
    STARTER_FILE.write_text(content, encoding="utf-8")


def create_task():
    python_exe = get_python_exe()

    if not APP_FILE.exists():
        print("[LỖI] Không tìm thấy file app.py.")
        print(f"Đường dẫn đang kiểm tra: {APP_FILE}")
        return

    write_starter_file(python_exe)

    command = [
        "schtasks",
        "/Create",
        "/TN", TASK_NAME,
        "/TR", str(STARTER_FILE),
        "/SC", "ONLOGON",
        "/DELAY", STARTUP_DELAY,
        "/RL", "HIGHEST",
        "/F",
    ]

    result = subprocess.run(command, capture_output=True, text=True, shell=False)

    if result.returncode == 0:
        print("[THÀNH CÔNG] Đã tạo tác vụ tự khởi động.")
        print(f"Tác vụ: {TASK_NAME}")
        print(f"Ứng dụng: {APP_FILE}")
        print(f"Python: {python_exe}")
        print(f"File chạy: {STARTER_FILE}")
        print(f"Log lỗi: {LOG_FILE}")
        print()
        print("Máy bật lại và đăng nhập Windows thì chương trình sẽ chạy sau khoảng 30 giây.")
    else:
        print("[LỖI] Không tạo được tác vụ.")
        print(result.stdout)
        print(result.stderr)


def remove_task():
    command = ["schtasks", "/Delete", "/TN", TASK_NAME, "/F"]
    result = subprocess.run(command, capture_output=True, text=True, shell=False)

    if result.returncode == 0:
        print("[THÀNH CÔNG] Đã gỡ tác vụ tự khởi động.")
        print(f"Tác vụ: {TASK_NAME}")
    else:
        print("[LỖI] Không gỡ được tác vụ hoặc tác vụ chưa tồn tại.")
        print(result.stdout)
        print(result.stderr)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--remove":
        remove_task()
    else:
        create_task()

    input("Nhấn Enter để thoát...")


if __name__ == "__main__":
    main()
