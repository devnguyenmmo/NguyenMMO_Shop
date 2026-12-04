"""
Email Helper - Gửi email xác thực OTP
"""
import logging
import os
import secrets
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

logger = logging.getLogger(__name__)

# Cấu hình SMTP mặc định (credentials luôn đọc từ biến môi trường)
SMTP_SERVER = os.environ.get('SMTP_SERVER', 'smtp.gmail.com').strip() or 'smtp.gmail.com'
try:
    SMTP_PORT = int(os.environ.get('SMTP_PORT', '587'))
except ValueError:
    SMTP_PORT = 587


def _get_smtp_config():
    smtp_server = (os.environ.get('SMTP_SERVER') or SMTP_SERVER).strip() or 'smtp.gmail.com'
    try:
        smtp_port = int(os.environ.get('SMTP_PORT', str(SMTP_PORT)))
    except ValueError:
        smtp_port = 587
    username = (os.environ.get('SMTP_USER') or os.environ.get('SMTP_USERNAME') or '').strip()
    password = os.environ.get('SMTP_PASS') or os.environ.get('SMTP_PASSWORD') or ''
    from_email = (os.environ.get('FROM_EMAIL') or os.environ.get('SMTP_FROM_EMAIL') or username).strip()
    return smtp_server, smtp_port, username, password, from_email


def generate_otp():
    """Tạo mã OTP 6 số ngẫu nhiên bằng CSPRNG"""
    return 100000 + secrets.randbelow(900000)


def send_verification_email(to_email, otp_code, purpose="register"):
    """
    Gửi email xác thực OTP

    Args:
        to_email: Email người nhận
        otp_code: Mã OTP 6 số
        purpose: Mục đích (register/reset_password)

    Returns:
        bool: True nếu gửi thành công, False nếu thất bại
    """
    smtp_server, smtp_port, username, password, from_email = _get_smtp_config()
    if not username or not password or not from_email:
        logger.warning("SMTP credentials are not configured; skipping verification email.")
        return False

    try:
        # Tạo nội dung email theo mục đích
        if purpose == "register":
            subject = "Xác thực đăng ký tài khoản - NguyenMMO"
            body = f"""
Chào bạn,

Cảm ơn bạn đã đăng ký tài khoản tại NguyenMMO.

Mã xác thực của bạn là: {otp_code}

Mã này có hiệu lực trong 5 phút.

Nếu bạn không thực hiện đăng ký này, vui lòng bỏ qua email này.

Trân trọng,
NguyenMMO Team
"""
        else:  # reset_password
            subject = "Đặt lại mật khẩu - NguyenMMO"
            body = f"""
Chào bạn,

Bạn đã yêu cầu đặt lại mật khẩu tài khoản tại NguyenMMO.

Mã xác thực của bạn là: {otp_code}

Mã này có hiệu lực trong 5 phút.

Nếu bạn không thực hiện yêu cầu này, vui lòng bỏ qua email này và đảm bảo tài khoản của bạn an toàn.

Trân trọng,
NguyenMMO Team
"""

        # Tạo message
        msg = MIMEMultipart()
        msg['From'] = from_email
        msg['To'] = to_email
        msg['Subject'] = subject

        # Thêm nội dung
        msg.attach(MIMEText(body, 'plain', 'utf-8'))

        # Kết nối SMTP server với timeout
        with smtplib.SMTP(smtp_server, smtp_port, timeout=10) as server:
            server.ehlo()
            server.starttls()
            server.ehlo()
            server.login(username, password)
            server.sendmail(from_email, to_email, msg.as_string())

        return True

    except Exception as exc:
        logger.warning("Failed to send verification email (%s)", type(exc).__name__)
        return False
