# ============================================================
# app/utils/datetime_utils.py
# Helper timezone cho toàn bộ ứng dụng
# Tất cả datetime hiển thị theo Asia/Ho_Chi_Minh (UTC+7)
# ============================================================

from datetime import datetime, timezone, time, timedelta
from zoneinfo import ZoneInfo

VN_TZ = ZoneInfo("Asia/Ho_Chi_Minh")


def sql_vn_bucket(column, hourly=False):
    """SQL group key in UTC+7, with identical strings on SQLite and Postgres."""
    from sqlalchemy import func, literal_column
    from models import db

    if db.session.get_bind().dialect.name == 'postgresql':
        # Keep this fixed SQL literal identical in SELECT and GROUP BY;
        # positional drivers otherwise produce different parameter numbers.
        pattern = literal_column("'YYYY-MM-DD HH24:00'" if hourly else "'YYYY-MM-DD'")
        return func.to_char(column + literal_column("INTERVAL '7 hours'"), pattern)
    local_time = func.datetime(column, '+7 hours')
    return func.strftime('%Y-%m-%d %H:00', local_time) if hourly else func.date(local_time)


def utc_now():
    """
    Trả về datetime UTC naive (tương thích SQLite).
    Dùng thay cho datetime.utcnow() khi tạo bản ghi mới.
    """
    return datetime.utcnow()


def ensure_utc(dt):
    """
    Chuẩn hóa bất kỳ datetime nào về UTC.
    - Nếu dt là aware: chuyển về UTC.
    - Nếu dt là naive: coi là UTC (vì database đang lưu UTC naive).
    """
    if not dt:
        return None
    if dt.tzinfo is None:
        return dt
    return dt.astimezone(timezone.utc)


def to_vietnam_time(dt):
    """
    Chuyển datetime UTC/aware/naive sang Asia/Ho_Chi_Minh.
    Naive datetime được coi là UTC.
    """
    if not dt:
        return None
    if dt.tzinfo is None:
        utc_dt = dt.replace(tzinfo=timezone.utc)
    else:
        utc_dt = dt.astimezone(timezone.utc)
    return utc_dt.astimezone(VN_TZ)


def format_vn_datetime(dt, with_seconds=True):
    """
    Format datetime cho giao diện người dùng Việt Nam.
    VD (with_seconds=True):  22/06/2026 01:30:49
    VD (with_seconds=False): 22/06/2026 01:30
    """
    vn_dt = to_vietnam_time(dt)
    if not vn_dt:
        return "—"
    if with_seconds:
        return vn_dt.strftime("%d/%m/%Y %H:%M:%S")
    return vn_dt.strftime("%d/%m/%Y %H:%M")


def format_vn_date(dt):
    """
    Format datetime thành ngày VN.
    VD: 22/06/2026
    """
    vn_dt = to_vietnam_time(dt)
    if not vn_dt:
        return "—"
    return vn_dt.strftime("%d/%m/%Y")


def format_vn_iso(dt):
    """
    Format datetime thành ISO có timezone +07:00.
    Dùng cho title, data-time, API.
    VD: 2026-06-22T01:30:49.043785+07:00
    """
    vn_dt = to_vietnam_time(dt)
    if not vn_dt:
        return ""
    return vn_dt.isoformat()


def time_ago_vn(dt):
    """
    Tính thời gian tương đối theo giờ Việt Nam.
    VD: 5 phút trước, 2 giờ trước, Hôm qua
    """
    vn_dt = to_vietnam_time(dt)
    if not vn_dt:
        return ""
    now_vn = datetime.now(VN_TZ)
    diff = now_vn - vn_dt
    seconds = int(diff.total_seconds())

    if seconds < 0:
        return "vừa xong"
    if seconds < 60:
        return f"{seconds} giây trước"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} phút trước"
    hours = minutes // 60
    if hours == 1:
        return "1 giờ trước"
    if hours < 24:
        return f"{hours} giờ trước"
    days = hours // 24
    if days == 1:
        return "Hôm qua"
    if days < 30:
        return f"{days} ngày trước"
    months = days // 30
    if months < 12:
        return f"{months} tháng trước"
    years = months // 12
    return f"{years} năm trước"


def vn_date_range_to_utc(date_from, date_to):
    """
    Chuyển bộ lọc ngày VN (user nhập) sang UTC để query database.

    VD: user chọn 22/06/2026 - 22/06/2026 (giờ VN)
        => start_utc = 2026-06-21 17:00:00 UTC
        => end_utc   = 2026-06-22 17:00:00 UTC
    """
    start_utc = None
    end_utc = None

    if date_from:
        start_local = datetime.combine(date_from, time.min).replace(tzinfo=VN_TZ)
        start_utc = start_local.astimezone(timezone.utc).replace(tzinfo=None)

    if date_to:
        end_local = datetime.combine(date_to + timedelta(days=1), time.min).replace(tzinfo=VN_TZ)
        end_utc = end_local.astimezone(timezone.utc).replace(tzinfo=None)

    return start_utc, end_utc


def serialize_datetime(dt, with_seconds=True):
    """
    Serialize datetime thành dict dùng cho API JSON.
    Trả về cả iso, display, ago để frontend không cần parse.
    """
    return {
        "iso": format_vn_iso(dt),
        "display": format_vn_datetime(dt, with_seconds=with_seconds),
        "ago": time_ago_vn(dt),
    }
