"""
Audit Log helper - ghi log hoạt động admin và người dùng.

Đảm bảo KHÔNG ghi lộ dữ liệu nhạy cảm:
- Mật khẩu, token, CSRF, session, cookie
- Tài khoản đã mua (cookie Facebook, access token)
- Remember token

Mọi metadata đều được sanitize trước khi lưu.
"""
import json
import logging
from datetime import datetime
from flask import request, current_app, g
from flask_login import current_user
from app.utils.datetime_utils import utc_now

from models import db, AuditLog
from utils.ip_helper import get_real_ip


# Tập các chuỗi nhạy cảm xuất hiện trong tên trường (lower-case contains)
SENSITIVE_KEYS = {
    'password',
    'new_password',
    'confirm_password',
    'old_password',
    'current_password',
    'csrf_token',
    'csrf',
    'token',
    'access_token',
    'refresh_token',
    'remember_token',
    'session',
    'cookie',
    'cookies',
    'c_user',
    'xs',
    'fr',
    'datr',
    'account_content',
    'accounts',
    'raw_account',
    'data_account',
    'account_data',
    'fb_account',
    'email_account',
    'password_account',
    'secret',
    'authorization',
    'api_key',
    'apikey',
    'key_value',
    'private',
    'pass',
    'pwd',
}

# Tập giá trị nhạy cảm nếu chuỗi chứa nguyên bản (cookie/email:pass...)
SENSITIVE_VALUE_PATTERNS = [
    'c_user=',
    'xs=',
    'fr=',
    'datr=',
    'sb=',
    'fb_dtsg=',
]


def _is_sensitive_key(key):
    """Kiểm tra tên trường có chứa chuỗi nhạy cảm không."""
    if not key:
        return False
    k = str(key).lower()
    for s in SENSITIVE_KEYS:
        if s in k:
            return True
    return False


def _is_sensitive_value(value):
    """Kiểm tra giá trị có chứa nội dung nhạy cảm (cookie Facebook, ...) không."""
    if value is None:
        return False
    text = str(value)
    lower = text.lower()
    for pattern in SENSITIVE_VALUE_PATTERNS:
        if pattern in lower:
            return True
    return False


def sanitize_metadata(data, max_len=300):
    """
    Làm sạch metadata trước khi lưu log.
    - Nếu key nhạy cảm → thay bằng '[REDACTED]'
    - Nếu value chứa cookie pattern → '[REDACTED]'
    - Cắt ngắn value dài quá max_len ký tự

    Trả về dict đã sanitize (KHÔNG trả về None cho dict rỗng, giữ {}).
    """
    if not data:
        return {}

    if not isinstance(data, dict):
        try:
            data = dict(data)
        except Exception:
            return {}

    clean = {}
    for key, value in data.items():
        if _is_sensitive_key(key):
            clean[key] = '[REDACTED]'
            continue

        if _is_sensitive_value(value):
            clean[key] = '[REDACTED]'
            continue

        if isinstance(value, (dict, list)):
            try:
                text = json.dumps(value, ensure_ascii=False, default=str)
            except Exception:
                text = str(value)
        else:
            text = str(value) if value is not None else ''

        if len(text) > max_len:
            text = text[:max_len] + '...'

        clean[key] = text

    return clean


def get_actor_from_request(actor=None):
    """Lấy thông tin actor: truyền vào trước, fallback current_user."""
    try:
        if actor is not None:
            user = actor
        else:
            if current_user and getattr(current_user, 'is_authenticated', False):
                user = current_user
            elif getattr(g, 'api_user', None) is not None:
                user = g.api_user
            else:
                user = None
    except Exception:
        user = None

    if not user:
        return {
            'id': None,
            'username': 'guest',
            'email': None,
            'role': 'guest',
        }

    return {
        'id': getattr(user, 'id', None),
        'username': getattr(user, 'username', None) or 'guest',
        'email': getattr(user, 'email', None),
        'role': getattr(user, 'role', None) or 'user',
    }


def write_audit_log(
    action,
    action_label=None,
    target_type=None,
    target_id=None,
    target_label=None,
    status='success',
    message=None,
    metadata=None,
    actor=None,
):
    """
    Ghi một dòng audit log. KHÔNG BAO GIỜ để exception ở đây làm crash request chính.

    Args:
        action: mã hành động, ví dụ 'product.create'
        action_label: mô tả tiếng Việt
        target_type: loại đối tượng (product/order/user/...)
        target_id: id đối tượng (sẽ cast về str)
        target_label: tên/label đối tượng
        status: success/failed/warning/info
        message: mô tả thêm
        metadata: dict phụ, sẽ được sanitize
        actor: user object (mặc định lấy current_user)
    """
    try:
        actor_info = get_actor_from_request(actor)

        method = None
        path = None
        endpoint = None
        ip = None
        ua = None
        try:
            if request:
                method = request.method
                path = (request.path or '')[:500]
                endpoint = request.endpoint
                ip = get_real_ip()
                ua = (request.headers.get('User-Agent') or '')[:2000]
        except Exception:
            pass

        meta_clean = sanitize_metadata(metadata)

        try:
            meta_str = json.dumps(meta_clean, ensure_ascii=False, default=str) if meta_clean else None
        except Exception:
            meta_str = None

        log = AuditLog(
            actor_id=actor_info['id'],
            actor_username=actor_info['username'],
            actor_email=actor_info['email'],
            actor_role=actor_info['role'],
            action=str(action)[:100] if action else 'unknown',
            action_label=(str(action_label)[:255] if action_label else None),
            target_type=(str(target_type)[:80] if target_type else None),
            target_id=(str(target_id)[:80] if target_id is not None else None),
            target_label=(str(target_label)[:255] if target_label else None),
            method=method,
            path=path,
            endpoint=endpoint,
            ip_address=(str(ip)[:80] if ip else None),
            user_agent=ua,
            status=(str(status)[:30] if status else 'info'),
            message=(str(message)[:2000] if message else None),
            metadata_json=meta_str,
            created_at=utc_now(),
        )
        db.session.add(log)
        db.session.commit()
        return log
    except Exception as e:
        # Không làm crash request chính
        try:
            db.session.rollback()
        except Exception:
            pass
        try:
            current_app.logger.exception('Failed to write audit log: %s', e)
        except Exception:
            logging.getLogger(__name__).exception('Failed to write audit log')
        return None


def write_audit_log_safe(**kwargs):
    """Bọc ngoài, không bao giờ raise."""
    try:
        return write_audit_log(**kwargs)
    except Exception:
        return None
