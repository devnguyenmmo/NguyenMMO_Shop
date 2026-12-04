# ============================================================
# ROUTE: CÔNG CỤ (TOOLS)
# ============================================================
# Chứa các công cụ hỗ trợ: lấy nhóm Facebook, v.v.
# ============================================================

from flask import Blueprint, render_template, request, jsonify, redirect, url_for, send_file, Response, current_app, flash, stream_with_context, g, has_app_context
from flask_login import login_required, current_user
import subprocess
import sys
import logging
import requests
import json
import math
import re
import os
import tempfile
import uuid
import time
import unicodedata
import random
import string
import struct
import base64
import io
import html
import gzip
import zlib
import threading
import queue
from datetime import datetime, timedelta
from urllib.parse import parse_qs, urlencode, urljoin, urlparse
from werkzeug.utils import safe_join, secure_filename
from app.utils.datetime_utils import vn_date_range_to_utc
from concurrent.futures import ThreadPoolExecutor, as_completed
import appcmt as comment_console_tool
from read_email import read_oauth_mail
from check_email import check_oauth2_accounts_headless
from .facebook_api import FacebookAPI
from services.facebook_comment_checker import check_comment as facebook_check_comment
from models import db, User, Setting, CheckCommentHistory, CommentConsoleRun, CommentConsoleRunItem, GetCookieTokenRun, GetCookieTokenRunItem, WalletTransaction, UserToolVip
from utils.audit import write_audit_log
from utils.ip_helper import get_real_ip
from utils.rate_limit import hit as rate_limit_hit
from utils.url_safety import safe_request, validate_external_url, validate_proxy_url
from api import check_single_uid_live, login_or_api_key_required, get_auth_user, resolve_request_user, parse_oauth2_account_line

try:
    import zstandard as zstd
except ImportError:
    zstd = None

try:
    import brotli
except ImportError:
    brotli = None

# Import pycryptodome for encryption
try:
    from Crypto.Cipher import AES, PKCS1_v1_5
    from Crypto.PublicKey import RSA
    from Crypto.Random import get_random_bytes
except ImportError:
    # Fallback if not available
    AES = None
    PKCS1_v1_5 = None
    RSA = None
    get_random_bytes = None

TOOLS_REQUEST_TIMEOUT = 60
CHECK_CMT_KIOT_DEFAULT_KEY = os.getenv('KIOTPROXY_DEFAULT_KEY', '').strip()
CHECK_CMT_KIOT_DEFAULT_REGION = 'random'
CHECK_CMT_KIOT_API_BASE = 'https://api.kiotproxy.com/api/v1'
TOOLS_MAX_UPLOAD_BYTES = 5 * 1024 * 1024
TOOLS_MAX_IMAGE_DIM = 10000
TOOLS_MAX_IMAGE_PIXELS = 25_000_000
CHECK_CMT_MAX_DECOMPRESSED_BYTES = 10 * 1024 * 1024
CHECK_CMT_MAX_URLS_PER_REQUEST = 50
CHECK_CMT_PROXY_POOL_BUDGET_SECONDS = 15.0
CHECK_CMT_ALLOWED_HOSTS = ('facebook.com', '*.facebook.com', 'fb.com', '*.fb.com', 'm.me')
GETAUTH_MAX_LINES = 5
GETAUTH_TOTAL_BUDGET_SECONDS = 45.0
CHAT_AI_MAX_MESSAGE_CHARS = 8000
CHAT_AI_MAX_HISTORY_ITEMS = 20
CHAT_AI_MAX_TOKENS = 4096
SOLVE_CAPTCHA_MAX_IMG_CHARS = 2 * 1024 * 1024
CHECK_EMAIL_MAX_LINES = 5000
CHECK_EMAIL_MAX_BYTES = 16 * 1024 * 1024
CHECK_EMAIL_MAX_LINE_CHARS = 16384
_CHECK_EMAIL_SLOTS = threading.BoundedSemaphore(2)

tools_bp = Blueprint('tools', __name__, url_prefix='/tools')
comment_console_bp = Blueprint('comment_console', __name__)

TOOL_AUDIT_SKIP_ENDPOINTS = {
    'comment_console.status',
    'comment_console.comment_console_status',
    'comment_console.preview_image',
    'tools.api_read_mail_messages',
    'tools.api_read_mail_code',
}

TOOLS_MIN_COMPLETED_DEPOSIT_DEFAULT = 10000
TOOLS_MIN_ORDER_AMOUNT_DEFAULT = 50000
TOOLS_ORDER_WINDOW_DAYS_DEFAULT = 3
# Chỉ trang danh sách tools được xem không cần VIP/điều kiện đơn.
# Mọi tool khác (GET + API) đều đi qua _enforce_tools_access.
TOOLS_PUBLIC_PAGE_ENDPOINTS = {
    'tools.index',
}
TOOL_CATALOG = [
    {
        'key': 'get_cookie_token',
        'title': 'Get Cookie|Token',
        'description': 'Lấy Cookie và Token từ trình duyệt một cách nhanh chóng.',
        'icon': 'bi-person-badge',
        'badge': 'Facebook',
        'url': '/tools/get-cookie-token',
    },
    {
        'key': 'check_cmt',
        'title': 'Check CMT',
        'description': 'Kiểm tra trạng thái hiển thị bình luận Facebook, lưu lịch sử và thống kê theo tài khoản.',
        'icon': 'bi-chat-dots',
        'badge': 'Facebook',
        'url': '/tools/check-cmt',
    },
    {
        'key': 'binh_luan',
        'title': 'Bình luận',
        'description': 'Gửi bình luận Facebook hàng loạt với dashboard realtime.',
        'icon': 'bi-chat-right-dots',
        'badge': 'Facebook',
        'url': '/tools/binh-luan',
    },
    {
        'key': 'read_mail',
        'title': 'Đọc Email',
        'description': 'Đọc hòm thư Hotmail/Outlook và lấy mã OTP tự động qua OAuth2 & Graph API.',
        'icon': 'bi-envelope-open',
        'badge': 'Email',
        'url': '/tools/read-mail',
    },
    {
        'key': 'check_email',
        'title': 'Check Email',
        'description': 'Kiểm tra trạng thái OAuth2 Hotmail/Outlook theo danh sách dòng.',
        'icon': 'bi-envelope-check',
        'badge': 'Email',
        'url': '/tools/check-email',
    },
    {
        'key': 'getauth_login',
        'title': 'GetAuth Login',
        'description': 'Login Outlook/Hotmail lấy refresh_token qua OTP email khôi phục hoặc mật khẩu.',
        'icon': 'bi-shield-lock',
        'badge': 'Email',
        'url': '/tools/getauth-login',
    },
]
TOOL_CATALOG_BY_KEY = {tool['key']: tool for tool in TOOL_CATALOG}
TOOLS_VIP_MANAGED_SETTING_KEY = 'tools_vip_managed_keys'
DEFAULT_VIP_MANAGED_TOOL_KEYS = ('get_cookie_token', 'check_cmt', 'binh_luan')


def get_vip_managed_tool_keys():
    """Danh sách key các tool đang thuộc phạm vi Tool VIP / điều kiện đơn hàng."""
    raw = Setting.get_value(TOOLS_VIP_MANAGED_SETTING_KEY)
    if raw is None:
        return [key for key in DEFAULT_VIP_MANAGED_TOOL_KEYS if key in TOOL_CATALOG_BY_KEY]
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            seen = set()
            valid = []
            for item in parsed:
                key = str(item or '').strip()
                if key in TOOL_CATALOG_BY_KEY and key not in seen:
                    seen.add(key)
                    valid.append(key)
            return valid
    except Exception:
        pass
    return [key for key in DEFAULT_VIP_MANAGED_TOOL_KEYS if key in TOOL_CATALOG_BY_KEY]


def set_vip_managed_tool_keys(keys):
    """Lưu danh sách tool thuộc phạm vi Tool VIP (giữ thứ tự theo TOOL_CATALOG). Không commit."""
    wanted = {str(k or '').strip() for k in (keys or [])}
    ordered = [tool['key'] for tool in TOOL_CATALOG if tool['key'] in wanted]
    Setting.set_value(TOOLS_VIP_MANAGED_SETTING_KEY, json.dumps(ordered, ensure_ascii=False))
    return ordered


def _is_tool_in_vip_scope(tool_key):
    """Tool có nằm trong danh sách áp dụng Tool VIP / điều kiện đơn hay không."""
    if not tool_key:
        return False
    if tool_key not in TOOL_CATALOG_BY_KEY:
        return True
    return tool_key in set(get_vip_managed_tool_keys())
TOOL_ENDPOINT_MAP = {
    'get_cookie_token': {
        'tools.get_cookie_token',
        'tools.api_get_cookie_token',
        'tools.api_get_cookie_token_history',
        'tools.api_get_cookie_token_history_details',
    },
    'check_cmt': {
        'tools.check_cmt_page',
        'tools.api_check_cmt_check',
        'tools.api_check_cmt_sentlink',
        'tools.api_check_cmt_check_batch',
        'tools.api_check_cmt_history',
        'tools.api_check_cmt_history_details',
    },
    'binh_luan': {
        'tools.comment_console_page',
        'tools.api_comment_console_history',
        'tools.api_comment_console_history_details',
        'comment_console.comment_console_start',
        'comment_console.comment_console_check_tokens',
        'comment_console.comment_console_save_config',
        'comment_console.comment_console_stop',
        'comment_console.comment_console_status',
        'comment_console.comment_console_reset',
        'comment_console.comment_console_clear_links',
        'comment_console.comment_console_upload_image',
        'comment_console.comment_console_preview_image',
    },
    'read_mail': {
        'tools.read_mail_page',
        'tools.api_read_mail_messages',
        'tools.api_read_mail_code',
    },
    'check_email': {
        'tools.check_email_page',
        'tools.api_check_email',
    },
    'getauth_login': {
        'tools.api_getauth_login',
    },
    '_other': {
        'tools.facebook_tools',
        'tools.random_avatar',
        'tools.facebook_groups',
        'tools.upload_image',
        'tools.fb_change_avatar',
        'tools.fb_change_cover',
        'tools.fb_change_name',
        'tools.fb_get_friends',
        'tools.fb_upload_post',
        'tools.fb_comment_post',
        'tools.fb_update_birthday',
        'tools.fb_send_friend_request',
        'tools.fb_update_privacy',
        'tools.chat_ai',
        'tools.fb_birthday',
        'tools.fb_friend_request',
        'tools.fb_post',
        'tools.fb_comment',
        'tools.fb_privacy',
        'tools.weather',
        'tools.weather_hourly',
        'tools.captcha_solver',
        'tools.solve_captcha',
    },
}


def _get_tool_setting_key(tool_key):
    return f'tool_enabled_{tool_key}'



def _is_tool_enabled(tool_key):
    if tool_key not in TOOL_CATALOG_BY_KEY:
        return True
    return Setting.get_value(_get_tool_setting_key(tool_key), '1') != '0'



def _get_tool_disabled_message(tool_key):
    tool = TOOL_CATALOG_BY_KEY.get(tool_key) or {}
    title = tool.get('title') or 'Công cụ này'
    return f'{title} đang được admin tạm tắt.'



def _resolve_current_tool_key(endpoint=None):
    endpoint = endpoint or request.endpoint or ''
    if endpoint in TOOLS_PUBLIC_PAGE_ENDPOINTS or (endpoint and 'admin' in endpoint):
        return None
    for tool_key, endpoints in TOOL_ENDPOINT_MAP.items():
        if endpoint in endpoints:
            return tool_key
    # Route tool chưa map catalog vẫn phải xét VIP / điều kiện đơn.
    if endpoint.startswith('tools.') or endpoint.startswith('comment_console.'):
        return '_other'
    return None



def _build_tools_catalog():
    tools = []
    for tool in TOOL_CATALOG:
        enabled = _is_tool_enabled(tool['key'])
        in_vip_scope = _is_tool_in_vip_scope(tool['key'])
        access = _get_tools_access_state(current_user, tool_key=tool['key'])
        vip_status = _get_user_vip_status(current_user, tool['key']) if in_vip_scope else None
        tool_item = dict(tool)
        tool_item['enabled'] = enabled
        tool_item['in_vip_scope'] = in_vip_scope
        tool_item['min_order_enabled'] = access['min_order_enabled']
        tool_item['url'] = tool['url'] if enabled else '#'
        tool_item['order_locked'] = bool(enabled and not access['allowed'])
        tool_item['access_message'] = access['message']
        tool_item['vip_product_id'] = access['vip_product_id']
        tool_item['vip_product_price'] = access['vip_product_price']
        tool_item['is_vip'] = bool(vip_status)
        tool_item['vip_expires_at'] = vip_status['expires_at'] if vip_status else None
        tools.append(tool_item)
    return tools


def _get_tool_min_order_setting_key(tool_key):
    return f'tool_min_order_enabled_{tool_key}'



def _is_tool_min_order_enabled(tool_key):
    """Có áp dụng điều kiện tổng tiền đơn tối thiểu cho tool hay không."""
    if tool_key not in TOOL_CATALOG_BY_KEY:
        return True
    return Setting.get_value(_get_tool_min_order_setting_key(tool_key), '1') == '1'


def _get_tools_min_completed_deposit():
    """Ngưỡng tiền đơn hàng tối thiểu (VND) để được dùng tools."""
    return Setting.get_int_value('tools_min_order_amount_vnd', TOOLS_MIN_ORDER_AMOUNT_DEFAULT)


def _get_tools_order_window_days():
    """Số ngày gần đây được tính khi xét đơn hàng."""
    days = Setting.get_int_value('tools_order_window_days', TOOLS_ORDER_WINDOW_DAYS_DEFAULT)
    return days if days and days > 0 else TOOLS_ORDER_WINDOW_DAYS_DEFAULT


def _vip_is_active(vip):
    """VIP còn hạn khi expires_at trống hoặc chưa tới hạn (UTC naive)."""
    if not vip:
        return False
    expires_at = getattr(vip, 'expires_at', None)
    if not expires_at:
        return True
    try:
        from app.utils.datetime_utils import utc_now
        return expires_at.replace(tzinfo=None) > utc_now()
    except Exception:
        return False


def _is_user_tool_vip(user_id, tool_key):
    """User có nằm trong danh sách VIP còn hạn của tool hay không."""
    if not user_id or not tool_key:
        return False
    vips = UserToolVip.query.filter_by(user_id=user_id, tool_key=tool_key).all()
    return any(_vip_is_active(v) for v in vips)


def _is_user_any_tool_vip(user_id):
    """User có VIP còn hạn ở bất kỳ tool nào hay không."""
    if not user_id:
        return False
    vips = UserToolVip.query.filter_by(user_id=user_id).all()
    return any(_vip_is_active(v) for v in vips)


def _is_tools_vip_only():
    """Công tắc toàn cục: bật = mọi tool chỉ VIP (theo tool) + admin dùng được."""
    return Setting.get_value('tools_vip_only', '0') == '1'


def _get_vip_product(tool_key):
    """Sản phẩm VIP đang bán cho tool (ưu tiên đúng tool, fallback gói all)."""
    from models import Product, VIP_TOOL_ALL_KEY
    product = None
    if tool_key and tool_key in TOOL_CATALOG_BY_KEY:
        product = Product.query.filter_by(vip_tool_key=tool_key, is_deleted=False).first()
    if product is None:
        product = Product.query.filter_by(vip_tool_key=VIP_TOOL_ALL_KEY, is_deleted=False).first()
    return product


def _vip_purchase_hint(tool_key):
    """Câu gợi ý mua VIP kèm giá, dùng chung cho các thông báo bị chặn."""
    product = _get_vip_product(tool_key)
    if product is None:
        return 'Vui lòng liên hệ admin.'
    price = int(product.price or 0)
    days = product.vip_days_per_unit
    return f'Bạn có thể mua VIP {price:,}đ / {days} ngày tại mục "{product.name}" trong shop.'


def _get_user_vip_status(user, tool_key):
    """Trạng thái VIP của user ở tool: dict {is_vip, expires_at} hoặc None."""
    if not getattr(user, 'is_authenticated', False) or not tool_key:
        return None
    keys = [tool_key] if tool_key in TOOL_CATALOG_BY_KEY else [t['key'] for t in TOOL_CATALOG]
    rows = [
        v for v in UserToolVip.query.filter(
            UserToolVip.user_id == user.id,
            UserToolVip.tool_key.in_(keys),
        ).all()
        if _vip_is_active(v)
    ]
    if not rows:
        return None
    expires = [v.expires_at for v in rows if v.expires_at]
    return {
        'is_vip': True,
        # Không có expires_at nào = VIP vĩnh viễn
        'expires_at': min(expires) if expires and len(expires) == len(rows) else None,
    }


def _get_tools_access_state(user, tool_key=None):
    """Trạng thái quyền dùng tool, luôn đủ các key về sản phẩm VIP cho template."""
    state = {
        'vip_product_id': None,
        'vip_product_name': None,
        'vip_product_price': None,
    }
    state.update(_compute_tools_access_state(user, tool_key=tool_key))
    return state


def _compute_tools_access_state(user, tool_key=None):
    min_required = int(_get_tools_min_completed_deposit() or 0)
    window_days = _get_tools_order_window_days()
    # Switch điều kiện đơn theo từng tool (bật = xét đơn; tắt = chỉ VIP dùng được).
    min_order_enabled = bool(tool_key and _is_tool_min_order_enabled(tool_key))

    if not getattr(user, 'is_authenticated', False):
        return {
            'total_deposited': 0,
            'min_required': min_required,
            'window_days': window_days,
            'min_order_enabled': min_order_enabled,
            'allowed': False,
            'requires_login': True,
            'message': 'Vui lòng đăng nhập để dùng tools.',
        }

    tool_title = (TOOL_CATALOG_BY_KEY.get(tool_key) or {}).get('title') or 'công cụ này'

    # Không có tool cụ thể (trang tổng hợp) -> không chặn theo VIP/điều kiện.
    if not tool_key:
        return {
            'total_deposited': 0,
            'min_required': min_required,
            'window_days': window_days,
            'min_order_enabled': False,
            'allowed': True,
            'requires_login': False,
            'message': '',
        }

    # Tool trong catalog nhưng đã được gỡ khỏi phạm vi Tool VIP -> mở tự do cho user đã đăng nhập.
    is_catalog_tool = tool_key in TOOL_CATALOG_BY_KEY
    if is_catalog_tool and not _is_tool_in_vip_scope(tool_key):
        return {
            'total_deposited': 0,
            'min_required': min_required,
            'window_days': window_days,
            'min_order_enabled': False,
            'allowed': True,
            'requires_login': False,
            'message': '',
        }

    # Admin hoặc VIP: catalog = VIP đúng tool; tool khác = VIP bất kỳ tool nào.
    is_vip = (
        _is_user_tool_vip(user.id, tool_key)
        if is_catalog_tool
        else _is_user_any_tool_vip(user.id)
    )
    if user.is_admin() or is_vip:
        return {
            'total_deposited': 0,
            'min_required': min_required,
            'window_days': window_days,
            'min_order_enabled': min_order_enabled,
            'allowed': True,
            'requires_login': False,
            'message': '',
        }

    # Chế độ toàn cục: chỉ VIP của từng tool và admin được dùng.
    # Không phải VIP: tắt điều kiện đơn = chỉ dành cho VIP -> chặn user thường.
    if _is_tools_vip_only() or not min_order_enabled:
        vip_product = _get_vip_product(tool_key)
        return {
            'total_deposited': 0,
            'min_required': min_required,
            'window_days': window_days,
            'min_order_enabled': False,
            'allowed': False,
            'requires_login': False,
            'message': f'{tool_title} hiện chỉ dành cho tài khoản VIP. {_vip_purchase_hint(tool_key)}',
            'vip_product_id': vip_product.id if vip_product else None,
            'vip_product_name': vip_product.name if vip_product else None,
            'vip_product_price': int(vip_product.price or 0) if vip_product else None,
        }

    # Bật điều kiện đơn: 0đ = dùng tự do, ngược lại xét tổng đơn trong N ngày.
    if min_required <= 0:
        return {
            'total_deposited': 0,
            'min_required': min_required,
            'window_days': window_days,
            'min_order_enabled': True,
            'allowed': True,
            'requires_login': False,
            'message': '',
        }

    # Tổng tiền các đơn thành công của user trong N ngày gần nhất.
    from models import Order
    from datetime import timedelta
    from app.utils.datetime_utils import utc_now

    since = utc_now() - timedelta(days=window_days)
    recent_total = db.session.query(
        db.func.coalesce(db.func.sum(Order.total_amount), 0)
    ).filter(
        Order.user_id == user.id,
        Order.created_at >= since,
        Order.status.in_(['pending', 'confirmed', 'shipped', 'delivered', 'success', 'completed', 'paid']),
    ).scalar() or 0
    recent_total = float(recent_total)

    allowed = recent_total >= min_required
    message = ''
    vip_product = None
    if not allowed:
        vip_product = _get_vip_product(tool_key)
        message = (
            f'Bạn cần đạt tối thiểu {int(min_required):,}đ đơn hàng trong {window_days} ngày gần nhất để dùng tools. '
            f'Hiện tại bạn đã mua {int(recent_total):,}đ. Hoặc mua VIP để dùng ngay: {_vip_purchase_hint(tool_key)}'
        )
    return {
        'total_deposited': recent_total,
        'min_required': min_required,
        'window_days': window_days,
        'min_order_enabled': True,
        'allowed': allowed,
        'requires_login': False,
        'message': message,
        'vip_product_id': vip_product.id if vip_product else None,
        'vip_product_name': vip_product.name if vip_product else None,
        'vip_product_price': int(vip_product.price or 0) if vip_product else None,
    }


def _get_tools_page_context(tool_key=None):
    if tool_key is None:
        tool_key = _resolve_current_tool_key()
    access_state = _get_tools_access_state(current_user, tool_key=tool_key)
    can_use_tools = access_state['allowed']
    access_message = access_state['message']
    requires_login = access_state['requires_login']

    if tool_key and not _is_tool_enabled(tool_key):
        can_use_tools = False
        access_message = _get_tool_disabled_message(tool_key)
        requires_login = False

    vip_product_id = access_state['vip_product_id']
    return {
        'can_use_tools': can_use_tools,
        'tools_access_message': access_message,
        'tools_min_completed_deposit': access_state['min_required'],
        'tools_total_deposited': access_state['total_deposited'],
        'tools_order_window_days': access_state['window_days'],
        'tools_min_order_enabled': access_state['min_order_enabled'],
        'tools_requires_login': requires_login,
        'tools_login_url': url_for('auth.login', next=request.path),
        'tools_vip_product_id': vip_product_id,
        'tools_vip_product_price': access_state['vip_product_price'],
        'tools_vip_buy_url': url_for('products.detail', product_id=vip_product_id) if vip_product_id else None,
    }


def _write_tool_usage_log():
    endpoint = request.endpoint or ''
    if endpoint in TOOL_AUDIT_SKIP_ENDPOINTS:
        return

    path = (request.path or '')[:255]
    is_page_view = request.method == 'GET' and '/api/' not in path
    if request.method == 'GET' and '/api/' in path:
        return

    action = 'tool.view' if is_page_view else 'tool.use'
    action_label = f"{'Mở' if is_page_view else 'Sử dụng'} công cụ {path}"

    write_audit_log(
        action=action,
        action_label=action_label,
        target_type='tool',
        target_id=endpoint,
        target_label=path,
        status='info',
        metadata={
            'endpoint': endpoint,
            'method': request.method,
        },
    )


_tools_logger = logging.getLogger(__name__)


def _log_exception(message, *args):
    if has_app_context():
        current_app.logger.exception(message, *args)
    else:
        _tools_logger.exception(message, *args)


def _parse_json_dict():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return None
    return data


def _check_tool_rate_limit(bucket='tools', suffix=''):
    user = getattr(g, 'api_user', None) or current_user
    uid = getattr(user, 'id', None) if getattr(user, 'is_authenticated', False) else 'anon'
    ip = get_real_ip()
    key = f'tools_ep:{bucket}:{suffix}:{ip}:{uid}'
    ok, retry = rate_limit_hit(key, bucket=bucket)
    if not ok:
        retry_int = max(1, int(retry or 1))
        resp = jsonify({
            'success': False,
            'message': 'Quá nhiều yêu cầu, vui lòng thử lại sau.',
            'retry_after': retry_int,
        })
        resp.status_code = 429
        resp.headers['Retry-After'] = str(retry_int)
        return resp
    return None


def _enforce_tools_access():
    endpoint = request.endpoint or ''
    path = request.path or ''
    tool_key = _resolve_current_tool_key(endpoint)
    is_api_request = path.startswith('/tools/api/') or endpoint.startswith('comment_console.') or request.method != 'GET'

    if tool_key and not _is_tool_enabled(tool_key):
        message = _get_tool_disabled_message(tool_key)
        if is_api_request:
            return jsonify({'success': False, 'message': message}), 403
        flash(message, 'warning')
        return redirect(url_for('tools.index'))

    if request.method == 'GET' and endpoint in TOOLS_PUBLIC_PAGE_ENDPOINTS:
        return None

    # Phân giải user từ g.api_user (đã xác thực Bearer ở _enforce_csrf) hoặc
    # session web / fallback resolve_request_user() để tránh chạy HMAC/scrypt lặp lại.
    effective_user = getattr(g, 'api_user', None)
    if effective_user is None or not getattr(effective_user, 'is_authenticated', False):
        effective_user = resolve_request_user() or current_user
    access_state = _get_tools_access_state(effective_user, tool_key=tool_key)
    if access_state['allowed']:
        return None

    message = access_state['message']

    if is_api_request:
        status_code = 401 if access_state['requires_login'] else 403
        return jsonify({'success': False, 'message': message}), status_code

    flash(message, 'warning')
    if access_state['requires_login']:
        return redirect(url_for('auth.login', next=path or url_for('tools.index')))
    return redirect(url_for('tools.index'))


@tools_bp.before_request
def _audit_tools_request():
    _write_tool_usage_log()
    return _enforce_tools_access()


@comment_console_bp.before_request
def _audit_comment_console_request():
    _write_tool_usage_log()
    return _enforce_tools_access()


# ============================================================
# FACEBOOK LOGIN CLASSES
# ============================================================

class FacebookPasswordEncryptionError(RuntimeError):
    """A safe, user-facing failure before Facebook login can start."""

    def __init__(self, message, status_code=502):
        super().__init__(message)
        self.status_code = status_code


class FacebookPasswordEncryptor:
    @staticmethod
    def get_public_key():
        access_token = (os.getenv('FB_ACCESS_TOKEN_PWD') or '').strip()
        if not access_token:
            raise FacebookPasswordEncryptionError(
                'Chưa cấu hình FB_ACCESS_TOKEN_PWD để lấy khóa mã hóa Facebook. '
                'Quản trị viên cần bổ sung vào .env và khởi động lại ứng dụng.',
                status_code=503,
            )
        try:
            url = 'https://b-graph.facebook.com/pwd_key_fetch'
            params = {
                'version': '2',
                'flow': 'CONTROLLER_INITIALIZATION',
                'method': 'GET',
                'fb_api_req_friendly_name': 'pwdKeyFetch',
                'fb_api_caller_class': 'com.facebook.auth.login.AuthOperations',
                'access_token': access_token
            }
            sess = _check_cmt_create_session()
            proxy_config = _check_cmt_pick_proxy()
            if proxy_config:
                sess.proxies.update(proxy_config['proxies'])
            response = sess.post(
                url,
                params=params,
                timeout=TOOLS_REQUEST_TIMEOUT,
                verify=True,
            )
            response.raise_for_status()
            payload = response.json()
            if not isinstance(payload, dict) or payload.get('error'):
                raise FacebookPasswordEncryptionError(
                    'Facebook từ chối yêu cầu lấy khóa mã hóa. '
                    'Vui lòng kiểm tra FB_ACCESS_TOKEN_PWD và thử lại.'
                )
            public_key = payload.get('public_key')
            key_id = payload.get('key_id')
            if not isinstance(public_key, str) or not public_key.strip():
                raise FacebookPasswordEncryptionError('Facebook không trả về khóa mã hóa hợp lệ. Vui lòng thử lại sau.')
            if isinstance(key_id, bool) or not str(key_id).isdigit() or not 0 <= int(key_id) <= 255:
                raise FacebookPasswordEncryptionError('Facebook không trả về mã khóa mã hóa hợp lệ. Vui lòng thử lại sau.')
            return public_key, str(key_id)
        except FacebookPasswordEncryptionError:
            raise
        except (requests.RequestException, ValueError):
            # Do not expose upstream URLs, proxy credentials or access tokens.
            raise FacebookPasswordEncryptionError(
                'Không thể lấy khóa mã hóa từ Facebook. Vui lòng kiểm tra kết nối, proxy và FB_ACCESS_TOKEN_PWD.'
            ) from None
        finally:
            if 'sess' in locals():
                sess.close()

    @staticmethod
    def encrypt(password, public_key=None, key_id="25"):
        if AES is None or PKCS1_v1_5 is None or RSA is None:
            raise FacebookPasswordEncryptionError("PyCryptodome chưa được cài đặt", status_code=503)

        if public_key is None:
            public_key, key_id = FacebookPasswordEncryptor.get_public_key()

        if not isinstance(public_key, (str, bytes)) or not public_key:
            raise FacebookPasswordEncryptionError('Khóa mã hóa Facebook không hợp lệ.')
        if isinstance(key_id, bool) or not str(key_id).isdigit() or not 0 <= int(key_id) <= 255:
            raise FacebookPasswordEncryptionError('Mã khóa mã hóa Facebook không hợp lệ.')

        try:
            rand_key = get_random_bytes(32)
            iv = get_random_bytes(12)

            pubkey = RSA.import_key(public_key)
            cipher_rsa = PKCS1_v1_5.new(pubkey)
            encrypted_rand_key = cipher_rsa.encrypt(rand_key)

            cipher_aes = AES.new(rand_key, AES.MODE_GCM, nonce=iv)
            current_time = int(time.time())
            cipher_aes.update(str(current_time).encode("utf-8"))
            encrypted_passwd, auth_tag = cipher_aes.encrypt_and_digest(password.encode("utf-8"))

            buf = io.BytesIO()
            buf.write(bytes([1, int(key_id)]))
            buf.write(iv)
            buf.write(struct.pack("<h", len(encrypted_rand_key)))
            buf.write(encrypted_rand_key)
            buf.write(auth_tag)
            buf.write(encrypted_passwd)

            encoded = base64.b64encode(buf.getvalue()).decode("utf-8")
            return f"#PWD_FB4A:2:{current_time}:{encoded}"
        except (ValueError, TypeError, IndexError):
            raise FacebookPasswordEncryptionError('Không thể mã hóa mật khẩu bằng khóa Facebook nhận được.') from None


class FacebookAppTokens:
    APPS = {
        'FB_ANDROID': {'name': 'Facebook For Android', 'app_id': '350685531728'},
        'MESSENGER_ANDROID': {'name': 'Facebook Messenger For Android', 'app_id': '256002347743983'},
        'FB_LITE': {'name': 'Facebook For Lite', 'app_id': '275254692598279'},
        'MESSENGER_LITE': {'name': 'Facebook Messenger For Lite', 'app_id': '200424423651082'},
        'ADS_MANAGER_ANDROID': {'name': 'Ads Manager App For Android', 'app_id': '438142079694454'},
        'PAGES_MANAGER_ANDROID': {'name': 'Pages Manager For Android', 'app_id': '121876164619130'}
    }

    @staticmethod
    def get_app_id(app_key):
        app = FacebookAppTokens.APPS.get(app_key)
        return app['app_id'] if app else None

    @staticmethod
    def get_all_app_keys():
        return list(FacebookAppTokens.APPS.keys())

    @staticmethod
    def extract_token_prefix(token):
        for i, char in enumerate(token):
            if char.islower():
                return token[:i]
        return token


class FacebookLogin:
    API_URL = "https://b-graph.facebook.com/auth/login"
    ACCESS_TOKEN = os.getenv('FB_ACCESS_TOKEN')
    API_KEY = os.getenv('FB_API_KEY')
    SIG = os.getenv('FB_SIG')
    DEFAULT_MACHINE_ID = "-6YIaoAUq3CwoOeWXWRNIr36"

    BASE_HEADERS = {
        "content-type": "application/x-www-form-urlencoded",
        "x-fb-net-hni": "45201",
        "zero-rated": "0",
        "x-fb-sim-hni": "45201",
        "x-fb-connection-quality": "EXCELLENT",
        "x-fb-friendly-name": "authenticate",
        "x-fb-connection-bandwidth": "78032897",
        "x-tigon-is-retry": "False",
        "authorization": "OAuth null",
        "x-fb-connection-type": "WIFI",
        "x-fb-device-group": "3342",
        "priority": "u=3,i",
        "x-fb-http-engine": "Liger",
        "x-fb-client-ip": "True",
        "x-fb-server-cluster": "True"
    }

    def __init__(self, uid_phone_mail, password, twwwoo2fa="", machine_id=None, convert_token_to=None, convert_all_tokens=False, proxy=None):
        self.uid_phone_mail = uid_phone_mail
        self.twwwoo2fa = twwwoo2fa
        self._plain_password = password  # Lưu plain password để truyền sang unlock script

        if password.startswith("#PWD_FB4A"):
            self.password = password
        else:
            self.password = FacebookPasswordEncryptor.encrypt(password)

        if convert_all_tokens:
            self.convert_token_to = FacebookAppTokens.get_all_app_keys()
        elif convert_token_to:
            self.convert_token_to = convert_token_to if isinstance(convert_token_to, list) else [convert_token_to]
        else:
            self.convert_token_to = []

        self.session = _check_cmt_create_session()
        self.session.verify = True
        # Proxy: ưu tiên proxy truyền riêng theo account (tùy chọn), nếu không có
        # thì mới dùng pool kiotproxy chung. Proxy có thể có hoặc không.
        explicit = _normalize_proxy_config(proxy)
        if explicit:
            self.proxy_config = explicit
        else:
            self.proxy_config = _check_cmt_pick_proxy()
        if self.proxy_config:
            self.session.proxies.update(self.proxy_config['proxies'])

        self.device_id = str(uuid.uuid4())
        self.adid = str(uuid.uuid4())
        self.secure_family_device_id = str(uuid.uuid4())
        self.machine_id = machine_id or self.DEFAULT_MACHINE_ID
        self.jazoest = ''.join(random.choices(string.digits, k=5))
        self.sim_serial = ''.join(random.choices(string.digits, k=20))

        self.headers = self._build_headers()
        self.data = self._build_data()

    @staticmethod
    def _generate_machine_id():
        return ''.join(random.choices(string.ascii_letters + string.digits, k=24))

    def _build_headers(self):
        headers = self.BASE_HEADERS.copy()
        headers.update({
            "x-fb-request-analytics-tags": '{"network_tags":{"product":"350685531728","retry_attempt":"0"},"application_tags":"unknown"}',
            "user-agent": "Dalvik/2.1.0 (Linux; U; Android 9; 23113RKC6C Build/PQ3A.190705.08211809) [FBAN/FB4A;FBAV/417.0.0.33.65;FBPN/com.facebook.katana;FBLC/vi_VN;FBBV/480086274;FBCR/MobiFone;FBMF/Redmi;FBBD/Redmi;FBDV/23113RKC6C;FBSV/9;FBCA/x86:armeabi-v7a;FBDM/{density=1.5,width=1280,height=720};FB_FW/1;FBRV/0;]"
        })
        return headers

    def _build_data(self):
        access_token = (self.ACCESS_TOKEN or os.getenv('FB_ACCESS_TOKEN') or '').strip()
        api_key = (self.API_KEY or os.getenv('FB_API_KEY') or '').strip()
        sig = (self.SIG or os.getenv('FB_SIG') or '').strip()
        missing = [
            name for name, val in (
                ('FB_ACCESS_TOKEN', access_token),
                ('FB_API_KEY', api_key),
                ('FB_SIG', sig),
            ) if not val
        ]
        if missing:
            raise FacebookPasswordEncryptionError(
                f"Chưa cấu hình {', '.join(missing)} để đăng nhập Facebook. "
                "Quản trị viên cần bổ sung vào .env và khởi động lại ứng dụng.",
                status_code=503,
            )

        base_data = {
            "format": "json",
            "email": self.uid_phone_mail,
            "password": self.password,
            "credentials_type": "password",
            "generate_session_cookies": "1",
            "locale": "vi_VN",
            "client_country_code": "VN",
            "api_key": api_key,
            "access_token": access_token
        }

        base_data.update({
            "adid": self.adid,
            "device_id": self.device_id,
            "generate_analytics_claim": "1",
            "community_id": "",
            "linked_guest_account_userid": "",
            "cpl": "true",
            "try_num": "1",
            "family_device_id": self.device_id,
            "secure_family_device_id": self.secure_family_device_id,
            "sim_serials": f'["{self.sim_serial}"]',
            "openid_flow": "android_login",
            "openid_provider": "google",
            "openid_tokens": "[]",
            "account_switcher_uids": f'["{self.uid_phone_mail}"]',
            "fb4a_shared_phone_cpl_experiment": "fb4a_shared_phone_nonce_cpl_at_risk_v3",
            "fb4a_shared_phone_cpl_group": "enable_v3_at_risk",
            "enroll_misauth": "false",
            "error_detail_type": "button_with_disabled",
            "source": "login",
            "machine_id": self.machine_id,
            "jazoest": self.jazoest,
            "meta_inf_fbmeta": "V2_UNTAGGED",
            "advertiser_id": self.adid,
            "encrypted_msisdn": "",
            "currently_logged_in_userid": "0",
            "fb_api_req_friendly_name": "authenticate",
            "fb_api_caller_class": "Fb4aAuthHandler",
            "sig": sig
        })

        return base_data

    def _convert_token(self, access_token, target_app):
        try:
            app_id = FacebookAppTokens.get_app_id(target_app)
            if not app_id:
                return None

            response = self.session.post(
                'https://api.facebook.com/method/auth.getSessionforApp',
                data={
                    'access_token': access_token,
                    'format': 'json',
                    'new_app_id': app_id,
                    'generate_session_cookies': '1'
                },
                timeout=TOOLS_REQUEST_TIMEOUT
            )

            result = response.json()

            if 'access_token' in result:
                token = result['access_token']
                prefix = FacebookAppTokens.extract_token_prefix(token)

                cookies_dict = {}
                cookies_string = ""

                if 'session_cookies' in result:
                    for cookie in result['session_cookies']:
                        cookies_dict[cookie['name']] = cookie['value']
                        cookies_string += f"{cookie['name']}={cookie['value']}; "

                return {
                    'token_prefix': prefix,
                    'access_token': token,
                    'cookies': {
                        'dict': cookies_dict,
                        'string': cookies_string.rstrip('; ')
                    }
                }

            return None

        except:
            return None

    def _parse_success_response(self, response_json):
        original_token = response_json.get('access_token')
        original_prefix = FacebookAppTokens.extract_token_prefix(original_token)

        result = {
            'success': True,
            'original_token': {
                'token_prefix': original_prefix,
                'access_token': original_token
            },
            'cookies': {}
        }

        if 'session_cookies' in response_json:
            cookies_dict = {}
            cookies_string = ""
            for cookie in response_json['session_cookies']:
                cookies_dict[cookie['name']] = cookie['value']
                cookies_string += f"{cookie['name']}={cookie['value']}; "
            result['cookies'] = {
                'dict': cookies_dict,
                'string': cookies_string.rstrip('; ')
            }

        if self.convert_token_to:
            result['converted_tokens'] = {}
            for target_app in self.convert_token_to:
                converted = self._convert_token(original_token, target_app)
                if converted:
                    result['converted_tokens'][target_app] = converted

        return result

    def _dismiss_checkpoint(self, cookie_str):
        """Dismiss checkpoint 601051028565049 using cookies directly (fix cookie parsing)"""
        try:
            # Parse cookie string vao dict
            cookie_dict = {}
            for part in cookie_str.split(';'):
                part = part.strip()
                if '=' in part:
                    k, v = part.split('=', 1)
                    cookie_dict[k.strip()] = v.strip()

            headers = {
                'User-Agent': 'Mozilla/5.0 (Linux; Android 15; RMX5020 Build/AP3A.240617.008) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.7258.143 Mobile Safari/537.36',
                'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7',
                'Content-Type': 'application/x-www-form-urlencoded',
                'cache-control': 'max-age=0',
                'sec-ch-ua': '"Not;A=Brand";v="99", "Android WebView";v="139", "Chromium";v="139"',
                'sec-ch-ua-mobile': '?1',
                'sec-ch-ua-platform': '"Android"',
                'origin': 'https://m.facebook.com',
                'upgrade-insecure-requests': '1',
                'sec-fetch-site': 'same-origin',
                'sec-fetch-mode': 'navigate',
                'sec-fetch-user': '?1',
                'sec-fetch-dest': 'document',
                'referer': 'https://m.facebook.com/checkpoint/601051028565049/',
                'accept-language': 'vi-VN,vi;q=0.9,en-US;q=0.8,en;q=0.7',
            }

            # GET checkpoint page de lay fb_dtsg va jazoest
            sess = requests.Session()
            # Dùng cùng proxy với lần đăng nhập của account này (nếu có).
            proxy_config = getattr(self, 'proxy_config', None) or _check_cmt_pick_proxy()
            if proxy_config:
                sess.proxies.update(proxy_config['proxies'])
            dt = sess.get(
                'https://m.facebook.com/checkpoint/601051028565049/',
                headers=headers,
                cookies=cookie_dict,
                timeout=TOOLS_REQUEST_TIMEOUT
            ).text

            if 'checkpoint/1501092823525282' in dt:
                return {'code': 2, 'msg': 'checkpoint_1501'}

            try:
                fb_dtsg = dt.split('name="fb_dtsg" value="')[1].split('"')[0]
                jazoest = dt.split('name="jazoest" value="')[1].split('"')[0]
            except (IndexError, ValueError):
                return {'code': 1, 'msg': 'no_checkpoint_found'}

            data = {
                'jazoest': jazoest,
                'fb_dtsg': fb_dtsg,
            }

            time.sleep(3)

            # POST submit dismiss
            resp = sess.post(
                'https://m.facebook.com/checkpoint/601051028565049/submit/',
                cookies=cookie_dict,
                headers=headers,
                data=data,
                timeout=TOOLS_REQUEST_TIMEOUT
            )

            print(f"[DEBUG] dismiss checkpoint status: {resp.status_code}")
            return {'code': 0, 'msg': 'dismissed'}

        except Exception:
            _log_exception('dismiss_checkpoint error')
            return {'code': -1, 'msg': 'dismiss_failed'}

    def _handle_prefix_only_token(self, result):
        raw_token = result['original_token']['access_token']
        prefix = result['original_token']['token_prefix']
        print(f"[DEBUG] _handle_prefix_only_token - prefix: {prefix}, raw_token len: {len(raw_token)}, equals: {raw_token.strip() == prefix.strip()}")

        if not (prefix and raw_token and raw_token.strip() == prefix.strip()):
            print("[DEBUG] Not prefix-only token, returning original result")
            return result

        cookie_str = result['cookies'].get('string', '')
        if not cookie_str:
            print("[DEBUG] No cookies, returning original result")
            return result

        try:
            print(f"[DEBUG] Prefix-only token, dismissing checkpoint with cookie: {cookie_str[:50]}...")
            dismiss = self._dismiss_checkpoint(cookie_str)
            print(f"[DEBUG] dismiss result: {dismiss}")

            if dismiss['code'] == 0:
                # Dismiss thanh cong, thu login lai
                fb_login2 = FacebookLogin(
                    self.uid_phone_mail, self._plain_password, self.twwwoo2fa,
                    machine_id=self.machine_id,
                    convert_all_tokens=bool(self.convert_token_to)
                )
                retry_result = fb_login2.login()
                if retry_result and retry_result.get('success'):
                    retry_result['unlocked'] = True
                    return retry_result
                else:
                    result['unlock_status'] = 'unlock_ok_but_relogin_failed'
                    result['checkpoint_dismissed'] = True
                    return result
            elif dismiss['code'] == 1:
                # Khong co checkpoint form (co the da dismiss roi)
                result['checkpoint_dismissed'] = True
                return result
            elif dismiss['code'] == 2:
                result['unlock_status'] = 'checkpoint_1501'
                return result
            else:
                result['unlock_status'] = f"dismiss_error_{dismiss['code']}"
                return result
        except Exception:
            _log_exception('_handle_prefix_only_token error')
            result['unlock_error'] = 'Không thể mở khóa checkpoint.'
            return result

    def login(self):
        try:
            response = self.session.post(
                self.API_URL,
                headers=self.headers,
                data=self.data,
                timeout=TOOLS_REQUEST_TIMEOUT
            )
            response_json = response.json()

            if 'access_token' in response_json:
                result = self._parse_success_response(response_json)
                if result.get('success'):
                    result = self._handle_prefix_only_token(result)
                return result

            if 'error' in response_json:
                error_data = response_json.get('error', {}).get('error_data', {})

                if 'login_first_factor' in error_data and 'uid' in error_data:
                    fb_error_msg = response_json['error'].get('error_user_msg', '').lower()
                    fb_error_code = error_data.get('error_code', '')
                    fb_message = response_json['error'].get('message', '').lower()
                    
                    # Kiểm tra loại xác minh
                    is_2fa = '2fa' in fb_error_msg or '407' in str(fb_error_code) or 'two' in fb_error_msg or 'mã 2fa' in fb_message
                    
                    if is_2fa:
                        # Facebook yêu cầu mã 2FA
                        if not self.twwwoo2fa:
                            return {
                                'success': False,
                                'error': 'Tài khoản yêu cầu mã 2FA',
                                'error_user_msg': 'Facebook yêu cầu xác minh 2FA. Vui lòng nhập mã 2FA ở phần thứ 3 (uid|password|2fa_code)'
                            }
                        
                        # Tiến hành xác minh 2FA
                        try:
                            import pyotp
                            twofactor_code = pyotp.TOTP(self.twwwoo2fa).now()
                    
                            data_2fa = {
                                'locale': 'vi_VN',
                                'format': 'json',
                                'email': self.uid_phone_mail,
                                'device_id': self.device_id,
                                'access_token': self.ACCESS_TOKEN,
                                'generate_session_cookies': 'true',
                                'generate_machine_id': '1',
                                'twofactor_code': twofactor_code,
                                'credentials_type': 'two_factor',
                                'error_detail_type': 'button_with_disabled',
                                'first_factor': error_data['login_first_factor'],
                                'password': self.password,
                                'userid': error_data['uid'],
                                'machine_id': self.machine_id
                            }

                            response_2fa = self.session.post(
                                self.API_URL,
                                data=data_2fa,
                                headers=self.headers,
                                timeout=TOOLS_REQUEST_TIMEOUT
                            )
                            response_json_2fa = response_2fa.json()

                            if 'access_token' in response_json_2fa:
                                result = self._parse_success_response(response_json_2fa)
                                if result.get('success'):
                                    result = self._handle_prefix_only_token(result)
                                return result
                            elif 'error' in response_json_2fa:
                                return {
                                    'success': False,
                                    'error': response_json_2fa['error'].get('message', 'Lỗi 2FA'),
                                    'error_user_msg': response_json_2fa['error'].get('error_user_msg')
                                }

                        except ImportError:
                            return {
                                'success': False,
                                'error': 'Cần cài đặt pyotp để sử dụng 2FA'
                            }
                        except Exception:
                            _log_exception('FacebookLogin 2FA error')
                            return {'success': False, 'error': 'Lỗi xác minh 2FA'}
                    else:
                        # Facebook yêu cầu xác minh khác (email/phone hoặc datr)
                        fb_msg = response_json['error'].get('error_user_msg') or response_json['error'].get('message', '')
                        return {
                            'success': False,
                            'error': 'Tài khoản yêu cầu xác minh bổ sung, hãy thêm dãy cookie ở sau',
                            'error_user_msg': f'{fb_msg}'
                        }

                return {
                    'success': False,
                    'error': response_json['error'].get('message', 'Unknown error'),
                    'error_user_msg': response_json['error'].get('error_user_msg')
                }

            return {'success': False, 'error': 'Unknown response format'}

        except requests.Timeout:
            return {'success': False, 'error': 'Yêu cầu đến Facebook bị quá thời gian chờ'}
        except json.JSONDecodeError:
            return {'success': False, 'error': 'Response không phải JSON hợp lệ'}
        except Exception:
            _log_exception('FacebookLogin.login error')
            return {'success': False, 'error': 'Không thể đăng nhập Facebook'}


def parse_input_string(input_str):
    """Parse uid|password[|2fa][|cookie/machine_id][|token], using datr as machine_id."""
    parts = [part.strip() for part in input_str.strip().split("|")]

    if len(parts) < 2:
        raise ValueError('Dữ liệu phải có định dạng uid|password hoặc uid|password|2fa')

    uid_phone_mail = parts[0]
    password = parts[1]

    twwwoo2fa = ""
    machine_id = FacebookLogin.DEFAULT_MACHINE_ID
    cookie_text = ""
    input_token = ""

    if len(parts) >= 3:
        third = parts[2]
        data_parts = parts[2:]

        if len(third) == 32:
            twwwoo2fa = third
            data_parts = parts[3:]

        for segment in data_parts:
            segment = segment.strip().strip(';')
            if not segment:
                continue
            if segment.startswith('EAAAA'):
                input_token = segment
                continue
            if '=' in segment:
                cookie_text = segment
                match = re.search(r'(?:^|;\s*)datr=([^;|]+)', cookie_text, re.IGNORECASE)
                if match:
                    machine_id = match.group(1).strip()
                continue
            if machine_id == FacebookLogin.DEFAULT_MACHINE_ID:
                machine_id = segment

    return uid_phone_mail, password, twwwoo2fa, machine_id, cookie_text, input_token


class FacebookJoinedGroups:
    CACHE_FILE = 'token_cache.json'

    def __init__(self, access_token: str = None):
        self.access_token = access_token
        self.session = requests.Session()
        self.session.verify = True

        self.base_headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36',
            'Accept-Encoding': 'gzip, deflate, br, zstd',
            'Accept-Language': 'vi-VN,vi;q=0.9,fr-FR;q=0.8,fr;q=0.7,en-US;q=0.6,en;q=0.5',
            'sec-ch-ua': '"Google Chrome";v="143", "Chromium";v="143", "Not A(Brand";v="24"',
            'sec-ch-ua-mobile': '?0',
            'sec-ch-ua-platform': '"Windows"',
        }

    def _load_cache(self) -> dict:
        if os.path.exists(self.CACHE_FILE):
            with open(self.CACHE_FILE, 'r') as f:
                return json.load(f)
        return {}

    def _save_cache(self, cache: dict):
        with open(self.CACHE_FILE, 'w') as f:
            json.dump(cache, f, indent=2)

    def _get_token(self, force_new: bool = False) -> str:
        cache = self._load_cache()

        if not force_new and self.access_token in cache:
            return cache[self.access_token]

        url = 'https://adsmanager.facebook.com/adsmanager/manage/campaigns'

        headers = {
            **self.base_headers,
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7',
            'upgrade-insecure-requests': '1',
            'sec-fetch-site': 'none',
            'sec-fetch-mode': 'navigate',
            'sec-fetch-user': '?1',
            'sec-fetch-dest': 'document',
            'priority': 'u=0, i',
        }

        response = safe_request(
            'GET',
            url,
            session=self.session,
            allowed_hosts=CHECK_CMT_ALLOWED_HOSTS,
            allow_http=False,
            headers=headers,
            timeout=30,
            max_redirects=2,
            verify=True,
        )

        match = re.search(r'window\.__accessToken="([^"]+)"', response.text)

        if match:
            token = match.group(1)
            cache[self.access_token] = token
            self._save_cache(cache)
            return token

        return None

    def get(self, uid: str) -> dict:
        if not self.access_token:
            return {'error': 'Không có access token'}

        url = 'https://graph.facebook.com/graphql'
        payload = {
            'q': f'nodes({uid}){{groups{{nodes{{id,name,viewer_post_status,visibility,group_member_profiles{{count}}}}}}}}',
            'access_token': self.access_token
        }

        headers = {
            **self.base_headers,
            'Accept': 'application/json, text/plain, */*',
            'Accept-Encoding': 'gzip, deflate',
            'Origin': 'https://www.facebook.com',
            'Referer': 'https://www.facebook.com',
            'sec-fetch-site': 'same-origin',
            'sec-fetch-mode': 'cors',
            'sec-fetch-dest': 'empty',
            'priority': 'u=1, i',
        }

        try:
            response = self.session.post(url, data=payload, headers=headers, timeout=30, verify=True)
            data = response.json()
            return data
        except Exception:
            _log_exception('FacebookJoinedGroups.get error')
            return {'error': 'Không thể kết nối Facebook Graph API.'}

    def close(self):
        self.session.close()


# ============================================================
# CHECK CMT HELPERS
# ============================================================

CHECK_CMT_COOKIE_TARGET = int(os.getenv('COOKIE_TARGET', '300'))
CHECK_CMT_COOKIE_BOOTSTRAP_TARGET = int(os.getenv('COOKIE_BOOTSTRAP_TARGET', '50'))
CHECK_CMT_COOKIE_FETCH_WORKERS = int(os.getenv('COOKIE_FETCH_WORKERS', '60'))
CHECK_CMT_COOKIE_MIN_THRESHOLD = int(os.getenv('COOKIE_MIN_THRESHOLD', '20'))
CHECK_CMT_MAX_THREADS = 16
CHECK_CMT_FETCH_TIMEOUT = 20
CHECK_CMT_FETCH_RETRIES = 2
CHECK_CMT_MAX_RESPONSE_BYTES = 5 * 1024 * 1024
_CHECK_CMT_EXECUTOR = ThreadPoolExecutor(max_workers=CHECK_CMT_MAX_THREADS, thread_name_prefix='check-cmt')
CHECK_CMT_THREAD_LOCAL = threading.local()
CHECK_CMT_BEST_COOKIE = {'value': ''}
CHECK_CMT_BEST_COOKIE_LOCK = threading.Lock()
CHECK_CMT_COOKIE_POOL = []
CHECK_CMT_COOKIE_POOL_LOCK = threading.Lock()
CHECK_CMT_COOKIE_MANAGER_RUNNING = False
CHECK_CMT_COOKIE_MANAGER_THREAD = None
CHECK_CMT_COOKIE_REFILL_EVENT = threading.Event()
CHECK_CMT_MAX_RETRY_ATTEMPTS = 1
CHECK_CMT_USER_AGENTS = [
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15',
    'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36',
]
CHECK_CMT_ACCEPT_LANGS = [
    'en-US,en;q=0.9',
    'en-GB,en;q=0.9',
    'vi-VN,vi;q=0.9,en;q=0.8',
]
CHECK_CMT_PLATFORMS = ['"Windows"', '"macOS"', '"Linux"']


def _check_cmt_is_admin():
    user = get_auth_user()
    return getattr(user, 'is_authenticated', False) and user.is_admin()


def _check_cmt_get_setting(key, default=None):
    return Setting.get_value(key, default)


def _check_cmt_set_setting(key, value):
    Setting.set_value(key, value)
    db.session.commit()


def _check_cmt_get_price_per_hien():
    raw = _check_cmt_get_setting('check_cmt_price_per_hien', '0.04')
    try:
        return float(raw)
    except (TypeError, ValueError):
        return 0.04


def _check_cmt_get_bot_token():
    return _check_cmt_get_setting('check_cmt_bot_token', '') or ''


def _check_cmt_get_proxy_keys():
    raw = _check_cmt_get_setting('check_cmt_kiotproxy_keys', '') or ''
    keys = []
    seen = set()
    for line in raw.splitlines():
        key = line.strip()
        if not key or key in seen:
            continue
        seen.add(key)
        keys.append(key)
    return keys


def _check_cmt_get_proxy_region():
    region = (_check_cmt_get_setting('check_cmt_kiotproxy_region', CHECK_CMT_KIOT_DEFAULT_REGION) or '').strip().lower()
    return region or CHECK_CMT_KIOT_DEFAULT_REGION


def _check_cmt_kiot_api(path, key, region=None, timeout=30):
    if not key:
        return None
    query = {'key': key}
    if region:
        query['region'] = region
    url = f"{CHECK_CMT_KIOT_API_BASE}{path}?{urlencode(query)}"
    try:
        response = requests.get(url, timeout=timeout, verify=True)
        if response.status_code != 200:
            return None
        return response.json()
    except Exception:
        return None


def _check_cmt_kiot_new_response_is_accepted(data):
    if not isinstance(data, dict):
        return False
    return data.get('success') is True or data.get('error') == 'TIME_TO_CHANGE_INVALID'


def _check_cmt_parse_kiot_proxy(data):
    if not isinstance(data, dict):
        return None
    host = (data.get('host') or data.get('ip') or data.get('proxy_host') or '').strip()
    http_port = str(data.get('httpPort') or data.get('port') or data.get('http_port') or '').strip()
    if host and http_port:
        return f"http://{host}:{http_port}"
    return None


def _check_cmt_get_proxy_pool():
    region = _check_cmt_get_proxy_region()
    keys = _check_cmt_get_proxy_keys()[:10]
    # Do not hold a Neon connection while waiting for proxy rotation/network I/O.
    db.session.close()
    proxy_pool = []
    seen = set()
    deadline = time.monotonic() + CHECK_CMT_PROXY_POOL_BUDGET_SECONDS
    for key in keys:
        remaining = deadline - time.monotonic()
        if remaining <= 1.0:
            break
        new_data = _check_cmt_kiot_api('/proxies/new', key, region=region, timeout=min(10.0, remaining))
        if not _check_cmt_kiot_new_response_is_accepted(new_data):
            continue
        remaining = deadline - time.monotonic()
        if remaining <= 1.0:
            break
        time.sleep(min(2.0, max(0.0, remaining - 1.0)))
        remaining = deadline - time.monotonic()
        if remaining <= 0.5:
            break
        current = _check_cmt_kiot_api('/proxies/current', key, timeout=min(10.0, remaining))
        proxy_url = None
        if current and current.get('data'):
            proxy_url = _check_cmt_parse_kiot_proxy(current.get('data'))
        if not proxy_url or proxy_url in seen:
            continue
        ok_proxy, _ = validate_proxy_url(proxy_url)
        if not ok_proxy:
            continue
        seen.add(proxy_url)
        proxy_pool.append({
            'key': key,
            'proxy_url': proxy_url,
            'proxies': {
                'http': proxy_url,
                'https': proxy_url,
            }
        })
    return proxy_pool


def _check_cmt_pick_proxy(worker_index=0):
    proxy_pool = _check_cmt_get_proxy_pool()
    if not proxy_pool:
        return None
    return proxy_pool[worker_index % len(proxy_pool)]


def _normalize_proxy_config(proxy):
    """Chuẩn hóa proxy do client gửi kèm từng account thành proxy_config.

    Chấp nhận:
      - None / '' -> None (account không dùng proxy, hợp lệ)
      - chuỗi 'http://ip:port' hoặc 'ip:port'
      - dict {'http': ..., 'https': ...} hoặc {'proxy': ...} / {'url': ...}
    Trả về {'proxy_url', 'proxies'} hoặc raise ValueError nếu proxy không hợp lệ/nội bộ.
    """
    if not proxy:
        return None

    proxy_url = None
    if isinstance(proxy, dict):
        if not proxy:
            return None
        proxy_url = (
            proxy.get('http') or proxy.get('https')
            or proxy.get('proxy') or proxy.get('url')
        )
        if not proxy_url:
            raise ValueError('Proxy không hợp lệ')
    elif isinstance(proxy, str):
        proxy_url = proxy
    else:
        raise ValueError('Proxy không hợp lệ')

    proxy_url = str(proxy_url).strip()
    if not proxy_url:
        return None
    if '://' not in proxy_url:
        proxy_url = 'http://' + proxy_url

    ok_proxy, reason = validate_proxy_url(proxy_url)
    if not ok_proxy:
        raise ValueError(reason or 'Proxy không được phép')

    return {
        'proxy_url': proxy_url,
        'proxies': {'http': proxy_url, 'https': proxy_url},
    }


def _check_cmt_get_proxy_settings_payload():
    return {
        'proxy_keys': '\n'.join(_check_cmt_get_proxy_keys()),
        'proxy_region': _check_cmt_get_proxy_region(),
    }


def _check_cmt_get_qq88_settings():
    def _get_value(key, env_key=''):
        value = (_check_cmt_get_setting(key, '') or '').strip()
        if value:
            return value
        return (os.getenv(env_key, '') or '').strip() if env_key else ''

    return {
        'email': _get_value('check_cmt_qq88_email', 'QQ88_EMAIL'),
        'password': _get_value('check_cmt_qq88_password', 'QQ88_PASSWORD'),
        'login_api_key': _get_value('check_cmt_qq88_login_api_key', 'QQ88_LOGIN_API_KEY'),
        'check_api_key': _get_value('check_cmt_qq88_check_api_key', 'QQ88_CHECK_API_KEY'),
    }


def _check_cmt_generate_fp():
    chars = string.ascii_letters + string.digits
    return ''.join(random.choices(chars, k=22))


class _DecompressionLimitError(ValueError):
    pass


def _check_cmt_decompress_bounded(raw, encoding, max_bytes=CHECK_CMT_MAX_DECOMPRESSED_BYTES):
    if encoding == 'zstd':
        if zstd is None:
            return None
        dctx = zstd.ZstdDecompressor()
        out = bytearray()
        with dctx.stream_reader(io.BytesIO(raw)) as reader:
            while True:
                chunk = reader.read(8192)
                if not chunk:
                    break
                if len(out) + len(chunk) > max_bytes:
                    raise _DecompressionLimitError('Decompressed payload exceeds size limit')
                out.extend(chunk)
        return bytes(out)
    if encoding == 'gzip':
        out = bytearray()
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
            while True:
                chunk = gz.read(8192)
                if not chunk:
                    break
                if len(out) + len(chunk) > max_bytes:
                    raise _DecompressionLimitError('Decompressed payload exceeds size limit')
                out.extend(chunk)
        return bytes(out)
    if encoding == 'zlib':
        decomp = zlib.decompressobj()
        out = bytearray()
        for offset in range(0, len(raw), 8192):
            piece = raw[offset:offset + 8192]
            remaining = max_bytes - len(out) + 1
            chunk = decomp.decompress(piece, remaining)
            out.extend(chunk)
            if len(out) > max_bytes or decomp.unconsumed_tail:
                raise _DecompressionLimitError('Decompressed payload exceeds size limit')
        tail = decomp.flush(max_bytes - len(out) + 1)
        out.extend(tail)
        if len(out) > max_bytes:
            raise _DecompressionLimitError('Decompressed payload exceeds size limit')
        return bytes(out)
    if encoding == 'brotli':
        if brotli is None:
            return None
        decomp = brotli.Decompressor()
        out = bytearray()
        for offset in range(0, len(raw), 8192):
            chunk = decomp.process(raw[offset:offset + 8192])
            if len(out) + len(chunk) > max_bytes:
                raise _DecompressionLimitError('Decompressed payload exceeds size limit')
            out.extend(chunk)
        return bytes(out)
    return None


def _check_cmt_decode_json_response(response):
    raw = response.content or b''
    if len(raw) > CHECK_CMT_MAX_RESPONSE_BYTES:
        raise ValueError('Response payload exceeds size limit')
    encoding = (response.headers.get('Content-Encoding') or '').lower()

    def _try_parse(raw_bytes):
        text_value = raw_bytes.decode('utf-8', errors='replace')
        try:
            return json.loads(text_value), text_value
        except Exception:
            return None, text_value

    parsed, text = _try_parse(raw)
    if parsed is not None:
        return {
            'status': response.status_code,
            'json': parsed,
            'text': text,
        }

    candidates = []
    if 'zstd' in encoding or raw.startswith(b'\x28\xb5\x2f\xfd'):
        candidates.append('zstd')
    if 'gzip' in encoding or raw.startswith(b'\x1f\x8b'):
        candidates.append('gzip')
    if 'deflate' in encoding:
        candidates.append('zlib')
    if 'br' in encoding:
        candidates.append('brotli')
    candidates.extend(['zstd', 'gzip', 'zlib', 'brotli'])

    seen = set()
    for candidate in candidates:
        if candidate in seen or not raw:
            continue
        seen.add(candidate)
        try:
            decoded = _check_cmt_decompress_bounded(raw, candidate)
            if decoded is None:
                continue
        except _DecompressionLimitError:
            raise
        except Exception:
            continue

        parsed, text = _try_parse(decoded)
        if parsed is not None or text.strip().startswith(('{', '[')):
            return {
                'status': response.status_code,
                'json': parsed,
                'text': text,
            }

    return {
        'status': response.status_code,
        'json': None,
        'text': text,
    }


def _check_cmt_qq88_login(settings):
    email = (settings or {}).get('email', '').strip()
    password = (settings or {}).get('password', '').strip()
    login_api_key = (settings or {}).get('login_api_key', '').strip()
    if not email or not password or not login_api_key:
        raise ValueError('Chưa cấu hình QQ88')

    headers = {
        'accept': 'application/json, text/plain, */*',
        'accept-encoding': 'gzip, deflate',
        'accept-language': 'vi,vi-VN;q=0.9,en-US;q=0.8,en;q=0.7',
        'api_key': login_api_key,
        'cache-control': 'no-cache',
        'content-type': 'application/json',
        'origin': 'https://qq88.traffic90.com',
        'pragma': 'no-cache',
        'priority': 'u=1, i',
        'referer': 'https://qq88.traffic90.com/',
        'sec-ch-ua': '"Google Chrome";v="149", "Chromium";v="149", "Not)A;Brand";v="24"',
        'sec-ch-ua-mobile': '?0',
        'sec-ch-ua-platform': '"Windows"',
        'sec-fetch-dest': 'empty',
        'sec-fetch-mode': 'cors',
        'sec-fetch-site': 'same-site',
        'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36',
    }
    cookies = {
        '_vid_t': 'LL3LynKxcJc/Vt+02MBOLy8MTHyLwMt2RpAfJ40TEmxCqAhKnFp1YTN+QTXg0xmfcE9n9lYEuf8T+3JHXVdo0EJ0/QjDS1QtaLNsVmg='
    }
    payload = {
        'email': email,
        'password': password,
        'fp': _check_cmt_generate_fp(),
    }

    response = requests.post(
        'https://api-qq88.traffic90.com/api/v1/auth/login',
        headers=headers,
        cookies=cookies,
        json=payload,
        timeout=TOOLS_REQUEST_TIMEOUT,
    )
    result = _check_cmt_decode_json_response(response)
    payload_json = result.get('json') or {}
    data = payload_json.get('data') or {}
    token = data.get('tokens') or data.get('token') or data.get('accessToken') or data.get('access_token')
    if token:
        return token

    message = payload_json.get('message') or payload_json.get('error') or result.get('text') or 'Đăng nhập QQ88 thất bại'
    raise ValueError(f'Đăng nhập QQ88 thất bại: {message[:300]}')


def _check_cmt_qq88_check_link(token, link_url, settings):
    check_api_key = (settings or {}).get('check_api_key', '').strip()
    if not token or not check_api_key or not link_url:
        raise ValueError('Thiếu dữ liệu check QQ88')

    headers = {
        'accept': 'application/json, text/plain, */*',
        'api_key': check_api_key,
        'authorization': f'Bearer {token}',
        'content-type': 'application/json',
        'origin': 'https://qq88.traffic90.com',
        'priority': 'u=1, i',
        'referer': 'https://qq88.traffic90.com/',
        'sec-ch-ua': '"Google Chrome";v="149", "Chromium";v="149", "Not)A;Brand";v="24"',
        'sec-ch-ua-mobile': '?0',
        'sec-ch-ua-platform': '"Windows"',
        'sec-fetch-dest': 'empty',
        'sec-fetch-mode': 'cors',
        'sec-fetch-site': 'same-site',
        'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36',
    }
    response = requests.post(
        'https://api-qq88.traffic90.com/api/v1/link/check-trom-link',
        headers=headers,
        json={'linkUrl': link_url},
        timeout=TOOLS_REQUEST_TIMEOUT,
    )
    return _check_cmt_decode_json_response(response)


def _check_cmt_apply_nop_status(item, check_nop_enabled=False, qq88_token=None, qq88_settings=None):
    item['nop_status'] = 'khong_kiem_tra'
    if not check_nop_enabled:
        return item
    if item.get('error'):
        item['nop_status'] = 'loi'
        return item

    link_url = (item.get('url') or item.get('href') or '').strip()
    if not link_url or not qq88_token:
        item['nop_status'] = 'loi'
        return item

    try:
        result = _check_cmt_qq88_check_link(qq88_token, link_url, qq88_settings or {})
        payload = result.get('json') or {}
        data = payload.get('data')
        if isinstance(data, list) and len(data) > 0:
            item['nop_status'] = 'da_nop'
        elif isinstance(data, list) and len(data) == 0:
            item['nop_status'] = 'chua_nop'
        else:
            item['nop_status'] = 'loi'
    except Exception:
        item['nop_status'] = 'loi'
    return item


def _check_cmt_create_session():
    s = requests.Session()
    s.trust_env = False
    return s


def _check_cmt_get_best_cookie():
    return ''


def _check_cmt_set_best_cookie(cookie_str):
    return None


def _check_cmt_get_facebook_cookies(session=None, max_retries=CHECK_CMT_FETCH_RETRIES):
    owns_session = session is None
    s = session or _check_cmt_create_session()
    headers = {
        "User-Agent": random.choice(CHECK_CMT_USER_AGENTS),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": random.choice(CHECK_CMT_ACCEPT_LANGS),
        "Upgrade-Insecure-Requests": "1",
        "Connection": "keep-alive",
        "Sec-Fetch-Dest": "document",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "none",
        "Sec-Fetch-User": "?1",
    }
    last_exc = None
    try:
        attempts = max(1, int(max_retries or 1))
        for attempt in range(attempts):
            resp = None
            try:
                resp = safe_request(
                    "GET",
                    "https://www.facebook.com/",
                    session=s,
                    allowed_hosts=CHECK_CMT_ALLOWED_HOSTS,
                    allow_http=False,
                    headers=headers,
                    timeout=(8, min(15, CHECK_CMT_FETCH_TIMEOUT)),
                    stream=True,
                    verify=True,
                )
                return "; ".join([f"{c.name}={c.value}" for c in s.cookies])
            except requests.exceptions.RequestException as exc:
                last_exc = exc
                if attempt == attempts - 1:
                    raise
                time.sleep(0.25 * (attempt + 1))
            finally:
                if resp is not None:
                    try:
                        resp.close()
                    except Exception:
                        pass
        raise last_exc
    finally:
        if owns_session:
            try:
                s.close()
            except Exception:
                pass


def _check_cmt_set_cookie_pool(cookies):
    return None


def _check_cmt_get_cookie_pool_snapshot():
    return []


def _check_cmt_cookie_fetch_worker(worker_id, result_queue):
    return None


def _check_cmt_refresh_cookie_pool_direct(target=CHECK_CMT_COOKIE_TARGET):
    return False


def _check_cmt_get_cookie_for_worker(worker_index=0):
    return ''


def _check_cmt_bootstrap_cookie_pool():
    return None


def _check_cmt_add_cookies_to_pool(new_cookies):
    return None


def _check_cmt_fetch_cookies_batch(count):
    return []


def _check_cmt_cookie_manager_loop():
    return None


def _check_cmt_start_cookie_manager():
    return None


def _check_cmt_request_cookie_refill():
    return None


def _check_cmt_ensure_ready():
    return None


def _check_cmt_get_thread_session(worker_index=0):
    session = _check_cmt_create_session()
    cookie = _check_cmt_get_facebook_cookies(session)
    return session, cookie


def _check_cmt_get_headers(path, query, cookie_str):
    return {
        "authority": "www.facebook.com",
        "method": "GET",
        "path": f"{path}?{query}",
        "scheme": "https",
        "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
        "accept-encoding": "gzip, deflate, br",
        "accept-language": "en-US,en;q=0.9",
        "cache-control": "no-cache",
        "cookie": cookie_str,
        "dpr": "1.75",
        "priority": "u=0, i",
        "sec-ch-prefers-color-scheme": "dark",
        "sec-ch-ua": '"Google Chrome";v="147", "Not.A/Brand";v="8", "Chromium";v="147"',
        "sec-ch-ua-full-version-list": '"Google Chrome";v="147.0.7727.56", "Not.A/Brand";v="8.0.0.0", "Chromium";v="147.0.7727.56"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-model": '""',
        "sec-ch-ua-platform": '"Windows"',
        "sec-ch-ua-platform-version": '"19.0.0"',
        "sec-fetch-dest": "document",
        "sec-fetch-mode": "navigate",
        "sec-fetch-site": "same-origin",
        "sec-fetch-user": "?1",
        "upgrade-insecure-requests": "1",
        "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36",
        "viewport-width": "866",
    }


def _check_cmt_decode_response_bytes(raw_bytes, content_encoding, response):
    if len(raw_bytes) > CHECK_CMT_MAX_RESPONSE_BYTES:
        raw_bytes = raw_bytes[:CHECK_CMT_MAX_RESPONSE_BYTES]
    enc = (content_encoding or "").lower()
    if "zstd" in enc and raw_bytes.startswith(b'\x28\xb5\x2f\xfd'):
        decompressed = _check_cmt_decompress_bounded(raw_bytes, 'zstd')
        if decompressed is None:
            raise ValueError('Zstandard decompression unavailable')
        return decompressed.decode("utf-8", errors="replace")
    if "gzip" in enc:
        try:
            decompressed = _check_cmt_decompress_bounded(raw_bytes, 'gzip')
            return decompressed.decode("utf-8", errors="replace")
        except (gzip.BadGzipFile, OSError, zlib.error):
            pass
    if "deflate" in enc:
        try:
            decompressed = _check_cmt_decompress_bounded(raw_bytes, 'zlib')
            return decompressed.decode("utf-8", errors="replace")
        except zlib.error:
            pass
    if "br" in enc and brotli is not None:
        try:
            decompressed = _check_cmt_decompress_bounded(raw_bytes, 'brotli')
            if decompressed is not None:
                return decompressed.decode("utf-8", errors="replace")
        except brotli.error:
            pass
    try:
        return raw_bytes.decode("utf-8", errors="replace")
    except Exception:
        return response.text or ""


def _check_cmt_fetch_text(session, url, headers, max_retries=CHECK_CMT_FETCH_RETRIES):
    last_exc = None
    for attempt in range(max_retries):
        try:
            response = safe_request(
                'GET',
                url,
                session=session,
                allowed_hosts=CHECK_CMT_ALLOWED_HOSTS,
                allow_http=True,
                headers=headers,
                timeout=CHECK_CMT_FETCH_TIMEOUT,
                stream=True,
                verify=True,
            )
            raw_chunks = []
            total_bytes = 0
            try:
                for chunk in response.iter_content(chunk_size=8192):
                    if not chunk:
                        continue
                    raw_chunks.append(chunk)
                    total_bytes += len(chunk)
                    if total_bytes >= CHECK_CMT_MAX_RESPONSE_BYTES:
                        break
            finally:
                try:
                    response.close()
                except Exception:
                    pass
            raw_bytes = b"".join(raw_chunks)
            text = _check_cmt_decode_response_bytes(raw_bytes, response.headers.get("Content-Encoding", ""), response)
            return response, text
        except requests.exceptions.RequestException as exc:
            last_exc = exc
            if attempt == max_retries - 1:
                raise
            time.sleep(0.25 * (attempt + 1))
    raise last_exc


def _check_cmt_extract_comment_data(text_unescaped, comment_id):
    count = text_unescaped.count(comment_id)

    href_pattern = rf'href=["\']([^"\']*(?:\?|&|&amp;)comment_id={re.escape(comment_id)}[^"\']*)["\']'
    href_matches = re.findall(href_pattern, text_unescaped)
    href_result = None
    if href_matches:
        seen = set()
        for href in href_matches:
            if href not in seen:
                seen.add(href)
                href_result = href
                break

    creation_time = None
    creation_ts = None
    _ct_re = re.compile(r'creation_time["\']?\s*:\s*(\d{10})')
    _search_pos = 0
    for _ in range(25):
        _idx = text_unescaped.find(comment_id, _search_pos)
        if _idx < 0:
            break
        _win_start = max(0, _idx - 2200)
        _win_end = min(len(text_unescaped), _idx + len(comment_id) + 2200)
        _m = _ct_re.search(text_unescaped, _win_start, _win_end)
        if _m:
            creation_ts = _m.group(1)
            break
        _search_pos = _idx + len(comment_id)
    if not creation_ts:
        all_times = _ct_re.findall(text_unescaped)
        if all_times:
            creation_ts = all_times[0]
    if creation_ts:
        creation_time = datetime.fromtimestamp(int(creation_ts)).strftime("%d/%m/%Y %H:%M:%S")

    comment_created_time = None
    comment_match = re.search(
        rf'{re.escape(comment_id)}[\s\S]{{0,2200}}?"created_time"\s*:\s*(\d{{10}})|"created_time"\s*:\s*(\d{{10}})[\s\S]{{0,2200}}?{re.escape(comment_id)}',
        text_unescaped
    )
    if comment_match:
        comment_ts = comment_match.group(1) or comment_match.group(2)
        if comment_ts:
            comment_created_time = datetime.fromtimestamp(int(comment_ts)).strftime("%d/%m/%Y %H:%M:%S")

    def _clean_text_fragment(raw_line):
        if not raw_line:
            return ""
        line = re.sub(r"<br\s*/?>", "\n", raw_line, flags=re.IGNORECASE)
        line = re.sub(r"</p\s*>", "\n", line, flags=re.IGNORECASE)
        line = re.sub(r"<[^>]+>", "", line)
        line = html.unescape(line)

        if '\\u' in line:
            try:
                def decode_surrogate(m):
                    try:
                        high = int(m.group(1), 16)
                        low = int(m.group(2), 16)
                        return chr(0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00))
                    except:
                        return m.group(0)
                line = re.sub(r'\\u([Dd][89AaBb][0-9A-Fa-f]{2})\\u([Dd][CcDdEeFf][0-9A-Fa-f]{2})', decode_surrogate, line)

                def decode_single(m):
                    try:
                        return chr(int(m.group(1), 16))
                    except:
                        return m.group(0)
                line = re.sub(r'\\u([0-9A-Fa-f]{4})', decode_single, line)
            except Exception:
                pass

        line = line.replace("\\n", "\n").replace("\\t", " ").replace("\\/", "/")
        line = re.sub(r"\s+", " ", line).strip()
        return line

    comment_content = None

    def find_object_boundaries(text, id_pos):
        brace_count = 0
        start = id_pos
        for i in range(id_pos, -1, -1):
            if text[i] == '}':
                brace_count += 1
            elif text[i] == '{':
                if brace_count == 0:
                    start = i
                    break
                brace_count -= 1

        brace_count = 1
        end = id_pos
        for i in range(start + 1, len(text)):
            if text[i] == '{':
                brace_count += 1
            elif text[i] == '}':
                brace_count -= 1
                if brace_count == 0:
                    end = i + 1
                    break
        return start, end

    def extract_text_from_object(obj_text):
        for pattern in (
            r'"body"\s*:\s*\{\s*"text"\s*:\s*"([^"]*(?:\\.[^"]*)*)"',
            r'"translatable_body"\s*:\s*\{\s*"text"\s*:\s*"([^"]*(?:\\.[^"]*)*)"',
            r'"preferred_body"\s*:\s*\{\s*"text"\s*:\s*"([^"]*(?:\\.[^"]*)*)"',
        ):
            body_match = re.search(pattern, obj_text)
            if not body_match:
                continue
            line = _clean_text_fragment(body_match.group(1))
            if line and line.lower() not in ("không có", "none", "null"):
                return line
        return None

    comment_objects = []
    seen_objects = set()

    for legacy_match in re.finditer(rf'"legacy_fbid"\s*:\s*"{re.escape(comment_id)}"', text_unescaped):
        obj_start, obj_end = find_object_boundaries(text_unescaped, legacy_match.start())
        obj_text = text_unescaped[obj_start:obj_end]
        if obj_text not in seen_objects:
            seen_objects.add(obj_text)
            comment_objects.append(obj_text)

    for id_match in re.finditer(rf'"id"\s*:\s*"{re.escape(comment_id)}"', text_unescaped):
        obj_start, obj_end = find_object_boundaries(text_unescaped, id_match.start())
        obj_text = text_unescaped[obj_start:obj_end]
        if obj_text in seen_objects:
            continue
        if '"body"' not in obj_text and '"translatable_body"' not in obj_text and '"preferred_body"' not in obj_text:
            continue
        seen_objects.add(obj_text)
        comment_objects.append(obj_text)

    for obj_text in comment_objects:
        line = extract_text_from_object(obj_text)
        if line:
            comment_content = line
            break

    if not comment_content:
        attachment_patterns = [
            r'"sticker"',
            r'"attachment_type"\s*:\s*"(photo|video|sticker|animated_image)"',
            r'"media"',
        ]
        for obj_text in comment_objects:
            if any(re.search(pattern, obj_text) for pattern in attachment_patterns):
                comment_content = "[Sticker/Hình ảnh/Video]"
                break

    def _parse_count(raw):
        if not raw:
            return 0
        raw = raw.replace(",", "").strip()
        raw_lower = raw.lower()
        multiplier = 1
        if raw_lower.endswith("k"):
            multiplier = 1000
            raw = raw[:-1]
        elif raw_lower.endswith("m"):
            multiplier = 1000000
            raw = raw[:-1]
        elif raw_lower.endswith("b"):
            multiplier = 1000000000
            raw = raw[:-1]
        try:
            return int(float(raw) * multiplier)
        except (ValueError, TypeError):
            return 0

    def _first_int(patterns, source):
        for p in patterns:
            m = re.search(p, source, re.DOTALL)
            if m:
                return _parse_count(m.group(1))
        return 0

    like_count = _first_int([
        r'"i18n_reaction_count"\s*:\s*"([^"]+)"',
        r'"reaction_count"\s*:\s*\{[^\}]*"count"\s*:\s*(\d+)'
    ], text_unescaped)

    share_count = _first_int([
        r'"i18n_share_count"\s*:\s*"([^"]+)"',
        r'"share_count"\s*:\s*\{[^\}]*"count"\s*:\s*(\d+)'
    ], text_unescaped)

    cmt_count = _first_int([
        r'"comment_rendering_instance"\s*:\s*\{[\s\S]{0,600}?"comments"\s*:\s*\{[\s\S]{0,400}?"total_count"\s*:\s*(\d+)',
        r'"comments_count_summary_renderer"\s*:\s*\{[\s\S]{0,600}?"total_count"\s*:\s*(\d+)',
        r'"total_count"\s*:\s*(\d+)'
    ], text_unescaped)

    total_score = like_count + (cmt_count * 2) + (share_count * 3)

    source_dialect = "foreign"
    title_match = re.search(r"<title>([^<]+)</title>", text_unescaped)
    if title_match:
        title_text = title_match.group(1)
        vi_chars = r"[àáảãạăằắẳẵặâầấẩẫậèéẻẽẹêềếểễệìíỉĩịòóỏõọôồốổỗộơờớởỡợùúủũụưừứửữựỳýỷỹỵđÀÁẢÃẠĂẰẮẲẴẶÂẦẤẨẪẬÈÉẺẼẸÊỀẾỂỄỆÌÍỈĨỊÒÓỎÕỌÔỒỐỔỖỘƠỜỚỞỠỢÙÚỦŨỤƯỪỨỬỮỰỲÝỶỸỴĐ]"
        if re.search(vi_chars, title_text):
            source_dialect = "vi_VN"

    if source_dialect == "foreign":
        all_dialects = re.findall(r'"translatability_for_viewer"\s*:\s*\{\s*"source_dialect"\s*:\s*"([^"]+)"', text_unescaped)
        vi_count = 0
        other_count = 0
        for d in all_dialects:
            if d == "vi_VN":
                vi_count += 1
            else:
                other_count += 1
        if vi_count > other_count:
            source_dialect = "vi_VN"

    return {
        "count": count,
        "href": href_result,
        "creation_time": creation_time,
        "comment_created_time": comment_created_time,
        "comment_content": comment_content,
        "like_count": like_count,
        "share_count": share_count,
        "cmt_count": cmt_count,
        "total_score": total_score,
        "source_dialect": source_dialect,
    }


def _check_cmt_normalize_facebook_url(url):
    parsed = urlparse(url)
    query_dict = parse_qs(parsed.query)
    comment_id = query_dict.get("comment_id", [None])[0]
    if not comment_id:
        return url, None
    if "/story.php" in parsed.path:
        story_fbid = query_dict.get("story_fbid", [None])[0]
        user_id = query_dict.get("id", [None])[0]
        if story_fbid and user_id:
            new_url = f"https://www.facebook.com/permalink.php?story_fbid={story_fbid}&id={user_id}&comment_id={comment_id}"
            return new_url, comment_id
    return url, comment_id


def _check_cmt_is_empty_result(d):
    return (
        not d.get('href')
        and not d.get('comment_content')
        and not d.get('creation_time')
        and not d.get('comment_created_time')
        and d.get('like_count', 0) == 0
        and d.get('share_count', 0) == 0
        and d.get('cmt_count', 0) == 0
    )


def _check_cmt_check_comment(url, fixed_cookie=None, worker_index=0):
    ok_url, reason = validate_external_url(url, allowed_hosts=CHECK_CMT_ALLOWED_HOSTS, allow_http=True)
    if not ok_url:
        return {"error": reason or "URL không hợp lệ"}

    url, comment_id = _check_cmt_normalize_facebook_url(url)
    if not comment_id:
        return {"error": "Không tìm thấy comment_id trong URL"}

    ok_norm, reason_norm = validate_external_url(url, allowed_hosts=CHECK_CMT_ALLOWED_HOSTS, allow_http=True)
    if not ok_norm:
        return {"error": reason_norm or "URL không hợp lệ"}

    session = _check_cmt_create_session()
    cookie_str = _check_cmt_get_facebook_cookies(session)

    parsed = urlparse(url)
    headers = _check_cmt_get_headers(parsed.path, parsed.query, cookie_str)
    response, text = _check_cmt_fetch_text(session, url, headers)

    text_unescaped = html.unescape(text)
    data = _check_cmt_extract_comment_data(text_unescaped, comment_id)

    return {
        "comment_id": comment_id,
        "count": data.get("count", 0),
        "href": data.get("href"),
        "creation_time": data.get("creation_time"),
        "comment_created_time": data.get("comment_created_time"),
        "comment_content": data.get("comment_content"),
        "like_count": data.get("like_count", 0),
        "share_count": data.get("share_count", 0),
        "cmt_count": data.get("cmt_count", 0),
        "total_score": data.get("total_score", 0),
        "source_dialect": data.get("source_dialect"),
    }


def _check_cmt_build_result(url, raw_result):
    item = dict(raw_result or {})
    item['url'] = item.get('href') or url
    item['noi_dung'] = item.get('comment_content') or ''
    item['nop_status'] = item.get('nop_status') or 'khong_kiem_tra'

    comment_created_time = str(item.get('comment_created_time') or '').strip()
    recheck_reason = str(item.get('recheck_reason') or '').strip()

    if item.get('error'):
        item['trang_thai'] = 'Lỗi'
        item['recheck_reason'] = str(item.get('error') or 'Lỗi kết nối').strip()
    elif comment_created_time:
        item['trang_thai'] = 'Hiện'
        item['recheck_reason'] = ''
    elif _check_cmt_is_empty_result(item):
        item['trang_thai'] = 'Cần check lại'
        item['recheck_reason'] = recheck_reason or 'Facebook không trả về dữ liệu (có thể bị giới hạn tạm thời)'
    else:
        item['trang_thai'] = 'Ẩn'
        item['recheck_reason'] = ''

    return item


def _check_cmt_set_status(result):
    return _check_cmt_build_result(result.get('url', ''), result)


def _check_cmt_fallback_result(url, message='Lỗi kết nối'):
    return {
        'url': url,
        'href': None,
        'comment_created_time': None,
        'count': 0,
        'error': message,
        'creation_time': None,
        'comment_content': None,
        'like_count': 0,
        'share_count': 0,
        'cmt_count': 0,
        'total_score': 0,
        'source_dialect': None,
    }


def _check_cmt_run_one(url, worker_index=0, check_nop_enabled=False, qq88_token=None, qq88_settings=None, proxy_pool=None):
    ok_url, reason = validate_external_url(url, allowed_hosts=CHECK_CMT_ALLOWED_HOSTS, allow_http=True)
    if not ok_url:
        item = _check_cmt_build_result(url, _check_cmt_fallback_result(url, reason or 'URL không hợp lệ'))
        return _check_cmt_apply_nop_status(item, check_nop_enabled=check_nop_enabled, qq88_token=qq88_token, qq88_settings=qq88_settings)

    proxy_config = None
    if proxy_pool:
        proxy_config = proxy_pool[worker_index % len(proxy_pool)]
    proxies = proxy_config['proxies'] if proxy_config else None
    try:
        item = _check_cmt_build_result(url, facebook_check_comment(url, proxies=proxies))
    except Exception:
        _log_exception('check-cmt failed for url=%s', url)
        item = _check_cmt_build_result(url, _check_cmt_fallback_result(url, 'Lỗi kết nối'))
    return _check_cmt_apply_nop_status(item, check_nop_enabled=check_nop_enabled, qq88_token=qq88_token, qq88_settings=qq88_settings)


def _check_cmt_save_results(results, session_id=''):
    now = datetime.utcnow()
    for item in results:
        result_text = item.get('comment_content') or ''
        if not result_text:
            status = item.get('trang_thai') or ''
            reason = str(item.get('recheck_reason') or '').strip()
            if status == 'Cần check lại' and reason:
                result_text = f'Lý do: {reason}'
            elif status == 'Lỗi':
                err_msg = str(item.get('error') or reason or '').strip()
                if err_msg:
                    result_text = f'Lỗi: {err_msg}'
        db.session.add(CheckCommentHistory(
            user_id=current_user.id,
            session_id=session_id or None,
            url=item.get('url', ''),
            result_text=result_text,
            status=item.get('trang_thai') or '',
            comment_time=item.get('comment_created_time') or '',
            checked_at=now,
        ))
    db.session.commit()


@tools_bp.route('/')
def index():
    """Trang chủ tiện ích - danh sách công cụ"""
    return render_template(
        'tools/tools.html',
        tools=_build_tools_catalog(),
        is_tools_admin=current_user.is_authenticated and current_user.is_admin(),
        **_get_tools_page_context(),
    )


def _tools_admin_redirect():
    next_page = (request.form.get('next') or '').strip()
    if next_page == 'admin_tools':
        return url_for('admin.tools_management')
    return url_for('tools.index')


@tools_bp.route('/admin/toggle-tool', methods=['POST'])
@login_required
def toggle_tool_enabled():
    next_url = _tools_admin_redirect()
    if not current_user.is_admin():
        flash('Bạn không có quyền thực hiện thao tác này.', 'danger')
        return redirect(next_url)

    tool_key = (request.form.get('tool_key') or '').strip()
    enabled_raw = (request.form.get('enabled') or '').strip()

    if tool_key not in TOOL_CATALOG_BY_KEY:
        flash('Công cụ không hợp lệ.', 'danger')
        return redirect(next_url)

    enabled = enabled_raw == '1'
    Setting.set_value(_get_tool_setting_key(tool_key), '1' if enabled else '0')

    try:
        db.session.commit()
        flash(
            f"Đã {'bật' if enabled else 'tắt'} công cụ {TOOL_CATALOG_BY_KEY[tool_key]['title']}.",
            'success'
        )
    except Exception:
        db.session.rollback()
        flash('Không thể lưu trạng thái công cụ.', 'danger')

    return redirect(next_url)


@tools_bp.route('/get-cookie-token')
def get_cookie_token():
    """Trang Get Cookie|Token - Đăng nhập Facebook lấy Token và Cookie"""
    return render_template('tools/get_cookie_token.html', **_get_tools_page_context('get_cookie_token'))


def _create_get_cookie_token_run(mode, total_count):
    run = GetCookieTokenRun(
        user_id=get_auth_user().id,
        mode=mode,
        total_count=max(0, int(total_count or 0)),
        status='completed',
    )
    db.session.add(run)
    db.session.flush()
    run_id = run.id
    db.session.commit()
    # External login helpers may close the scoped session. Keep only a scalar
    # across network calls, never an ORM instance expired by commit.
    return run_id


def _append_get_cookie_token_run_item(run_id, account_label, status, message=''):
    run = db.session.get(GetCookieTokenRun, run_id)
    if run is None:
        raise RuntimeError('Tool history run no longer exists.')
    db.session.add(GetCookieTokenRunItem(
        run_id=run_id,
        account_label=(account_label or '')[:255] or None,
        status='success' if status == 'success' else 'failed',
        message=message or None,
    ))
    if status == 'success':
        run.success_count = int(run.success_count or 0) + 1
    else:
        run.failed_count = int(run.failed_count or 0) + 1


def _bulk_cookie_token_uid_is_from_shop(uid):
    normalized_uid = str(uid or '').strip()
    if not normalized_uid.isdigit():
        return False
    return normalized_uid in comment_console_tool.get_sold_catalog_uids([normalized_uid])


@tools_bp.route('/api/get-cookie-token', methods=['POST'])
@login_or_api_key_required
def api_get_cookie_token():
    """API đăng nhập Facebook và lấy Token/Cookie"""
    run = None
    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({'success': False, 'message': 'Dữ liệu JSON không hợp lệ'}), 400
        compact = data.get('compact') is True
        mode = 'bulk' if compact else 'single'

        # Hỗ trợ 2 định dạng:
        #  1) Mảng accounts: [{"input_str": "...", "proxy": "..."}] — proxy tùy chọn
        #     theo TỪNG account (có thể có hoặc không). Endpoint xử lý 1 acc/lần
        #     (tool loop từng account) nên lấy phần tử đầu tiên.
        #  2) Cũ: input_str (+ proxy) ở top-level.
        account_proxy = None
        accounts_payload = data.get('accounts')
        if isinstance(accounts_payload, list) and accounts_payload:
            first = accounts_payload[0] or {}
            if isinstance(first, dict):
                raw_in = first.get('input_str') if first.get('input_str') is not None else first.get('data')
                input_str = raw_in.strip() if isinstance(raw_in, str) else ''
                account_proxy = first.get('proxy')
            elif isinstance(first, str):
                input_str = first.strip()
            else:
                return jsonify({'success': False, 'message': 'Dữ liệu tài khoản không hợp lệ'}), 400
        else:
            raw_in = data.get('input_str')
            input_str = raw_in.strip() if isinstance(raw_in, str) else ''
            account_proxy = data.get('proxy')

        if not input_str:
            return jsonify({'success': False, 'message': 'Vui lòng nhập dữ liệu (UID|mật khẩu hoặc UID|mật khẩu|2FA)'}), 400

        if account_proxy is not None and str(account_proxy).strip():
            try:
                _normalize_proxy_config(account_proxy)
            except ValueError:
                return jsonify({'success': False, 'message': 'Cấu hình proxy không hợp lệ hoặc không được phép.'}), 400

        # "Dùng proxy" từ giao diện: client đã chia đều proxy/key theo từng account
        # (round-robin) và gửi 1 mục cho request này. Khi bật thì BẮT BUỘC chạy qua
        # proxy, không bao giờ rơi về chạy trực tiếp.
        if data.get('use_proxy') is True:
            proxy_entry = data.get('proxy_entry')
            proxy_entry = proxy_entry.strip() if isinstance(proxy_entry, str) else ''
            if not proxy_entry or len(proxy_entry) > 512:
                return jsonify({'success': False, 'message': 'Đã bật Dùng proxy nhưng thiếu key KiotProxy hoặc proxy.'}), 400
            if str(data.get('proxy_mode') or '').strip().lower() == 'static':
                resolved_proxy = comment_console_tool.parse_static_proxy_line(proxy_entry)
                if not resolved_proxy:
                    return jsonify({'success': False, 'message': 'Proxy không hợp lệ. Dùng ip:port hoặc ip:port:user:pass.'}), 400
            else:
                kiot_result = comment_console_tool.kiot_current_proxy_result(
                    proxy_entry, timeout=20, create_if_missing=True,
                )
                resolved_proxy = kiot_result.get('proxy_url') if isinstance(kiot_result, dict) else None
                if not resolved_proxy:
                    reason = (kiot_result or {}).get('error') if isinstance(kiot_result, dict) else ''
                    return jsonify({
                        'success': False,
                        'message': f"Không lấy được proxy từ key KiotProxy{': ' + str(reason) if reason else ''}",
                    }), 400
            try:
                _normalize_proxy_config(resolved_proxy)
            except ValueError:
                return jsonify({'success': False, 'message': 'Proxy không hợp lệ hoặc không được phép.'}), 400
            account_proxy = resolved_proxy

        input_lines = [line.strip() for line in input_str.splitlines() if line.strip()]
        run = _create_get_cookie_token_run(mode, len(input_lines) or 1)

        # Parse input string
        try:
            uid_phone_mail, password, twwwoo2fa, machine_id, input_cookie_text, input_token = parse_input_string(input_str)
        except ValueError as ve:
            return jsonify({'success': False, 'message': str(ve)}), 400

        user = get_auth_user()
        is_vip = bool(user and _is_user_tool_vip(user.id, 'get_cookie_token'))
        if compact and not user.is_admin() and not is_vip and not _bulk_cookie_token_uid_is_from_shop(uid_phone_mail):
            message = 'UID đã mua trong shop mới được xử lý. Hãy dùng Lấy 1 tài khoản đối với acc mua bên khác'
            _append_get_cookie_token_run_item(run, uid_phone_mail, 'failed', message)
            db.session.commit()
            return jsonify({'success': False, 'message': message}), 400

        if check_single_uid_live(uid_phone_mail) != 'live':
            message = 'Acc đã die'
            _append_get_cookie_token_run_item(run, uid_phone_mail, 'failed', message)
            db.session.commit()
            return jsonify({'success': False, 'message': message}), 400

        has_input_datr_cookie = bool(re.search(r'(?:^|;\s*)datr=', input_cookie_text, re.IGNORECASE))
        has_input_original_token = input_token.startswith('EAAAAU') and len(input_token) > 6

        # Login
        fb_login = FacebookLogin(
            uid_phone_mail=uid_phone_mail,
            password=password,
            twwwoo2fa=twwwoo2fa,
            machine_id=machine_id if machine_id else None,
            convert_all_tokens=not compact,
            proxy=account_proxy
        )

        input_dismiss_result = None
        if has_input_datr_cookie:
            input_dismiss_result = fb_login._dismiss_checkpoint(input_cookie_text)

        result = fb_login.login()

        if result['success']:
            response_data = {
                'success': True,
                'original_token': result['original_token'],
                'cookies_string': result['cookies'].get('string', ''),
            }

            # Include unlock status info
            if result.get('unlocked'):
                response_data['unlocked'] = True
            if result.get('unlock_status'):
                response_data['unlock_status'] = result['unlock_status']
            if result.get('unlock_error'):
                response_data['unlock_error'] = result['unlock_error']
            if input_dismiss_result:
                if input_dismiss_result.get('code') in (0, 1):
                    response_data['unlocked'] = True
                    response_data['checkpoint_dismissed'] = True
                elif input_dismiss_result.get('code') == 2:
                    response_data['unlock_status'] = 'checkpoint_1501'
                else:
                    response_data['unlock_status'] = f"dismiss_error_{input_dismiss_result.get('code')}"

            # Bulk mode only needs the original EAAAAU token and cookie.
            if compact:
                account_label = input_lines[0].split('|')[0].strip() if input_lines else uid_phone_mail
                original_token = response_data.get('original_token', {}).get('access_token', '') or ''
                cookies_string = response_data.get('cookies_string', '') or ''
                is_success = bool(original_token.startswith('EAAAAU') and len(original_token) > 6 and cookies_string)

                should_retry_after_dismiss = False
                if cookies_string and original_token.startswith('EAAAAU') and not response_data.get('checkpoint_dismissed'):
                    dismiss_result = fb_login._dismiss_checkpoint(cookies_string)
                    if dismiss_result.get('code') == 0:
                        should_retry_after_dismiss = True
                    elif dismiss_result.get('code') == 1:
                        response_data['checkpoint_dismissed'] = True
                    elif dismiss_result.get('code') == 2:
                        response_data['unlock_status'] = 'checkpoint_1501'
                    else:
                        response_data['unlock_status'] = f"dismiss_error_{dismiss_result.get('code')}"

                if should_retry_after_dismiss or (not is_success and result.get('checkpoint_dismissed')):
                    fb_login2 = FacebookLogin(
                        uid_phone_mail=uid_phone_mail,
                        password=password,
                        twwwoo2fa=twwwoo2fa,
                        machine_id=machine_id,
                        convert_all_tokens=False,
                        proxy=account_proxy
                    )
                    retry_result = fb_login2.login()
                    if retry_result.get('success'):
                        response_data['original_token'] = retry_result['original_token']
                        response_data['cookies_string'] = retry_result['cookies'].get('string', cookies_string)
                        response_data['unlocked'] = True
                        response_data['checkpoint_dismissed'] = True
                        original_token = response_data.get('original_token', {}).get('access_token', '') or ''
                        cookies_string = response_data.get('cookies_string', '') or ''
                        is_success = bool(original_token.startswith('EAAAAU') and len(original_token) > 6 and cookies_string)
                    elif should_retry_after_dismiss:
                        response_data['checkpoint_dismissed'] = True
                        response_data['unlock_status'] = 'unlock_ok_but_relogin_failed'

                if (
                    not is_success
                    and has_input_original_token
                    and input_dismiss_result
                    and input_dismiss_result.get('code') in (0, 1)
                ):
                    response_data['original_token'] = {
                        'token_prefix': FacebookAppTokens.extract_token_prefix(input_token),
                        'access_token': input_token,
                    }
                    response_data['cookies_string'] = input_cookie_text
                    response_data['unlocked'] = True
                    response_data['checkpoint_dismissed'] = True
                    original_token = input_token
                    cookies_string = input_cookie_text
                    is_success = True

                _append_get_cookie_token_run_item(
                    run,
                    account_label,
                    'success' if is_success else 'failed',
                    'Lấy cookie/token thành công' if is_success else 'Không lấy được Cookie hoặc token gốc EAAAAU đầy đủ'
                )
                db.session.commit()
                return jsonify(response_data), 200

            # Neu co token day du nhung convert that bai, thu dismiss checkpoint roi convert lai
            has_full_token = (
                result.get('original_token', {}).get('access_token', '') !=
                result.get('original_token', {}).get('token_prefix', '')
            )
            no_converted = not result.get('converted_tokens')
            if has_full_token and no_converted and not result.get('unlocked'):
                cookie_str = result['cookies'].get('string', '')
                if cookie_str:
                    try:
                        print(f"[DEBUG] Full token but no convert, dismissing checkpoint with cookie...")
                        dismiss_result = fb_login._dismiss_checkpoint(cookie_str)
                        print(f"[DEBUG] dismiss result: {dismiss_result}")

                        # Sau khi dismiss, thu convert lai
                        converted_tokens = {}
                        original_token = result['original_token']['access_token']
                        for target_app in FacebookAppTokens.get_all_app_keys():
                            cv = fb_login._convert_token(original_token, target_app)
                            if cv:
                                converted_tokens[target_app] = {
                                    'token_prefix': cv['token_prefix'],
                                    'access_token': cv['access_token'],
                                    'cookies_string': cv['cookies'].get('string', '')
                                }
                        if converted_tokens:
                            response_data['converted_tokens'] = converted_tokens
                            response_data['unlocked'] = True
                    except Exception as e:
                        print(f"[DEBUG] dismiss for convert retry failed: {e}")

            # Neu checkpoint da bi dismiss nhung token van la prefix, thu login lai voi cookies moi
            if result.get('checkpoint_dismissed') and result.get('cookies', {}).get('string'):
                new_cookies = result['cookies']['string']
                print(f"[DEBUG] checkpoint_dismissed - new_cookies: {new_cookies[:50]}...")
                # Thu convert token voi cookies moi
                converted = None
                for target_app in ['FB_ANDROID', 'MESSENGER_ANDROID', 'FB_LITE', 'MESSENGER_LITE',
                                   'ADS_MANAGER_ANDROID', 'PAGES_MANAGER_ANDROID']:
                    print(f"[DEBUG] Trying convert to {target_app}...")
                    converted = fb_login._convert_token(
                        result['original_token']['access_token'],
                        target_app
                    )
                    print(f"[DEBUG] Convert result: {'SUCCESS' if converted else 'FAILED'}")
                    if converted:
                        print(f"[DEBUG] Got token prefix: {converted['token_prefix']}")
                        response_data['original_token'] = {
                            'token_prefix': converted['token_prefix'],
                            'access_token': converted['access_token']
                        }
                        response_data['cookies_string'] = converted['cookies']['string']
                        response_data['unlocked'] = True
                        response_data['checkpoint_dismissed'] = True
                        # Convert cac token con lai
                        response_data['converted_tokens'] = {}
                        for app_key in ['FB_ANDROID', 'MESSENGER_ANDROID', 'FB_LITE', 'MESSENGER_LITE',
                                        'ADS_MANAGER_ANDROID', 'PAGES_MANAGER_ANDROID']:
                            if app_key == target_app:
                                continue
                            cv = fb_login._convert_token(converted['access_token'], app_key)
                            if cv:
                                response_data['converted_tokens'][app_key] = {
                                    'token_prefix': cv['token_prefix'],
                                    'access_token': cv['access_token'],
                                    'cookies_string': cv['cookies']['string']
                                }
                        break
                if not converted:
                    print("[DEBUG] Convert failed, trying full re-login...")
                    # Thu login lai hoan toan
                    fb_login2 = FacebookLogin(
                        uid_phone_mail=uid_phone_mail,
                        password=password,
                        twwwoo2fa=twwwoo2fa,
                        machine_id=machine_id,
                        convert_all_tokens=True,
                        proxy=account_proxy
                    )
                    retry_result = fb_login2.login()
                    if retry_result.get('success'):
                        response_data['original_token'] = retry_result['original_token']
                        response_data['cookies_string'] = retry_result['cookies'].get('string', new_cookies)
                        response_data['unlocked'] = True
                        response_data['checkpoint_dismissed'] = True
                        if retry_result.get('converted_tokens'):
                            response_data['converted_tokens'] = {}
                            for app_key, token_data in retry_result['converted_tokens'].items():
                                response_data['converted_tokens'][app_key] = {
                                    'token_prefix': token_data['token_prefix'],
                                    'access_token': token_data['access_token'],
                                    'cookies_string': token_data['cookies'].get('string', '')
                                }
                    else:
                        print(f"[DEBUG] Full re-login failed: {retry_result}")
                        response_data['checkpoint_dismissed'] = True

            # Include converted tokens
            if 'converted_tokens' in result and result['converted_tokens']:
                response_data['converted_tokens'] = {}
                for app_key, token_data in result['converted_tokens'].items():
                    response_data['converted_tokens'][app_key] = {
                        'token_prefix': token_data['token_prefix'],
                        'access_token': token_data['access_token'],
                        'cookies_string': token_data['cookies'].get('string', '')
                    }

            account_label = input_lines[0].split('|')[0].strip() if input_lines else uid_phone_mail
            _append_get_cookie_token_run_item(run, account_label, 'success', 'Lấy cookie/token thành công')
            db.session.commit()
            return jsonify(response_data), 200
        else:
            account_label = input_lines[0].split('|')[0].strip() if input_lines else uid_phone_mail
            if has_input_datr_cookie:
                dismiss_result = input_dismiss_result or fb_login._dismiss_checkpoint(input_cookie_text)
                if dismiss_result.get('code') in (0, 1):
                    fb_login2 = FacebookLogin(
                        uid_phone_mail=uid_phone_mail,
                        password=password,
                        twwwoo2fa=twwwoo2fa,
                        machine_id=machine_id,
                        convert_all_tokens=not compact,
                        proxy=account_proxy
                    )
                    retry_result = fb_login2.login()
                    if retry_result.get('success'):
                        original_token = retry_result.get('original_token', {}).get('access_token', '') or ''
                        cookies_string = retry_result.get('cookies', {}).get('string', '') or ''
                        is_success = bool(original_token.startswith('EAAAAU') and len(original_token) > 6 and cookies_string)
                        response_data = {
                            'success': True,
                            'original_token': retry_result['original_token'],
                            'cookies_string': cookies_string,
                            'unlocked': True,
                            'checkpoint_dismissed': True,
                        }
                        if retry_result.get('converted_tokens'):
                            response_data['converted_tokens'] = {}
                            for app_key, token_data in retry_result['converted_tokens'].items():
                                response_data['converted_tokens'][app_key] = {
                                    'token_prefix': token_data['token_prefix'],
                                    'access_token': token_data['access_token'],
                                    'cookies_string': token_data['cookies'].get('string', '')
                                }
                        _append_get_cookie_token_run_item(
                            run,
                            account_label,
                            'success' if is_success else 'failed',
                            'Lấy cookie/token thành công' if is_success else 'Không lấy được Cookie hoặc token gốc EAAAAU đầy đủ'
                        )
                        db.session.commit()
                        return jsonify(response_data), 200
                    result['unlock_status'] = 'unlock_ok_but_relogin_failed'
                    if has_input_original_token:
                        response_data = {
                            'success': True,
                            'original_token': {
                                'token_prefix': FacebookAppTokens.extract_token_prefix(input_token),
                                'access_token': input_token,
                            },
                            'cookies_string': input_cookie_text,
                            'unlocked': True,
                            'checkpoint_dismissed': True,
                        }
                        _append_get_cookie_token_run_item(run, account_label, 'success', 'Đã dismiss checkpoint và dùng token gốc từ đầu vào')
                        db.session.commit()
                        return jsonify(response_data), 200
                else:
                    result['unlock_status'] = f"dismiss_error_{dismiss_result.get('code')}"
            if has_input_datr_cookie and result.get('error') == 'Tài khoản yêu cầu xác minh bổ sung, hãy thêm dãy cookie ở sau':
                result['error'] = 'Tài khoản yêu cầu xác minh bổ sung, đã thử unlock dismiss bằng cookie datr nhưng chưa lấy được token mới'

            _append_get_cookie_token_run_item(run, account_label, 'failed', result.get('error_user_msg') or result.get('error') or 'Đăng nhập thất bại')
            db.session.commit()
            return jsonify({
                'success': False,
                'message': result.get('error', 'Đăng nhập thất bại'),
                'error_user_msg': result.get('error_user_msg'),
                'unlock_status': result.get('unlock_status')
            }), 400

    except FacebookPasswordEncryptionError as exc:
        db.session.rollback()
        if run is not None:
            try:
                _append_get_cookie_token_run_item(run, uid_phone_mail, 'failed', str(exc))
                db.session.commit()
            except Exception:
                db.session.rollback()
        return jsonify({'success': False, 'message': str(exc)}), exc.status_code
    except Exception:
        try:
            from flask import current_app, has_app_context
            if has_app_context():
                current_app.logger.exception('api_get_cookie_token failed')
        except Exception:
            pass
        run_id = run
        db.session.rollback()
        if run_id is not None:
            try:
                persisted_run = GetCookieTokenRun.query.get(run_id)
                if persisted_run is not None:
                    persisted_run.failed_count = max(1, int(persisted_run.failed_count or 0))
                    persisted_run.status = 'failed'
                    db.session.commit()
            except Exception:
                db.session.rollback()
        return jsonify({'success': False, 'message': 'Đã xảy ra lỗi khi xử lý yêu cầu.'}), 500


@tools_bp.route('/api/get-cookie-token/history', methods=['GET'])
@login_or_api_key_required
def api_get_cookie_token_history():
    from_date = request.args.get('from_date', '').strip()
    to_date = request.args.get('to_date', '').strip()

    query = GetCookieTokenRun.query.filter_by(user_id=get_auth_user().id)

    if from_date:
        try:
            df_date = datetime.strptime(from_date, '%Y-%m-%d').date()
            start_utc, _ = vn_date_range_to_utc(df_date, None)
            if start_utc:
                query = query.filter(GetCookieTokenRun.created_at >= start_utc)
        except ValueError:
            pass
    if to_date:
        try:
            dt_date = datetime.strptime(to_date, '%Y-%m-%d').date()
            _, end_utc = vn_date_range_to_utc(None, dt_date)
            if end_utc:
                query = query.filter(GetCookieTokenRun.created_at < end_utc)
        except ValueError:
            pass

    from app.utils.datetime_utils import format_vn_datetime, format_vn_iso
    rows = query.order_by(GetCookieTokenRun.created_at.desc()).limit(100).all()
    sessions = [{
        'id': row.id,
        'mode': row.mode,
        'status': row.status,
        'total_count': int(row.total_count or 0),
        'success_count': int(row.success_count or 0),
        'failed_count': int(row.failed_count or 0),
        'created_at': format_vn_datetime(row.created_at, with_seconds=False) if row.created_at else '',
        'created_at_iso': format_vn_iso(row.created_at) if row.created_at else '',
    } for row in rows]
    return jsonify({'sessions': sessions})


@tools_bp.route('/api/get-cookie-token/history/details/<int:run_id>', methods=['GET'])
@login_or_api_key_required
def api_get_cookie_token_history_details(run_id):
    from app.utils.datetime_utils import format_vn_datetime, format_vn_iso

    run = GetCookieTokenRun.query.filter_by(id=run_id, user_id=get_auth_user().id).first_or_404()
    rows = GetCookieTokenRunItem.query.filter_by(run_id=run.id).order_by(GetCookieTokenRunItem.id.asc()).all()
    details = [{
        'id': row.id,
        'account_label': row.account_label,
        'status': row.status,
        'message': row.message,
        'created_at': format_vn_datetime(row.created_at, with_seconds=False) if row.created_at else '',
        'created_at_iso': format_vn_iso(row.created_at) if row.created_at else '',
    } for row in rows]
    return jsonify({
        'run': {
            'id': run.id,
            'mode': run.mode,
            'status': run.status,
            'total_count': int(run.total_count or 0),
            'success_count': int(run.success_count or 0),
            'failed_count': int(run.failed_count or 0),
            'created_at': format_vn_datetime(run.created_at, with_seconds=False) if run.created_at else '',
            'created_at_iso': format_vn_iso(run.created_at) if run.created_at else '',
        },
        'details': details,
    })


@tools_bp.route('/chat-ai', methods=['POST'])
@login_required
def chat_ai():
    """API chat AI cho trang tools"""
    limited = _check_tool_rate_limit(bucket='tools', suffix='chat_ai')
    if limited is not None:
        return limited

    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({'success': False, 'message': 'Dữ liệu JSON không hợp lệ'}), 400

        raw_message = data.get('message')
        if raw_message is None:
            raw_message = ''
        if not isinstance(raw_message, str):
            return jsonify({'success': False, 'message': 'Nội dung tin nhắn không hợp lệ'}), 400
        message = raw_message.strip()
        if not message:
            return jsonify({'success': False, 'message': 'Vui lòng nhập nội dung'}), 400
        if len(message) > CHAT_AI_MAX_MESSAGE_CHARS:
            return jsonify({'success': False, 'message': f'Nội dung tối đa {CHAT_AI_MAX_MESSAGE_CHARS} ký tự'}), 400

        history = data.get('history')
        if history is None:
            history = []
        if not isinstance(history, list):
            return jsonify({'success': False, 'message': 'Lịch sử hội thoại không hợp lệ'}), 400
        if len(history) > CHAT_AI_MAX_HISTORY_ITEMS:
            return jsonify({'success': False, 'message': f'Lịch sử tối đa {CHAT_AI_MAX_HISTORY_ITEMS} lượt'}), 400

        requested_max_tokens = data.get('max_tokens')
        max_tokens = CHAT_AI_MAX_TOKENS
        if requested_max_tokens is not None:
            if isinstance(requested_max_tokens, bool) or not isinstance(requested_max_tokens, int):
                return jsonify({'success': False, 'message': 'max_tokens không hợp lệ'}), 400
            max_tokens = max(1, min(CHAT_AI_MAX_TOKENS, requested_max_tokens))

        auth_token = (os.getenv('ANTHROPIC_AUTH_TOKEN') or os.getenv('ANTHROPIC_API_KEY') or '').strip()
        base_url = (os.getenv('ANTHROPIC_BASE_URL') or 'https://api.anthropic.com').strip().rstrip('/')
        model = (os.getenv('ANTHROPIC_DEFAULT_OPUS_MODEL') or 'claude-opus-4-6').strip()
        timeout_raw = (os.getenv('API_TIMEOUT_MS') or '60000').strip()
        try:
            timeout_ms = max(1000, min(60000, int(timeout_raw)))
        except ValueError:
            timeout_ms = 60000

        if not auth_token:
            return jsonify({'success': False, 'message': 'Tính năng AI chưa được cấu hình.'}), 503

        url = f"{base_url}/v1/messages"
        headers = {
            'Content-Type': 'application/json',
            'anthropic-version': '2023-06-01',
            'x-api-key': auth_token
        }

        if 'api.anthropic.com' not in base_url:
            headers['Authorization'] = f'Bearer {auth_token}'
        messages_payload = []
        for item in history:
            if not isinstance(item, dict):
                return jsonify({'success': False, 'message': 'Lịch sử hội thoại không hợp lệ'}), 400
            role = item.get('role')
            raw_content = item.get('content')
            if raw_content is not None and not isinstance(raw_content, str):
                return jsonify({'success': False, 'message': 'Nội dung lịch sử không hợp lệ'}), 400
            content = (raw_content or '').strip()
            if len(content) > CHAT_AI_MAX_MESSAGE_CHARS:
                return jsonify({'success': False, 'message': f'Mỗi tin nhắn lịch sử tối đa {CHAT_AI_MAX_MESSAGE_CHARS} ký tự'}), 400
            if role in ('user', 'assistant') and content:
                messages_payload.append({'role': role, 'content': content})

        messages_payload.append({'role': 'user', 'content': message})

        payload = {
            'model': model,
            'max_tokens': max_tokens,
            'thinking': {'type': 'adaptive'},
            'messages': messages_payload
        }

        response = requests.post(url, headers=headers, json=payload, timeout=max(1, timeout_ms // 1000), verify=True)

        if response.status_code >= 400:
            return jsonify({'success': False, 'message': 'Lỗi từ dịch vụ AI.'}), response.status_code if response.status_code < 500 else 502

        result = response.json()
        text_parts = []
        for block in result.get('content', []):
            if block.get('type') == 'text' and block.get('text'):
                text_parts.append(block['text'])

        ai_text = '\n\n'.join(text_parts).strip()
        if not ai_text:
            ai_text = 'Không có nội dung phản hồi.'

        return jsonify({'success': True, 'reply': ai_text}), 200

    except requests.Timeout:
        return jsonify({'success': False, 'message': 'Timeout khi gọi AI API'}), 504
    except Exception:
        _log_exception('chat_ai failed')
        return jsonify({'success': False, 'message': 'Không thể xử lý yêu cầu AI.'}), 500


@tools_bp.route('/facebook-tools')
def facebook_tools():
    """Trang công cụ Facebook tổng hợp"""
    return render_template('tools/facebook_tools.html', **_get_tools_page_context())


@tools_bp.route('/random-avatar')
@login_required
def random_avatar():
    """Lấy ảnh random từ this-person-does-not-exist.com"""
    limited = _check_tool_rate_limit(bucket='tools', suffix='random_avatar')
    if limited is not None:
        return limited

    try:
        timestamp = int(time.time() * 1000)
        url = f"https://this-person-does-not-exist.com/new?time={timestamp}&gender=all&age=all&etnic=all"
        allowed_hosts = ('this-person-does-not-exist.com', '*.this-person-does-not-exist.com')

        response = safe_request('GET', url, allowed_hosts=allowed_hosts, allow_http=False, timeout=10, verify=True)

        if response.status_code == 200:
            data = response.json()
            if isinstance(data, dict) and data.get('src'):
                image_url = urljoin('https://this-person-does-not-exist.com/', str(data['src']))
                img_response = safe_request(
                    'GET',
                    image_url,
                    allowed_hosts=allowed_hosts,
                    allow_http=False,
                    timeout=10,
                    stream=True,
                    verify=True,
                )
                try:
                    if img_response.status_code == 200:
                        raw_chunks = []
                        total = 0
                        for chunk in img_response.iter_content(chunk_size=8192):
                            if not chunk:
                                continue
                            total += len(chunk)
                            if total > TOOLS_MAX_UPLOAD_BYTES:
                                return jsonify({'success': False, 'message': 'Ảnh vượt quá giới hạn dung lượng.'}), 400
                            raw_chunks.append(chunk)
                        img_bytes = b''.join(raw_chunks)
                        cleaned_bytes = _validate_and_sanitize_image_bytes(img_bytes, 'jpg')
                        upload_dir = _get_tools_upload_dir()
                        _cleanup_old_tool_uploads(upload_dir)
                        filename = f"upload_{int(current_user.id)}_{uuid.uuid4().hex}.jpg"
                        filepath = safe_join(upload_dir, filename)
                        if not filepath:
                            return jsonify({'success': False, 'message': 'Không thể lưu ảnh.'}), 500
                        with open(filepath, 'wb') as f:
                            f.write(cleaned_bytes)

                        return jsonify({
                            'success': True,
                            'filename': filename,
                            'path': filename,
                            'url': image_url
                        }), 200
                finally:
                    try:
                        img_response.close()
                    except Exception:
                        pass

        return jsonify({'success': False, 'message': 'Không thể lấy ảnh random'}), 500

    except Exception:
        _log_exception('random_avatar failed')
        return jsonify({'success': False, 'message': 'Không thể lấy ảnh random.'}), 500


@tools_bp.route('/facebook-groups', methods=['GET', 'POST'])
@login_required
def facebook_groups():
    """Công cụ lấy nhóm Facebook đã tham gia"""
    if request.method == 'POST':
        limited = _check_tool_rate_limit(bucket='tools', suffix='facebook_groups')
        if limited is not None:
            return limited
        try:
            data = _parse_json_dict()
            if data is None:
                return jsonify({'success': False, 'message': 'Dữ liệu JSON không hợp lệ'}), 400
            access_token = (data.get('access_token') or '').strip() if isinstance(data.get('access_token'), str) else ''
            uid = (data.get('uid') or '').strip() if isinstance(data.get('uid'), str) else ''

            if not access_token or not uid:
                return jsonify({'success': False, 'message': 'Vui lòng nhập đầy đủ thông tin'}), 400

            fb = FacebookJoinedGroups(access_token)
            try:
                result = fb.get(uid)

                if 'error' in result:
                    return jsonify({'success': False, 'message': 'Không thể lấy danh sách nhóm.'}), 400

                return jsonify({'success': True, 'data': result}), 200
            finally:
                fb.close()
        except Exception:
            _log_exception('facebook_groups failed')
            return jsonify({'success': False, 'message': 'Không thể lấy danh sách nhóm.'}), 500

    return render_template('tools/facebook_groups.html', **_get_tools_page_context())


# ============================================================
# Facebook Tools Routes
# ============================================================

_TOOL_UPLOAD_FILENAME_RE = re.compile(r'upload_(\d+)_([0-9a-f]{32})\.(png|jpg|jpeg|gif|webp)')
_POLYGLOT_MARKERS = (b'<script', b'<?php', b'<html', b'<svg', b'javascript:')


class _ToolPathError(ValueError):
    def __init__(self, message, status_code=400):
        super().__init__(message)
        self.status_code = status_code


def _get_tools_upload_dir():
    upload_dir = current_app.config.get('UPLOAD_FOLDER') or os.path.join(current_app.instance_path, 'tool_uploads')
    os.makedirs(upload_dir, exist_ok=True)
    return os.path.abspath(upload_dir)


def _cleanup_old_tool_uploads(upload_dir, max_age_seconds=3600, max_files=200):
    try:
        now = time.time()
        entries = []
        for name in os.listdir(upload_dir):
            if not _TOOL_UPLOAD_FILENAME_RE.fullmatch(name):
                continue
            path = safe_join(upload_dir, name)
            if not path or not os.path.isfile(path):
                continue
            try:
                st = os.stat(path)
            except OSError:
                continue
            if now - st.st_mtime > max_age_seconds:
                try:
                    os.remove(path)
                except OSError:
                    pass
            else:
                entries.append((st.st_mtime, path))
        if len(entries) > max_files:
            entries.sort(key=lambda item: item[0])
            for _, old_path in entries[:-max_files]:
                try:
                    os.remove(old_path)
                except OSError:
                    pass
    except Exception:
        pass


def _validate_image_dimensions(width, height):
    if width < 1 or height < 1 or width > TOOLS_MAX_IMAGE_DIM or height > TOOLS_MAX_IMAGE_DIM:
        raise ValueError('Kích thước ảnh không hợp lệ.')
    if width * height > TOOLS_MAX_IMAGE_PIXELS:
        raise ValueError('Ảnh vượt quá số pixel cho phép.')


def _validate_and_sanitize_image_bytes(raw_bytes, ext):
    if not raw_bytes or len(raw_bytes) > TOOLS_MAX_UPLOAD_BYTES:
        raise ValueError('Dung lượng ảnh không hợp lệ.')

    ext_l = (ext or '').lower()
    if ext_l == 'png':
        if not raw_bytes.startswith(b'\x89PNG\r\n\x1a\n') or len(raw_bytes) < 33:
            raise ValueError('File PNG không hợp lệ.')
        pos = 8
        saw_ihdr = False
        saw_idat = False
        saw_iend = False
        cleaned = bytearray(b'\x89PNG\r\n\x1a\n')
        while pos + 8 <= len(raw_bytes):
            length, ctype = struct.unpack('>I4s', raw_bytes[pos:pos + 8])
            pos += 8
            if length > len(raw_bytes) - pos - 4:
                raise ValueError('Cấu trúc chunk PNG bị hỏng.')
            cdata = raw_bytes[pos:pos + length]
            pos += length
            expected_crc, = struct.unpack('>I', raw_bytes[pos:pos + 4])
            pos += 4
            if (zlib.crc32(ctype + cdata) & 0xFFFFFFFF) != expected_crc:
                raise ValueError('Checksum PNG không hợp lệ.')
            if not saw_ihdr:
                if ctype != b'IHDR' or length != 13:
                    raise ValueError('PNG thiếu IHDR hợp lệ.')
                w, h = struct.unpack('>II', cdata[:8])
                _validate_image_dimensions(w, h)
                saw_ihdr = True
            if ctype == b'IDAT':
                saw_idat = True
            if ctype in (b'IHDR', b'PLTE', b'IDAT', b'tRNS', b'IEND'):
                cleaned.extend(struct.pack('>I4s', length, ctype))
                cleaned.extend(cdata)
                cleaned.extend(struct.pack('>I', expected_crc))
            if ctype == b'IEND':
                saw_iend = True
                break
        if not (saw_ihdr and saw_idat and saw_iend) or pos != len(raw_bytes):
            raise ValueError('File PNG không hợp lệ hoặc chứa dữ liệu dư thừa.')
        result_bytes = bytes(cleaned)

    elif ext_l in ('jpg', 'jpeg'):
        if not raw_bytes.startswith(b'\xff\xd8') or len(raw_bytes) < 12:
            raise ValueError('File JPEG không hợp lệ.')
        pos = 2
        cleaned = bytearray(b'\xff\xd8')
        saw_sof = False
        saw_sos = False
        saw_eoi = False
        while pos < len(raw_bytes):
            if raw_bytes[pos] != 0xFF:
                raise ValueError('Marker JPEG không hợp lệ.')
            while pos < len(raw_bytes) and raw_bytes[pos] == 0xFF:
                pos += 1
            if pos >= len(raw_bytes):
                break
            marker = raw_bytes[pos]
            pos += 1
            if marker == 0xD9:  # EOI
                cleaned.extend(b'\xff\xd9')
                saw_eoi = True
                break
            if marker == 0x00 or (0xD0 <= marker <= 0xD7) or marker == 0x01:
                cleaned.extend(bytes([0xFF, marker]))
                continue
            if pos + 2 > len(raw_bytes):
                raise ValueError('Segment JPEG bị cắt cụt.')
            seg_len, = struct.unpack('>H', raw_bytes[pos:pos + 2])
            if seg_len < 2 or pos + seg_len > len(raw_bytes):
                raise ValueError('Độ dài segment JPEG không hợp lệ.')
            seg_data = raw_bytes[pos + 2:pos + seg_len]
            pos += seg_len

            if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
                if len(seg_data) < 5:
                    raise ValueError('Header SOF JPEG không hợp lệ.')
                h, w = struct.unpack('>HH', seg_data[1:5])
                _validate_image_dimensions(w, h)
                saw_sof = True

            # Strip EXIF/APP1..APP15 and COM metadata segments
            if (0xE1 <= marker <= 0xEF) or marker == 0xFE:
                continue

            cleaned.extend(bytes([0xFF, marker]))
            cleaned.extend(struct.pack('>H', seg_len))
            cleaned.extend(seg_data)

            if marker == 0xDA:  # SOS -> scan until EOI (0xFF 0xD9 not byte-stuffed)
                saw_sos = True
                eoi_idx = raw_bytes.find(b'\xff\xd9', pos)
                if eoi_idx < 0:
                    raise ValueError('JPEG thiếu EOI.')
                cleaned.extend(raw_bytes[pos:eoi_idx + 2])
                pos = eoi_idx + 2
                saw_eoi = True
                break

        if not (saw_sof and saw_sos and saw_eoi) or pos != len(raw_bytes):
            raise ValueError('Cấu trúc JPEG không hợp lệ.')
        result_bytes = bytes(cleaned)

    elif ext_l == 'gif':
        if not (raw_bytes.startswith(b'GIF87a') or raw_bytes.startswith(b'GIF89a')) or len(raw_bytes) < 14:
            raise ValueError('File GIF không hợp lệ.')
        if not raw_bytes.endswith(b';'):
            raise ValueError('File GIF không hợp lệ.')
        w, h = struct.unpack('<HH', raw_bytes[6:10])
        _validate_image_dimensions(w, h)
        lower = raw_bytes.lower()
        if any(tok in lower for tok in _POLYGLOT_MARKERS):
            raise ValueError('File GIF chứa nội dung không an toàn.')
        result_bytes = raw_bytes

    elif ext_l == 'webp':
        if len(raw_bytes) < 20 or raw_bytes[:4] != b'RIFF' or raw_bytes[8:12] != b'WEBP':
            raise ValueError('File WebP không hợp lệ.')
        riff_size, = struct.unpack('<I', raw_bytes[4:8])
        if riff_size != len(raw_bytes) - 8:
            raise ValueError('Kích thước WebP RIFF không khớp.')
        chunk_tag = raw_bytes[12:16]
        if chunk_tag not in (b'VP8 ', b'VP8L', b'VP8X'):
            raise ValueError('Định dạng WebP không hợp lệ.')
        if chunk_tag == b'VP8X' and len(raw_bytes) >= 30:
            w = 1 + int.from_bytes(raw_bytes[24:27], 'little')
            h = 1 + int.from_bytes(raw_bytes[27:30], 'little')
            _validate_image_dimensions(w, h)
        elif chunk_tag == b'VP8L' and len(raw_bytes) >= 25 and raw_bytes[20] == 0x2F:
            bits = int.from_bytes(raw_bytes[21:25], 'little')
            w = (bits & 0x3FFF) + 1
            h = ((bits >> 14) & 0x3FFF) + 1
            _validate_image_dimensions(w, h)
        elif chunk_tag == b'VP8 ' and len(raw_bytes) >= 30 and raw_bytes[23:26] == b'\x9d\x01\x2a':
            w = struct.unpack('<H', raw_bytes[26:28])[0] & 0x3FFF
            h = struct.unpack('<H', raw_bytes[28:30])[0] & 0x3FFF
            _validate_image_dimensions(w, h)
        lower = raw_bytes.lower()
        if any(tok in lower for tok in _POLYGLOT_MARKERS):
            raise ValueError('File WebP chứa nội dung không an toàn.')
        result_bytes = raw_bytes
    else:
        raise ValueError('Định dạng ảnh không được hỗ trợ.')

    try:
        from PIL import Image
        with Image.open(io.BytesIO(result_bytes)) as img:
            img.verify()
    except ImportError:
        pass
    except Exception:
        raise ValueError('Ảnh bị hỏng hoặc không hợp lệ.')

    return result_bytes


def _resolve_uploaded_image_path(image_path):
    if not isinstance(image_path, str) or not image_path:
        raise _ToolPathError('Đường dẫn ảnh không hợp lệ.', 400)
    if '\x00' in image_path or '/' in image_path or '\\' in image_path or '..' in image_path:
        raise _ToolPathError('Đường dẫn ảnh không hợp lệ.', 400)

    match = _TOOL_UPLOAD_FILENAME_RE.fullmatch(image_path)
    if not match:
        raise _ToolPathError('Tên file ảnh không hợp lệ.', 400)

    owner_id = int(match.group(1))
    if not getattr(current_user, 'is_authenticated', False) or owner_id != int(current_user.id):
        raise _ToolPathError('Bạn không có quyền sử dụng file ảnh này.', 403)

    upload_dir = _get_tools_upload_dir()
    candidate = safe_join(upload_dir, image_path)
    if not candidate:
        raise _ToolPathError('Đường dẫn ảnh không hợp lệ.', 400)

    real_dir = os.path.realpath(upload_dir)
    real_candidate = os.path.realpath(candidate)
    if not (real_candidate.startswith(real_dir + os.sep)):
        raise _ToolPathError('Đường dẫn ảnh không hợp lệ.', 400)

    if not os.path.isfile(real_candidate):
        raise _ToolPathError('Không tìm thấy file ảnh đã tải lên.', 404)

    return real_candidate


@tools_bp.route('/upload-image', methods=['POST'])
@login_required
def upload_image():
    """Upload ảnh từ client lên server (chỉ ảnh, tên file ngẫu nhiên)."""
    limited = _check_tool_rate_limit(bucket='uploads', suffix='upload_image')
    if limited is not None:
        return limited

    try:
        if 'file' not in request.files:
            return jsonify({'success': False, 'message': 'Không có file'}), 400

        file = request.files['file']
        raw_filename = file.filename or ''
        if not raw_filename or '\x00' in raw_filename:
            return jsonify({'success': False, 'message': 'Tên file không hợp lệ'}), 400

        safe_name = secure_filename(raw_filename)
        allowed_exts = {'png', 'jpg', 'jpeg', 'gif', 'webp'}
        ext = (safe_name.rsplit('.', 1)[-1] if '.' in safe_name else '').lower()
        if ext not in allowed_exts:
            return jsonify({'success': False, 'message': 'Chỉ chấp nhận file ảnh (png/jpg/gif/webp).'}), 400

        raw_bytes = file.stream.read(TOOLS_MAX_UPLOAD_BYTES + 1)
        if not raw_bytes:
            return jsonify({'success': False, 'message': 'File ảnh rỗng.'}), 400
        if len(raw_bytes) > TOOLS_MAX_UPLOAD_BYTES:
            return jsonify({'success': False, 'message': 'Dung lượng file vượt quá giới hạn 5MB.'}), 413

        try:
            cleaned_bytes = _validate_and_sanitize_image_bytes(raw_bytes, ext)
        except ValueError as ve:
            return jsonify({'success': False, 'message': str(ve)}), 400

        upload_dir = _get_tools_upload_dir()
        _cleanup_old_tool_uploads(upload_dir)
        filename = f"upload_{int(current_user.id)}_{uuid.uuid4().hex}.{ext}"
        filepath = safe_join(upload_dir, filename)
        if not filepath:
            return jsonify({'success': False, 'message': 'Không thể tạo đường dẫn lưu ảnh.'}), 400

        with open(filepath, 'wb') as f:
            f.write(cleaned_bytes)

        return jsonify({
            'success': True,
            'filename': filename
        }), 200

    except Exception:
        _log_exception('upload_image failed')
        return jsonify({'success': False, 'message': 'Upload thất bại.'}), 500


@tools_bp.route('/fb-change-avatar', methods=['POST'])
@login_required
def fb_change_avatar():
    """Đổi avatar Facebook"""
    limited = _check_tool_rate_limit(bucket='tools', suffix='fb_change_avatar')
    if limited is not None:
        return limited

    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({'success': False, 'message': 'Dữ liệu JSON không hợp lệ'}), 400
        access_token = (data.get('access_token') or '').strip() if isinstance(data.get('access_token'), str) else ''
        image_path = (data.get('image_path') or '').strip() if isinstance(data.get('image_path'), str) else ''

        if not access_token or not image_path:
            return jsonify({'success': False, 'message': 'Thiếu thông tin'}), 400

        try:
            resolved_path = _resolve_uploaded_image_path(image_path)
        except _ToolPathError as p_err:
            return jsonify({'success': False, 'message': str(p_err)}), p_err.status_code

        fb = FacebookAPI(access_token)
        success = fb.upload_avatar(resolved_path)

        return jsonify({'success': success}), 200

    except Exception:
        _log_exception('fb_change_avatar failed')
        return jsonify({'success': False, 'message': 'Không thể đổi ảnh đại diện.'}), 500


@tools_bp.route('/fb-change-cover', methods=['POST'])
@login_required
def fb_change_cover():
    """Đổi ảnh bìa Facebook"""
    limited = _check_tool_rate_limit(bucket='tools', suffix='fb_change_cover')
    if limited is not None:
        return limited

    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({'success': False, 'message': 'Dữ liệu JSON không hợp lệ'}), 400
        access_token = (data.get('access_token') or '').strip() if isinstance(data.get('access_token'), str) else ''
        image_path = (data.get('image_path') or '').strip() if isinstance(data.get('image_path'), str) else ''

        if not access_token or not image_path:
            return jsonify({'success': False, 'message': 'Thiếu thông tin'}), 400

        try:
            resolved_path = _resolve_uploaded_image_path(image_path)
        except _ToolPathError as p_err:
            return jsonify({'success': False, 'message': str(p_err)}), p_err.status_code

        fb = FacebookAPI(access_token)
        success = fb.upload_cover(resolved_path)

        return jsonify({'success': success}), 200

    except Exception:
        _log_exception('fb_change_cover failed')
        return jsonify({'success': False, 'message': 'Không thể đổi ảnh bìa.'}), 500


@tools_bp.route('/fb-change-name', methods=['POST'])
@login_required
def fb_change_name():
    """Đổi tên Facebook"""
    limited = _check_tool_rate_limit(bucket='tools', suffix='fb_change_name')
    if limited is not None:
        return limited

    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({'success': False, 'message': 'Dữ liệu JSON không hợp lệ'}), 400
        access_token = (data.get('access_token') or '').strip() if isinstance(data.get('access_token'), str) else ''
        first_name = (data.get('first_name') or '').strip() if isinstance(data.get('first_name'), str) else ''
        last_name = (data.get('last_name') or '').strip() if isinstance(data.get('last_name'), str) else ''

        if not access_token or not first_name:
            return jsonify({'success': False, 'message': 'Thiếu thông tin'}), 400

        fb = FacebookAPI(access_token)
        success = fb.change_name(first_name, last_name)

        return jsonify({'success': success}), 200

    except Exception:
        _log_exception('fb_change_name failed')
        return jsonify({'success': False, 'message': 'Không thể đổi tên Facebook.'}), 500


@tools_bp.route('/fb-get-friends', methods=['POST'])
@login_required
def fb_get_friends():
    """Lấy danh sách bạn bè"""
    limited = _check_tool_rate_limit(bucket='tools', suffix='fb_get_friends')
    if limited is not None:
        return limited

    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({'success': False, 'message': 'Dữ liệu JSON không hợp lệ'}), 400
        access_token = (data.get('access_token') or '').strip() if isinstance(data.get('access_token'), str) else ''
        quantity = data.get('quantity', 5000)

        if not access_token:
            return jsonify({'success': False, 'message': 'Thiếu access token'}), 400

        fb = FacebookAPI(access_token)
        friends = fb.get_friends_list(quantity)

        if friends is not None:
            return jsonify({'success': True, 'friends': friends}), 200
        else:
            return jsonify({'success': False, 'message': 'Không thể lấy danh sách bạn bè'}), 500

    except Exception:
        _log_exception('fb_get_friends failed')
        return jsonify({'success': False, 'message': 'Không thể lấy danh sách bạn bè.'}), 500


@tools_bp.route('/fb-upload-post', methods=['POST'])
@login_required
def fb_upload_post():
    """Đăng bài viết"""
    limited = _check_tool_rate_limit(bucket='tools', suffix='fb_upload_post')
    if limited is not None:
        return limited

    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({'success': False, 'message': 'Dữ liệu JSON không hợp lệ'}), 400
        access_token = (data.get('access_token') or '').strip() if isinstance(data.get('access_token'), str) else ''
        caption = (data.get('caption') or '').strip() if isinstance(data.get('caption'), str) else ''

        if not access_token:
            return jsonify({'success': False, 'message': 'Thiếu access token'}), 400

        fb = FacebookAPI(access_token)
        result = fb.upload_post(None, caption)

        return jsonify(result), 200

    except Exception:
        _log_exception('fb_upload_post failed')
        return jsonify({'success': False, 'message': 'Không thể đăng bài viết.'}), 500


@tools_bp.route('/fb-comment-post', methods=['POST'])
@login_required
def fb_comment_post():
    """Comment vào bài viết"""
    limited = _check_tool_rate_limit(bucket='tools', suffix='fb_comment_post')
    if limited is not None:
        return limited

    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({'success': False, 'message': 'Dữ liệu JSON không hợp lệ'}), 400
        access_token = (data.get('access_token') or '').strip() if isinstance(data.get('access_token'), str) else ''
        post_id = (data.get('post_id') or '').strip() if isinstance(data.get('post_id'), str) else ''
        comment_text = (data.get('comment_text') or '').strip() if isinstance(data.get('comment_text'), str) else ''
        uid = (data.get('uid') or '').strip() if isinstance(data.get('uid'), str) else ''

        if not access_token or not post_id or not comment_text:
            return jsonify({'success': False, 'message': 'Thiếu thông tin'}), 400

        fb = FacebookAPI(access_token)
        success = fb.comment_on_post(post_id, comment_text, uid)

        return jsonify({'success': success}), 200

    except Exception:
        _log_exception('fb_comment_post failed')
        return jsonify({'success': False, 'message': 'Không thể gửi bình luận.'}), 500


@tools_bp.route('/fb-update-birthday', methods=['POST'])
@login_required
def fb_update_birthday():
    """Cập nhật ngày sinh"""
    limited = _check_tool_rate_limit(bucket='tools', suffix='fb_update_birthday')
    if limited is not None:
        return limited

    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({'success': False, 'message': 'Dữ liệu JSON không hợp lệ'}), 400
        access_token = (data.get('access_token') or '').strip() if isinstance(data.get('access_token'), str) else ''
        day = data.get('day')
        month = data.get('month')
        year = data.get('year')

        if not access_token or not day:
            return jsonify({'success': False, 'message': 'Thiếu thông tin'}), 400

        fb = FacebookAPI(access_token)
        success = fb.update_birthday(day, month, year)

        return jsonify({'success': success}), 200

    except Exception:
        _log_exception('fb_update_birthday failed')
        return jsonify({'success': False, 'message': 'Không thể cập nhật ngày sinh.'}), 500


@tools_bp.route('/fb-send-friend-request', methods=['POST'])
@login_required
def fb_send_friend_request():
    """Gửi lời mời kết bạn"""
    limited = _check_tool_rate_limit(bucket='tools', suffix='fb_send_friend_request')
    if limited is not None:
        return limited

    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({'success': False, 'message': 'Dữ liệu JSON không hợp lệ'}), 400
        access_token = (data.get('access_token') or '').strip() if isinstance(data.get('access_token'), str) else ''
        user_id = (data.get('user_id') or '').strip() if isinstance(data.get('user_id'), str) else ''

        if not access_token or not user_id:
            return jsonify({'success': False, 'message': 'Thiếu thông tin'}), 400

        fb = FacebookAPI(access_token)
        success = fb.send_friend_request(user_id)

        if success:
            return jsonify({'success': True, 'message': 'Gửi lời mời kết bạn thành công'}), 200
        else:
            return jsonify({'success': False, 'message': 'Không thể gửi lời mời kết bạn. Vui lòng kiểm tra lại access token và user ID'}), 200

    except Exception:
        _log_exception('fb_send_friend_request failed')
        return jsonify({'success': False, 'message': 'Không thể gửi lời mời kết bạn.'}), 500


@tools_bp.route('/fb-update-privacy', methods=['POST'])
@login_required
def fb_update_privacy():
    """Cập nhật quyền riêng tư bài viết"""
    limited = _check_tool_rate_limit(bucket='tools', suffix='fb_update_privacy')
    if limited is not None:
        return limited

    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({'success': False, 'message': 'Dữ liệu JSON không hợp lệ'}), 400
        access_token = (data.get('access_token') or '').strip() if isinstance(data.get('access_token'), str) else ''
        post_id = (data.get('post_id') or '').strip() if isinstance(data.get('post_id'), str) else ''
        privacy_option = (data.get('privacy_option') or '').strip() if isinstance(data.get('privacy_option'), str) else ''

        if not access_token or not post_id or not privacy_option:
            return jsonify({'success': False, 'message': 'Thiếu thông tin'}), 400

        fb = FacebookAPI(access_token)
        success = fb.update_post_privacy(post_id, privacy_option)

        return jsonify({'success': success}), 200

    except Exception:
        _log_exception('fb_update_privacy failed')
        return jsonify({'success': False, 'message': 'Không thể cập nhật quyền riêng tư.'}), 500


@tools_bp.route('/check-cmt')
def check_cmt_page():
    return render_template('tools/check_cmt.html', **_get_tools_page_context('check_cmt'))


@tools_bp.route('/binh-luan')
def comment_console_page():
    token_concurrency_limit = int(getattr(current_user, 'comment_token_concurrency_limit', 3) or 3) if current_user.is_authenticated else 3
    cfg_user_id = current_user.id if current_user.is_authenticated else None
    return render_template(
        'tools/binh_luan.html',
        cfg=comment_console_tool.load_config(user_id=cfg_user_id) if cfg_user_id else {},
        token_concurrency_limit=token_concurrency_limit,
        **_get_tools_page_context('binh_luan'),
    )


@comment_console_bp.route('/start', methods=['POST'])
@login_required
def comment_console_start():
    return comment_console_tool.start()


@comment_console_bp.route('/check_tokens', methods=['POST'])
@login_required
def comment_console_check_tokens():
    return comment_console_tool.check_tokens()


@comment_console_bp.route('/save_config', methods=['POST'])
@login_required
def comment_console_save_config():
    return comment_console_tool.save_config_route()


@comment_console_bp.route('/stop', methods=['POST'])
@login_required
def comment_console_stop():
    return comment_console_tool.stop()


@comment_console_bp.route('/status')
@login_required
def comment_console_status():
    return comment_console_tool.status()


@comment_console_bp.route('/reset', methods=['POST'])
@login_required
def comment_console_reset():
    return comment_console_tool.reset_job()


@comment_console_bp.route('/clear_links', methods=['POST'])
@login_required
def comment_console_clear_links():
    return comment_console_tool.clear_links()


@comment_console_bp.route('/upload_image', methods=['POST'])
@login_required
def comment_console_upload_image():
    return comment_console_tool.upload_image()


@comment_console_bp.route('/preview_image')
@login_required
def comment_console_preview_image():
    return comment_console_tool.preview_image()


@tools_bp.route('/api/check-cmt/check', methods=['POST'])
@login_required
def api_check_cmt_check():
    data = _parse_json_dict()
    if data is None:
        return jsonify({'error': 'Dữ liệu JSON không hợp lệ'}), 400
    raw_url = data.get('url')
    urls_raw = raw_url.strip() if isinstance(raw_url, str) else ''
    if not urls_raw:
        return jsonify({'error': 'Vui lòng nhập link'}), 400

    url_list = [u.strip() for u in urls_raw.split('\n') if u.strip()]
    if not url_list:
        return jsonify({'error': 'Vui lòng nhập link'}), 400

    session_id = (data.get('session_id') or str(uuid.uuid4())[:8]).strip()
    result = _check_cmt_run_one(url_list[0], 0)
    _check_cmt_save_results([result], session_id=session_id)
    result['session_id'] = session_id
    return jsonify(result)


@tools_bp.route('/api/check-cmt/sentlink', methods=['POST'])
@login_required
def api_check_cmt_sentlink():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'Dữ liệu JSON không hợp lệ'}), 400
    raw_url = data.get('url')
    urls_raw = raw_url.strip() if isinstance(raw_url, str) else ''
    if not urls_raw:
        return jsonify({'error': 'Vui lòng nhập link'}), 400

    url_list = [u.strip() for u in urls_raw.split('\n') if u.strip()]
    if not url_list:
        return jsonify({'error': 'Vui lòng nhập link'}), 400
    max_urls = globals().get('CHECK_CMT_MAX_URLS_PER_REQUEST', 50)
    if len(url_list) > max_urls:
        return jsonify({'error': f'Tối đa {max_urls} link mỗi lần kiểm tra.'}), 400

    session_id = (data.get('session_id') or str(uuid.uuid4())[:8]).strip()
    wants_stream = request.args.get('stream') == '1'
    check_nop_enabled = bool(data.get('check_nop_enabled'))
    qq88_settings = _check_cmt_get_qq88_settings() if check_nop_enabled else {}
    qq88_token = None

    if check_nop_enabled:
        try:
            qq88_token = _check_cmt_qq88_login(qq88_settings)
        except Exception:
            log_fn = globals().get('_log_exception')
            if callable(log_fn):
                log_fn('QQ88 login failed')
            return jsonify({'error': 'Không thể đăng nhập QQ88'}), 400

    _check_cmt_ensure_ready()
    proxy_pool = _check_cmt_get_proxy_pool()
    try:
        db.session.close()
    except Exception:
        pass

    if wants_stream and len(url_list) > 1:
        def sse_stream():
            so_hien = 0
            so_an = 0
            so_loi = 0
            results = []
            total = len(url_list)
            yield f"data: PROGRESS:0/{total}\n\n".encode()

            for idx, single_url in enumerate(url_list):
                try:
                    item = _check_cmt_run_one(single_url, idx, check_nop_enabled=check_nop_enabled, qq88_token=qq88_token, qq88_settings=qq88_settings, proxy_pool=proxy_pool)
                except Exception:
                    log_fn = globals().get('_log_exception')
                    if callable(log_fn):
                        log_fn('check-cmt batch failed for url=%s', single_url)
                    item = _check_cmt_build_result(single_url, _check_cmt_fallback_result(single_url, 'Lỗi kết nối'))
                    item = _check_cmt_apply_nop_status(item, check_nop_enabled=check_nop_enabled, qq88_token=qq88_token, qq88_settings=qq88_settings)

                if item['trang_thai'] == 'Hiện':
                    so_hien += 1
                elif item['trang_thai'] == 'Ẩn':
                    so_an += 1
                else:
                    so_loi += 1

                results.append(item)
                yield f"data: ROW:{json.dumps(item, ensure_ascii=False)}\n\n".encode()
                yield f"data: PROGRESS:{len(results)}/{total}\n\n".encode()

            _check_cmt_save_results(results, session_id=session_id)
            payload = {
                'results': results,
                'stats': {'hien': so_hien, 'an': so_an, 'loi': so_loi, 'tong': len(results)},
                'session_id': session_id,
            }
            yield f"data: RESULT:{json.dumps(payload, ensure_ascii=False)}\n\n".encode()

        resp = Response(stream_with_context(sse_stream()), mimetype='text/event-stream')
        resp.headers['X-Accel-Buffering'] = 'no'
        resp.headers['Cache-Control'] = 'no-cache'
        return resp

    ordered_results = [None] * len(url_list)
    so_hien = 0
    so_an = 0
    so_loi = 0
    executor = globals().get('_CHECK_CMT_EXECUTOR')
    if executor is None:
        executor = ThreadPoolExecutor(max_workers=min(16, max(1, len(url_list))))
        cleanup_executor = True
    else:
        cleanup_executor = False
    try:
        future_to_meta = {
            executor.submit(_check_cmt_run_one, url, idx, check_nop_enabled, qq88_token, qq88_settings, proxy_pool): (url, idx)
            for idx, url in enumerate(url_list)
        }
        for future in as_completed(future_to_meta):
            source_url, idx = future_to_meta[future]
            try:
                item = future.result()
            except Exception:
                log_fn = globals().get('_log_exception')
                if callable(log_fn):
                    log_fn('check-cmt worker crashed for url=%s', source_url)
                item = _check_cmt_build_result(source_url, _check_cmt_fallback_result(source_url, 'Lỗi kết nối'))
                item = _check_cmt_apply_nop_status(item, check_nop_enabled=check_nop_enabled, qq88_token=qq88_token, qq88_settings=qq88_settings)
            if item['trang_thai'] == 'Hiện':
                so_hien += 1
            elif item['trang_thai'] == 'Ẩn':
                so_an += 1
            else:
                so_loi += 1
            ordered_results[idx] = item
    finally:
        if cleanup_executor:
            executor.shutdown(wait=False)

    results = [item for item in ordered_results if item is not None]
    _check_cmt_save_results(results, session_id=session_id)
    return jsonify({
        'results': results,
        'stats': {'hien': so_hien, 'an': so_an, 'loi': so_loi, 'tong': len(results)},
        'session_id': session_id,
    })


@tools_bp.route('/api/check-cmt/check-batch', methods=['POST'])
@login_required
def api_check_cmt_check_batch():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'Dữ liệu JSON không hợp lệ'}), 400
    raw_url = data.get('url')
    urls_raw = raw_url.strip() if isinstance(raw_url, str) else ''
    if not urls_raw:
        return jsonify({'error': 'Vui lòng nhập link'}), 400

    url_list = [u.strip() for u in urls_raw.split('\n') if u.strip()]
    if not url_list:
        return jsonify({'error': 'Vui lòng nhập link'}), 400
    max_urls = globals().get('CHECK_CMT_MAX_URLS_PER_REQUEST', 50)
    if len(url_list) > max_urls:
        return jsonify({'error': f'Tối đa {max_urls} link mỗi lần kiểm tra.'}), 400

    _check_cmt_ensure_ready()
    proxy_pool = _check_cmt_get_proxy_pool()
    try:
        db.session.close()
    except Exception:
        pass

    if len(url_list) == 1:
        result = _check_cmt_run_one(url_list[0], 0, proxy_pool=proxy_pool)
        _check_cmt_save_results([result])
        return jsonify({'results': [result], 'stats': {'hien': 1 if result['trang_thai'] == 'Hiện' else 0, 'an': 1 if result['trang_thai'] == 'Ẩn' else 0, 'loi': 1 if result['trang_thai'] == 'Lỗi' else 0, 'tong': 1}})

    total = len(url_list)
    session_id = (data.get('session_id') or str(uuid.uuid4())[:8]).strip()

    def sse_stream():
        so_hien = 0
        so_an = 0
        so_loi = 0
        results = []
        yield f"data: PROGRESS:0/{total}\n\n".encode()

        for idx, single_url in enumerate(url_list):
            try:
                item = _check_cmt_run_one(single_url, idx, proxy_pool=proxy_pool)
            except Exception:
                log_fn = globals().get('_log_exception')
                if callable(log_fn):
                    log_fn('check-cmt batch failed for url=%s', single_url)
                item = _check_cmt_build_result(single_url, _check_cmt_fallback_result(single_url, 'Lỗi kết nối'))

            if item['trang_thai'] == 'Hiện':
                so_hien += 1
            elif item['trang_thai'] == 'Ẩn':
                so_an += 1
            else:
                so_loi += 1
            results.append(item)
            row_json = json.dumps(item, ensure_ascii=False)
            yield f"data: ROW:{row_json}\n\n".encode()
            yield f"data: PROGRESS:{len(results)}/{total}\n\n".encode()

        _check_cmt_save_results(results, session_id=session_id)
        payload = {'results': results, 'stats': {'hien': so_hien, 'an': so_an, 'loi': so_loi, 'tong': total}, 'session_id': session_id}
        yield b"data: DONE\n\n"
        yield f"data: RESULT:{json.dumps(payload, ensure_ascii=False)}\n\n".encode()

    resp = Response(stream_with_context(sse_stream()), mimetype='text/event-stream')
    resp.headers['X-Accel-Buffering'] = 'no'
    resp.headers['Cache-Control'] = 'no-cache'
    return resp


@tools_bp.route('/api/check-cmt/history', methods=['GET'])
@login_required
def api_check_cmt_history():
    from_date = request.args.get('from_date', '').strip()
    to_date = request.args.get('to_date', '').strip()

    query = db.session.query(
        CheckCommentHistory.session_id,
        db.func.count(CheckCommentHistory.id).label('total'),
        db.func.sum(db.case((CheckCommentHistory.status == 'Hiện', 1), else_=0)).label('hien_count'),
        db.func.sum(db.case((CheckCommentHistory.status == 'Ẩn', 1), else_=0)).label('an_count'),
        db.func.min(CheckCommentHistory.checked_at).label('checked_at')
    ).filter(
        CheckCommentHistory.user_id == current_user.id,
        CheckCommentHistory.session_id.isnot(None),
        CheckCommentHistory.session_id != ''
    )

    if from_date:
        try:
            df_date = datetime.strptime(from_date, '%Y-%m-%d').date()
            start_utc, _ = vn_date_range_to_utc(df_date, None)
            if start_utc:
                query = query.filter(CheckCommentHistory.checked_at >= start_utc)
        except ValueError:
            pass
    if to_date:
        try:
            dt_date = datetime.strptime(to_date, '%Y-%m-%d').date()
            _, end_utc = vn_date_range_to_utc(None, dt_date)
            if end_utc:
                query = query.filter(CheckCommentHistory.checked_at < end_utc)
        except ValueError:
            pass

    rows = query.group_by(CheckCommentHistory.session_id).order_by(db.func.min(CheckCommentHistory.checked_at).desc()).limit(100).all()
    from app.utils.datetime_utils import format_vn_datetime, format_vn_iso
    sessions = [{
        'session_id': row.session_id,
        'total': row.total,
        'hien_count': int(row.hien_count or 0),
        'an_count': int(row.an_count or 0),
        'checked_at': format_vn_datetime(row.checked_at, with_seconds=False) if row.checked_at else '',
        'checked_at_iso': format_vn_iso(row.checked_at) if row.checked_at else '',
    } for row in rows]
    return jsonify({'sessions': sessions})


@tools_bp.route('/api/check-cmt/history/details/<session_id>', methods=['GET'])
@login_required
def api_check_cmt_history_details(session_id):
    from app.utils.datetime_utils import format_vn_datetime, format_vn_iso
    rows = CheckCommentHistory.query.filter_by(session_id=session_id, user_id=current_user.id).order_by(CheckCommentHistory.id.asc()).all()
    details = [{
        'id': row.id,
        'session_id': row.session_id,
        'url': row.url,
        'result': row.result_text,
        'status': row.status,
        'comment_time': row.comment_time,
        'checked_at': format_vn_datetime(row.checked_at, with_seconds=False) if row.checked_at else '',
        'checked_at_iso': format_vn_iso(row.checked_at) if row.checked_at else '',
    } for row in rows]
    return jsonify({'details': details})


@tools_bp.route('/api/comment-console/history', methods=['GET'])
@login_required
def api_comment_console_history():
    from_date = request.args.get('from_date', '').strip()
    to_date = request.args.get('to_date', '').strip()

    query = CommentConsoleRun.query.filter_by(user_id=current_user.id)

    if from_date:
        try:
            df_date = datetime.strptime(from_date, '%Y-%m-%d').date()
            start_utc, _ = vn_date_range_to_utc(df_date, None)
            if start_utc:
                query = query.filter(CommentConsoleRun.started_at >= start_utc)
        except ValueError:
            pass
    if to_date:
        try:
            dt_date = datetime.strptime(to_date, '%Y-%m-%d').date()
            _, end_utc = vn_date_range_to_utc(None, dt_date)
            if end_utc:
                query = query.filter(CommentConsoleRun.started_at < end_utc)
        except ValueError:
            pass

    rows = query.order_by(CommentConsoleRun.started_at.desc()).limit(100).all()
    from app.utils.datetime_utils import format_vn_datetime, format_vn_iso
    sessions = [{
        'id': row.id,
        'session_id': row.session_id,
        'status': row.status,
        'tokens_count': int(row.tokens_count or 0),
        'post_ids_count': int(row.post_ids_count or 0),
        'success_count': int(row.success_count or 0),
        'failed_count': int(row.failed_count or 0),
        'total_count': int(row.total_count or 0),
        'started_at': format_vn_datetime(row.started_at, with_seconds=False) if row.started_at else '',
        'started_at_iso': format_vn_iso(row.started_at) if row.started_at else '',
        'finished_at': format_vn_datetime(row.finished_at, with_seconds=False) if row.finished_at else '',
        'finished_at_iso': format_vn_iso(row.finished_at) if row.finished_at else '',
    } for row in rows]
    return jsonify({'sessions': sessions})


@tools_bp.route('/api/comment-console/history/details/<session_id>', methods=['GET'])
@login_required
def api_comment_console_history_details(session_id):
    from app.utils.datetime_utils import format_vn_datetime, format_vn_iso

    run = CommentConsoleRun.query.filter_by(session_id=session_id, user_id=current_user.id).first_or_404()
    rows = CommentConsoleRunItem.query.filter_by(run_id=run.id).order_by(CommentConsoleRunItem.id.asc()).all()
    details = [{
        'id': row.id,
        'uid': row.uid,
        'url': row.url,
        'text': row.text,
        'token_comment': row.token_comment,
        'status': row.status,
        'created_at': format_vn_datetime(row.created_at, with_seconds=False) if row.created_at else '',
        'created_at_iso': format_vn_iso(row.created_at) if row.created_at else '',
    } for row in rows]
    return jsonify({
        'run': {
            'id': run.id,
            'session_id': run.session_id,
            'status': run.status,
            'tokens_count': int(run.tokens_count or 0),
            'post_ids_count': int(run.post_ids_count or 0),
            'success_count': int(run.success_count or 0),
            'failed_count': int(run.failed_count or 0),
            'total_count': int(run.total_count or 0),
            'started_at': format_vn_datetime(run.started_at, with_seconds=False) if run.started_at else '',
            'started_at_iso': format_vn_iso(run.started_at) if run.started_at else '',
            'finished_at': format_vn_datetime(run.finished_at, with_seconds=False) if run.finished_at else '',
            'finished_at_iso': format_vn_iso(run.finished_at) if run.finished_at else '',
        },
        'details': details,
    })


@tools_bp.route('/api/check-cmt/admin/stats', methods=['GET'])
@login_required
def api_check_cmt_admin_stats():
    if not _check_cmt_is_admin():
        return jsonify({'error': 'Bạn không có quyền thực hiện chức năng này'}), 403

    from_date = request.args.get('from_date', '').strip()
    to_date = request.args.get('to_date', '').strip()
    user_id = request.args.get('user_id', '').strip()

    query = db.session.query(
        CheckCommentHistory.session_id,
        CheckCommentHistory.user_id,
        db.func.count(CheckCommentHistory.id).label('total'),
        db.func.sum(db.case((CheckCommentHistory.status == 'Hiện', 1), else_=0)).label('hien_count'),
        db.func.sum(db.case((CheckCommentHistory.status == 'Ẩn', 1), else_=0)).label('an_count'),
        db.func.min(CheckCommentHistory.checked_at).label('checked_at')
    ).filter(
        CheckCommentHistory.session_id.isnot(None),
        CheckCommentHistory.session_id != ''
    )

    if user_id.isdigit():
        query = query.filter(CheckCommentHistory.user_id == int(user_id))
    if from_date:
        try:
            df_date = datetime.strptime(from_date, '%Y-%m-%d').date()
            start_utc, _ = vn_date_range_to_utc(df_date, None)
            if start_utc:
                query = query.filter(CheckCommentHistory.checked_at >= start_utc)
        except ValueError:
            pass
    if to_date:
        try:
            dt_date = datetime.strptime(to_date, '%Y-%m-%d').date()
            _, end_utc = vn_date_range_to_utc(None, dt_date)
            if end_utc:
                query = query.filter(CheckCommentHistory.checked_at < end_utc)
        except ValueError:
            pass

    rows = query.group_by(CheckCommentHistory.session_id, CheckCommentHistory.user_id).order_by(db.func.min(CheckCommentHistory.checked_at).desc()).limit(200).all()
    user_map = {u.id: u.username for u in current_user.__class__.query.filter(current_user.__class__.id.in_([row.user_id for row in rows])).all()} if rows else {}
    from app.utils.datetime_utils import format_vn_datetime, format_vn_iso
    sessions = [{
        'session_id': row.session_id,
        'user_id': row.user_id,
        'username': user_map.get(row.user_id, f'User {row.user_id}'),
        'total': row.total,
        'hien_count': int(row.hien_count or 0),
        'an_count': int(row.an_count or 0),
        'checked_at': format_vn_datetime(row.checked_at, with_seconds=False) if row.checked_at else '',
        'checked_at_iso': format_vn_iso(row.checked_at) if row.checked_at else '',
    } for row in rows]
    return jsonify({'sessions': sessions})


@tools_bp.route('/api/check-cmt/admin/stats/summary', methods=['GET'])
@login_required
def api_check_cmt_admin_stats_summary():
    if not _check_cmt_is_admin():
        return jsonify({'error': 'Bạn không có quyền thực hiện chức năng này'}), 403

    from_date = request.args.get('from_date', '').strip()
    to_date = request.args.get('to_date', '').strip()
    user_id = request.args.get('user_id', '').strip()
    price = _check_cmt_get_price_per_hien()

    query = db.session.query(
        CheckCommentHistory.user_id,
        db.func.sum(db.case((CheckCommentHistory.status == 'Hiện', 1), else_=0)).label('total_hien')
    ).filter(
        CheckCommentHistory.session_id.isnot(None),
        CheckCommentHistory.session_id != ''
    )

    if user_id.isdigit():
        query = query.filter(CheckCommentHistory.user_id == int(user_id))
    if from_date:
        try:
            df_date = datetime.strptime(from_date, '%Y-%m-%d').date()
            start_utc, _ = vn_date_range_to_utc(df_date, None)
            if start_utc:
                query = query.filter(CheckCommentHistory.checked_at >= start_utc)
        except ValueError:
            pass
    if to_date:
        try:
            dt_date = datetime.strptime(to_date, '%Y-%m-%d').date()
            _, end_utc = vn_date_range_to_utc(None, dt_date)
            if end_utc:
                query = query.filter(CheckCommentHistory.checked_at < end_utc)
        except ValueError:
            pass

    rows = query.group_by(CheckCommentHistory.user_id).all()
    user_map = {u.id: u.username for u in current_user.__class__.query.filter(current_user.__class__.id.in_([row.user_id for row in rows])).all()} if rows else {}
    users_summary = []
    grand_total = 0
    for row in rows:
        total_hien = int(row.total_hien or 0)
        money = int(total_hien * price)
        grand_total += money
        users_summary.append({
            'id': row.user_id,
            'username': user_map.get(row.user_id, f'User {row.user_id}'),
            'total_hien': total_hien,
            'money': money,
        })
    users_summary.sort(key=lambda item: item['total_hien'], reverse=True)
    return jsonify({'users': users_summary, 'grand_total': grand_total, 'price': price})


@tools_bp.route('/api/check-cmt/admin/history/details/<session_id>', methods=['GET'])
@login_required
def api_check_cmt_admin_history_details(session_id):
    if not _check_cmt_is_admin():
        return jsonify({'error': 'Bạn không có quyền thực hiện chức năng này'}), 403
    from app.utils.datetime_utils import format_vn_datetime, format_vn_iso
    rows = CheckCommentHistory.query.filter_by(session_id=session_id).order_by(CheckCommentHistory.id.asc()).all()
    details = [{
        'id': row.id,
        'session_id': row.session_id,
        'url': row.url,
        'result': row.result_text,
        'status': row.status,
        'comment_time': row.comment_time,
        'checked_at': format_vn_datetime(row.checked_at, with_seconds=False) if row.checked_at else '',
        'checked_at_iso': format_vn_iso(row.checked_at) if row.checked_at else '',
    } for row in rows]
    return jsonify({'details': details})


@tools_bp.route('/api/comment-console/admin/history', methods=['GET'])
@login_required
def api_comment_console_admin_history():
    if not _check_cmt_is_admin():
        return jsonify({'error': 'Bạn không có quyền thực hiện chức năng này'}), 403

    from_date = request.args.get('from_date', '').strip()
    to_date = request.args.get('to_date', '').strip()
    user_query = (request.args.get('user_query') or request.args.get('user_id') or '').strip()

    try:
        page = max(1, int(request.args.get('page', 1)))
    except (ValueError, TypeError):
        page = 1
    try:
        raw_per_page = int(request.args.get('per_page', 10))
        per_page = raw_per_page if raw_per_page in (10, 25, 50, 100, 200) else 10
    except (ValueError, TypeError):
        per_page = 10

    query = CommentConsoleRun.query.join(User, User.id == CommentConsoleRun.user_id)

    if user_query:
        if user_query.isdigit():
            query = query.filter(CommentConsoleRun.user_id == int(user_query))
        else:
            query = query.filter(User.username.ilike(f'%{user_query}%'))
    if from_date:
        try:
            df_date = datetime.strptime(from_date, '%Y-%m-%d').date()
            start_utc, _ = vn_date_range_to_utc(df_date, None)
            if start_utc:
                query = query.filter(CommentConsoleRun.started_at >= start_utc)
        except ValueError:
            pass
    if to_date:
        try:
            dt_date = datetime.strptime(to_date, '%Y-%m-%d').date()
            _, end_utc = vn_date_range_to_utc(None, dt_date)
            if end_utc:
                query = query.filter(CommentConsoleRun.started_at < end_utc)
        except ValueError:
            pass

    query = query.order_by(CommentConsoleRun.started_at.desc())
    total = query.count()
    pagination = query.paginate(page=page, per_page=per_page, error_out=False)
    rows = pagination.items

    user_ids = sorted({row.user_id for row in rows})
    user_map = {u.id: u.username for u in User.query.filter(User.id.in_(user_ids)).all()} if user_ids else {}
    from app.utils.datetime_utils import format_vn_datetime, format_vn_iso
    sessions = [{
        'id': row.id,
        'session_id': row.session_id,
        'user_id': row.user_id,
        'username': user_map.get(row.user_id, f'User {row.user_id}'),
        'status': row.status,
        'tokens_count': int(row.tokens_count or 0),
        'post_ids_count': int(row.post_ids_count or 0),
        'success_count': int(row.success_count or 0),
        'failed_count': int(row.failed_count or 0),
        'total_count': int(row.total_count or 0),
        'started_at': format_vn_datetime(row.started_at, with_seconds=False) if row.started_at else '',
        'started_at_iso': format_vn_iso(row.started_at) if row.started_at else '',
        'finished_at': format_vn_datetime(row.finished_at, with_seconds=False) if row.finished_at else '',
        'finished_at_iso': format_vn_iso(row.finished_at) if row.finished_at else '',
    } for row in rows]
    return jsonify({
        'sessions': sessions,
        'total': total,
        'page': page,
        'per_page': per_page,
        'pages': pagination.pages,
        'has_next': pagination.has_next,
        'has_prev': pagination.has_prev,
        'next_num': pagination.next_num,
        'prev_num': pagination.prev_num,
    })


@tools_bp.route('/api/comment-console/admin/history/details/<session_id>', methods=['GET'])
@login_required
def api_comment_console_admin_history_details(session_id):
    if not _check_cmt_is_admin():
        return jsonify({'error': 'Bạn không có quyền thực hiện chức năng này'}), 403

    from app.utils.datetime_utils import format_vn_datetime, format_vn_iso
    run = CommentConsoleRun.query.filter_by(session_id=session_id).first_or_404()
    rows = CommentConsoleRunItem.query.filter_by(run_id=run.id).order_by(CommentConsoleRunItem.id.asc()).all()
    details = [{
        'id': row.id,
        'uid': row.uid,
        'url': row.url,
        'text': row.text,
        'token_comment': row.token_comment,
        'status': row.status,
        'created_at': format_vn_datetime(row.created_at, with_seconds=False) if row.created_at else '',
        'created_at_iso': format_vn_iso(row.created_at) if row.created_at else '',
    } for row in rows]
    return jsonify({
        'run': {
            'id': run.id,
            'session_id': run.session_id,
            'status': run.status,
            'tokens_count': int(run.tokens_count or 0),
            'post_ids_count': int(run.post_ids_count or 0),
            'success_count': int(run.success_count or 0),
            'failed_count': int(run.failed_count or 0),
            'total_count': int(run.total_count or 0),
            'started_at': format_vn_datetime(run.started_at, with_seconds=False) if run.started_at else '',
            'started_at_iso': format_vn_iso(run.started_at) if run.started_at else '',
            'finished_at': format_vn_datetime(run.finished_at, with_seconds=False) if run.finished_at else '',
            'finished_at_iso': format_vn_iso(run.finished_at) if run.finished_at else '',
        },
        'details': details,
    })


@tools_bp.route('/api/comment-console/admin/history/token-stats', methods=['GET'])
@login_required
def api_comment_console_admin_token_stats():
    if not _check_cmt_is_admin():
        return jsonify({'error': 'Bạn không có quyền thực hiện chức năng này'}), 403

    user_query = (request.args.get('user_query') or '').strip()
    query = db.session.query(
        User.id.label('user_id'),
        User.username.label('username'),
        CommentConsoleRunItem.token_comment.label('token'),
    ).join(CommentConsoleRun, CommentConsoleRun.id == CommentConsoleRunItem.run_id)
    query = query.join(User, User.id == CommentConsoleRun.user_id)
    query = query.filter(CommentConsoleRunItem.token_comment.isnot(None), CommentConsoleRunItem.token_comment != '')

    if user_query:
        if user_query.isdigit():
            query = query.filter(User.id == int(user_query))
        else:
            query = query.filter(User.username.ilike(f'%{user_query}%'))

    rows = query.order_by(User.username.asc(), CommentConsoleRunItem.id.desc()).all()
    seen = set()
    items = []
    for row in rows:
        token = (row.token or '').strip()
        key = (row.user_id, token)
        if not token or key in seen:
            continue
        seen.add(key)
        items.append({
            'user_id': row.user_id,
            'username': row.username or '',
            'token': token,
        })

    return jsonify({'success': True, 'items': items, 'total': len(items)})


@tools_bp.route('/api/comment-console/admin/history/session-comments', methods=['GET'])
@login_required
def api_comment_console_admin_session_comments():
    """Paginated detail endpoint for modal comment table."""
    if not _check_cmt_is_admin():
        return jsonify({'error': 'Bạn không có quyền thực hiện chức năng này'}), 403

    session_id = request.args.get('session', '').strip()
    if not session_id:
        return jsonify({'error': 'Thiếu session ID'}), 400

    try:
        page = max(1, int(request.args.get('page', 1)))
    except (ValueError, TypeError):
        page = 1

    try:
        raw_per_page = int(request.args.get('per_page', 10))
        per_page = raw_per_page if raw_per_page in (10, 25, 50, 100, 200) else 10
    except (ValueError, TypeError):
        per_page = 10

    run = CommentConsoleRun.query.filter_by(session_id=session_id).first()
    if not run:
        return jsonify({'error': 'Session không tìm thấy'}), 404

    from app.utils.datetime_utils import format_vn_datetime, format_vn_iso
    query = CommentConsoleRunItem.query.filter_by(run_id=run.id).order_by(CommentConsoleRunItem.id.asc())
    pagination = query.paginate(page=page, per_page=per_page, error_out=False)
    rows = pagination.items

    items = [{
        'id': row.id,
        'uid': row.uid,
        'url': row.url,
        'text': row.text,
        'token_comment': row.token_comment,
        'status': row.status,
        'created_at': format_vn_datetime(row.created_at, with_seconds=False) if row.created_at else '',
        'created_at_iso': format_vn_iso(row.created_at) if row.created_at else '',
    } for row in rows]

    return jsonify({
        'success': True,
        'session': session_id,
        'page': page,
        'per_page': per_page,
        'total': pagination.total,
        'pages': pagination.pages,
        'has_next': pagination.has_next,
        'has_prev': pagination.has_prev,
        'next_num': pagination.next_num if pagination.has_next else None,
        'prev_num': pagination.prev_num if pagination.has_prev else None,
        'items': items,
        'run': {
            'session_id': run.session_id,
            'status': run.status,
            'tokens_count': int(run.tokens_count or 0),
            'post_ids_count': int(run.post_ids_count or 0),
            'success_count': int(run.success_count or 0),
            'failed_count': int(run.failed_count or 0),
            'total_count': int(run.total_count or 0),
            'fixed_text': run.fixed_text or '',
            'random_text': run.random_text or '',
            'image_path': run.image_path or '',
            'use_proxy': bool(run.use_proxy),
            'use_image': bool(run.use_image),
            'token_concurrency': int(run.token_concurrency or 0),
            'count_min': int(run.count_min or 0),
            'count_max': int(run.count_max or 0),
            'delay_min': int(run.delay_min or 0),
            'delay_max': int(run.delay_max or 0),
            'post_use_min': int(run.post_use_min or 0),
            'post_use_max': int(run.post_use_max or 0),
            'proxy_keys_count': int(run.proxy_keys_count or 0),
            'started_at': format_vn_datetime(run.started_at, with_seconds=False) if run.started_at else '',
            'finished_at': format_vn_datetime(run.finished_at, with_seconds=False) if run.finished_at else '',
        },
    })


@tools_bp.route('/api/get-cookie-token/admin/history', methods=['GET'])
@login_or_api_key_required
def api_get_cookie_token_admin_history():
    if not _check_cmt_is_admin():
        return jsonify({'error': 'Bạn không có quyền thực hiện chức năng này'}), 403

    from_date = request.args.get('from_date', '').strip()
    to_date = request.args.get('to_date', '').strip()
    user_query = (request.args.get('user_query') or request.args.get('user_id') or '').strip()
    mode = request.args.get('mode', '').strip()

    try:
        page = max(1, int(request.args.get('page', 1)))
    except (ValueError, TypeError):
        page = 1
    try:
        raw_per_page = int(request.args.get('per_page', 10))
        per_page = raw_per_page if raw_per_page in (10, 25, 50, 100, 200) else 10
    except (ValueError, TypeError):
        per_page = 10

    query = GetCookieTokenRun.query.join(User, User.id == GetCookieTokenRun.user_id)

    if user_query:
        if user_query.isdigit():
            query = query.filter(GetCookieTokenRun.user_id == int(user_query))
        else:
            query = query.filter(User.username.ilike(f'%{user_query}%'))
    if mode in ('single', 'bulk'):
        query = query.filter(GetCookieTokenRun.mode == mode)
    if from_date:
        try:
            df_date = datetime.strptime(from_date, '%Y-%m-%d').date()
            start_utc, _ = vn_date_range_to_utc(df_date, None)
            if start_utc:
                query = query.filter(GetCookieTokenRun.created_at >= start_utc)
        except ValueError:
            pass
    if to_date:
        try:
            dt_date = datetime.strptime(to_date, '%Y-%m-%d').date()
            _, end_utc = vn_date_range_to_utc(None, dt_date)
            if end_utc:
                query = query.filter(GetCookieTokenRun.created_at < end_utc)
        except ValueError:
            pass

    query = query.order_by(GetCookieTokenRun.created_at.desc())
    pagination = query.paginate(page=page, per_page=per_page, error_out=False)
    rows = pagination.items

    user_ids = sorted({row.user_id for row in rows})
    user_map = {u.id: u.username for u in User.query.filter(User.id.in_(user_ids)).all()} if user_ids else {}
    from app.utils.datetime_utils import format_vn_datetime, format_vn_iso
    sessions = [{
        'id': row.id,
        'user_id': row.user_id,
        'username': user_map.get(row.user_id, f'User {row.user_id}'),
        'mode': row.mode,
        'status': row.status,
        'total_count': int(row.total_count or 0),
        'success_count': int(row.success_count or 0),
        'failed_count': int(row.failed_count or 0),
        'created_at': format_vn_datetime(row.created_at, with_seconds=False) if row.created_at else '',
        'created_at_iso': format_vn_iso(row.created_at) if row.created_at else '',
    } for row in rows]
    return jsonify({
        'sessions': sessions,
        'total': pagination.total,
        'page': page,
        'per_page': per_page,
        'pages': pagination.pages,
        'has_next': pagination.has_next,
        'has_prev': pagination.has_prev,
        'next_num': pagination.next_num if pagination.has_next else None,
        'prev_num': pagination.prev_num if pagination.has_prev else None,
    })


@tools_bp.route('/api/get-cookie-token/admin/history/details/<int:run_id>', methods=['GET'])
@login_or_api_key_required
def api_get_cookie_token_admin_history_details(run_id):
    if not _check_cmt_is_admin():
        return jsonify({'error': 'Bạn không có quyền thực hiện chức năng này'}), 403

    from app.utils.datetime_utils import format_vn_datetime, format_vn_iso
    run = GetCookieTokenRun.query.get_or_404(run_id)
    rows = GetCookieTokenRunItem.query.filter_by(run_id=run.id).order_by(GetCookieTokenRunItem.id.asc()).all()
    details = [{
        'id': row.id,
        'account_label': row.account_label,
        'status': row.status,
        'message': row.message,
        'created_at': format_vn_datetime(row.created_at, with_seconds=False) if row.created_at else '',
        'created_at_iso': format_vn_iso(row.created_at) if row.created_at else '',
    } for row in rows]
    return jsonify({
        'run': {
            'id': run.id,
            'user_id': run.user_id,
            'mode': run.mode,
            'status': run.status,
            'total_count': int(run.total_count or 0),
            'success_count': int(run.success_count or 0),
            'failed_count': int(run.failed_count or 0),
            'created_at': format_vn_datetime(run.created_at, with_seconds=False) if run.created_at else '',
            'created_at_iso': format_vn_iso(run.created_at) if run.created_at else '',
        },
        'details': details,
    })


@tools_bp.route('/api/check-cmt/admin/history/delete/<session_id>', methods=['DELETE'])
@login_required
def api_check_cmt_admin_delete_session(session_id):
    if not _check_cmt_is_admin():
        return jsonify({'error': 'Bạn không có quyền thực hiện chức năng này'}), 403
    CheckCommentHistory.query.filter_by(session_id=session_id).delete()
    db.session.commit()
    return jsonify({'success': True})


@tools_bp.route('/api/check-cmt/admin/history/delete-bulk', methods=['DELETE'])
@login_required
def api_check_cmt_admin_delete_bulk():
    if not _check_cmt_is_admin():
        return jsonify({'error': 'Bạn không có quyền thực hiện chức năng này'}), 403
    data = _parse_json_dict()
    if data is None:
        return jsonify({'success': False, 'error': 'Dữ liệu JSON không hợp lệ'}), 400
    session_ids = data.get('session_ids', [])
    if not isinstance(session_ids, list) or not session_ids:
        return jsonify({'success': False, 'error': 'Không có session_id'}), 400
    CheckCommentHistory.query.filter(CheckCommentHistory.session_id.in_(session_ids)).delete(synchronize_session=False)
    db.session.commit()
    return jsonify({'success': True})


@tools_bp.route('/api/check-cmt/admin/settings/price', methods=['GET', 'POST'])
@login_required
def api_check_cmt_price_setting():
    if not _check_cmt_is_admin():
        return jsonify({'error': 'Bạn không có quyền thực hiện chức năng này'}), 403
    if request.method == 'GET':
        return jsonify({'price': _check_cmt_get_price_per_hien()})
    data = _parse_json_dict()
    if data is None:
        return jsonify({'success': False, 'error': 'Dữ liệu JSON không hợp lệ'}), 400
    try:
        raw_price = data.get('price')
        if isinstance(raw_price, bool):
            raise ValueError
        price = float(raw_price)
        if not math.isfinite(price) or price < 0:
            raise ValueError
    except (TypeError, ValueError):
        return jsonify({'success': False, 'error': 'Giá không hợp lệ'}), 400
    _check_cmt_set_setting('check_cmt_price_per_hien', str(price))
    return jsonify({'success': True, 'price': price})


@tools_bp.route('/api/check-cmt/admin/settings/bot-token', methods=['GET', 'POST'])
@login_required
def api_check_cmt_bot_token_setting():
    if not _check_cmt_is_admin():
        return jsonify({'error': 'Bạn không có quyền thực hiện chức năng này'}), 403
    if request.method == 'GET':
        return jsonify({'bot_token': _check_cmt_get_bot_token()})
    data = _parse_json_dict()
    if data is None:
        return jsonify({'success': False, 'error': 'Dữ liệu JSON không hợp lệ'}), 400
    bot_token = (data.get('bot_token') or '').strip() if isinstance(data.get('bot_token'), str) else ''
    if not bot_token:
        return jsonify({'success': False, 'error': 'Token không được để trống'}), 400
    _check_cmt_set_setting('check_cmt_bot_token', bot_token)
    return jsonify({'success': True})


@tools_bp.route('/api/check-cmt/admin/settings/proxy-keys', methods=['GET', 'POST'])
@login_required
def api_check_cmt_proxy_keys_setting():
    if not _check_cmt_is_admin():
        return jsonify({'error': 'Bạn không có quyền thực hiện chức năng này'}), 403
    if request.method == 'GET':
        return jsonify(_check_cmt_get_proxy_settings_payload())
    data = _parse_json_dict()
    if data is None:
        return jsonify({'success': False, 'error': 'Dữ liệu JSON không hợp lệ'}), 400
    raw_proxy_keys = data.get('proxy_keys') if isinstance(data.get('proxy_keys'), str) else ''
    proxy_keys = []
    seen = set()
    for line in raw_proxy_keys.splitlines():
        key = line.strip()
        if not key or key in seen:
            continue
        seen.add(key)
        proxy_keys.append(key)
    if not proxy_keys:
        return jsonify({'success': False, 'error': 'Danh sách key proxy không được để trống'}), 400
    _check_cmt_set_setting('check_cmt_kiotproxy_keys', '\n'.join(proxy_keys))
    _check_cmt_set_setting('check_cmt_kiotproxy_region', CHECK_CMT_KIOT_DEFAULT_REGION)
    return jsonify({'success': True, 'proxy_keys': '\n'.join(proxy_keys), 'proxy_region': CHECK_CMT_KIOT_DEFAULT_REGION})


@tools_bp.route('/api/check-cmt/admin/settings/qq88', methods=['GET', 'POST'])
@login_required
def api_check_cmt_qq88_setting():
    if not _check_cmt_is_admin():
        return jsonify({'error': 'Bạn không có quyền thực hiện chức năng này'}), 403
    if request.method == 'GET':
        return jsonify(_check_cmt_get_qq88_settings())
    data = _parse_json_dict()
    if data is None:
        return jsonify({'success': False, 'error': 'Dữ liệu JSON không hợp lệ'}), 400
    email = (data.get('email') or '').strip() if isinstance(data.get('email'), str) else ''
    password = (data.get('password') or '').strip() if isinstance(data.get('password'), str) else ''
    login_api_key = (data.get('login_api_key') or '').strip() if isinstance(data.get('login_api_key'), str) else ''
    check_api_key = (data.get('check_api_key') or '').strip() if isinstance(data.get('check_api_key'), str) else ''
    if not email or not password or not login_api_key or not check_api_key:
        return jsonify({'success': False, 'error': 'Thiếu cấu hình QQ88'}), 400
    _check_cmt_set_setting('check_cmt_qq88_email', email)
    _check_cmt_set_setting('check_cmt_qq88_password', password)
    _check_cmt_set_setting('check_cmt_qq88_login_api_key', login_api_key)
    _check_cmt_set_setting('check_cmt_qq88_check_api_key', check_api_key)
    return jsonify({'success': True})


# ============================================================
# Facebook Tools Pages
# ============================================================

@tools_bp.route('/fb-birthday')
def fb_birthday():
    """Trang đổi ngày sinh Facebook"""
    return render_template('tools/fb_birthday.html', **_get_tools_page_context())


@tools_bp.route('/fb-friend-request')
def fb_friend_request():
    """Trang gửi lời mời kết bạn"""
    return render_template('tools/fb_friend_request.html', **_get_tools_page_context())


@tools_bp.route('/fb-post')
def fb_post():
    """Trang đăng bài viết Facebook"""
    return render_template('tools/fb_post.html', **_get_tools_page_context())


@tools_bp.route('/fb-comment')
def fb_comment():
    """Trang comment bài viết"""
    return render_template('tools/fb_comment.html', **_get_tools_page_context())


@tools_bp.route('/fb-privacy')
def fb_privacy():
    """Trang cập nhật quyền riêng tư"""
    return render_template('tools/fb_privacy.html', **_get_tools_page_context())


# ============================================================
# Weather Tool Routes
# ============================================================

def get_weather_7_days(lat, lon):
    """Lấy dự báo thời tiết 7 ngày"""
    try:
        url = f"https://api.open-meteo.com/v1/forecast?latitude={lat}&longitude={lon}&daily=weather_code,temperature_2m_max,temperature_2m_min,precipitation_sum,wind_speed_10m_max&timezone=auto"
        response = requests.get(url, timeout=10)
        data = response.json()
        daily = data.get("daily", {})
        dates = daily.get("time", [])
        temp_max = daily.get("temperature_2m_max", [])
        temp_min = daily.get("temperature_2m_min", [])
        precipitation = daily.get("precipitation_sum", [])
        wind = daily.get("wind_speed_10m_max", [])
        codes = daily.get("weather_code", [])
        return dates, temp_max, temp_min, precipitation, wind, codes
    except:
        return [], [], [], [], [], []


def get_weather_hourly(lat, lon, date):
    """Lấy dự báo thời tiết theo giờ cho một ngày cụ thể"""
    try:
        url = f"https://api.open-meteo.com/v1/forecast?latitude={lat}&longitude={lon}&hourly=temperature_2m,precipitation,weather_code,wind_speed_10m&start_date={date}&end_date={date}&timezone=auto"
        response = requests.get(url, timeout=10)
        data = response.json()
        hourly = data.get("hourly", {})
        times = hourly.get("time", [])
        temps = hourly.get("temperature_2m", [])
        precipitation = hourly.get("precipitation", [])
        codes = hourly.get("weather_code", [])
        wind = hourly.get("wind_speed_10m", [])
        return times, temps, precipitation, codes, wind
    except:
        return [], [], [], [], []


def get_city_from_coords(lat, lon):
    """Lấy tên địa điểm chi tiết (xã/phường, huyện/quận, tỉnh/thành) từ tọa độ"""
    try:
        url = f"https://nominatim.openstreetmap.org/reverse?format=json&lat={lat}&lon={lon}&zoom=18&addressdetails=1&accept-language=vi"
        headers = {"User-Agent": "NguyenMMO-Shop/1.0 (weather tool)"}
        response = requests.get(url, headers=headers, timeout=10)
        data = response.json()
        address = data.get("address", {})

        ward = (
            address.get("hamlet")
            or address.get("village")
            or address.get("suburb")
            or address.get("quarter")
            or address.get("neighbourhood")
        )
        district = (
            address.get("city_district")
            or address.get("district")
            or address.get("county")
            or address.get("town")
        )
        province = (
            address.get("state")
            or address.get("city")
            or address.get("region")
        )

        parts = []
        for part in [ward, district, province]:
            if part and part not in parts:
                parts.append(part)

        if parts:
            return ", ".join(parts)

        display_name = data.get("display_name", "").strip()
        if display_name:
            return display_name

        return f"{lat:.4f}, {lon:.4f}"
    except:
        return f"{lat:.4f}, {lon:.4f}"


def search_location(query):
    """Tìm kiếm địa điểm theo tên"""
    try:
        def normalize_vi(text):
            text = (text or '').strip().lower().replace('đ', 'd')
            text = ''.join(c for c in unicodedata.normalize('NFD', text) if unicodedata.category(c) != 'Mn')
            text = re.sub(r'\s+', ' ', text)
            return text

        # Danh sách thành phố Việt Nam với tọa độ cố định
        vietnam_cities = {
            'ho chi minh': {'name': 'Hồ Chí Minh', 'lat': 10.8231, 'lon': 106.6297},
            'sai gon': {'name': 'Hồ Chí Minh', 'lat': 10.8231, 'lon': 106.6297},
            'ha noi': {'name': 'Hà Nội', 'lat': 21.0285, 'lon': 105.8542},
            'da nang': {'name': 'Đà Nẵng', 'lat': 16.0544, 'lon': 108.2022},
            'hai phong': {'name': 'Hải Phòng', 'lat': 20.8449, 'lon': 106.6881},
            'can tho': {'name': 'Cần Thơ', 'lat': 10.0452, 'lon': 105.7469},
            'nha trang': {'name': 'Nha Trang', 'lat': 12.2388, 'lon': 109.1967},
            'hue': {'name': 'Huế', 'lat': 16.4637, 'lon': 107.5909},
            'vung tau': {'name': 'Vũng Tàu', 'lat': 10.3460, 'lon': 107.0843},
            'da lat': {'name': 'Đà Lạt', 'lat': 11.9404, 'lon': 108.4583},
            'bien hoa': {'name': 'Biên Hòa', 'lat': 10.9510, 'lon': 106.8234},
            'vinh': {'name': 'Vinh', 'lat': 18.6796, 'lon': 105.6813},
            'quy nhon': {'name': 'Quy Nhơn', 'lat': 13.7830, 'lon': 109.2196},
            'thai binh': {'name': 'Thái Bình', 'lat': 20.4463, 'lon': 106.3366}
        }

        query_normalized = normalize_vi(query)

        # Kiểm tra xem có phải thành phố Việt Nam không
        if query_normalized in vietnam_cities:
            return vietnam_cities[query_normalized]

        # Nếu không phải, tìm kiếm qua API (ưu tiên Việt Nam)
        encoded_query = requests.utils.quote(query)
        encoded_query_normalized = requests.utils.quote(query_normalized)
        headers = {"User-Agent": "Mozilla/5.0"}

        url = f"https://nominatim.openstreetmap.org/search?q={encoded_query}&format=json&limit=1&accept-language=vi&countrycodes=vn"
        response = requests.get(url, headers=headers, timeout=10)
        data = response.json()

        if not data:
            fallback_url = f"https://nominatim.openstreetmap.org/search?q={encoded_query_normalized}&format=json&limit=1&accept-language=vi&countrycodes=vn"
            fallback_response = requests.get(fallback_url, headers=headers, timeout=10)
            data = fallback_response.json()

        if data and len(data) > 0:
            display_name = data[0].get('display_name', query)
            name_parts = display_name.split(',')
            short_name = name_parts[0].strip() if name_parts else display_name

            return {
                'name': short_name,
                'lat': float(data[0].get('lat', 0)),
                'lon': float(data[0].get('lon', 0))
            }
        return None
    except Exception as e:
        print(f"Error searching location: {e}")
        return None


@tools_bp.route('/weather', methods=['GET', 'POST'])
@login_required
def weather():
    """Trang công cụ dự báo thời tiết"""

    # Weather icons mapping
    weather_icons = {
        0: "☀️", 1: "🌤️", 2: "⛅", 3: "☁️",
        45: "🌫️", 48: "🌫️",
        51: "🌧️", 53: "🌧️", 55: "🌧️",
        61: "🌧️", 63: "🌧️", 65: "🌧️",
        71: "❄️", 73: "❄️", 75: "❄️",
        80: "🌦️", 81: "🌦️", 82: "⛈️",
        95: "⛈️", 96: "⛈️", 99: "⛈️",
    }

    # Weather names mapping
    weather_names = {
        0: "Trời quang", 1: "Ít mây", 2: "Nhiều mây",
        3: "Nhiều mây", 45: "Sương mù", 48: "Sương mù",
        51: "Mưa phùn nhẹ", 53: "Mưa phùn vừa", 55: "Mưa phùn lớn",
        61: "Mưa nhẹ", 63: "Mưa vừa", 65: "Mưa lớn",
        71: "Tuyết nhẹ", 73: "Tuyết vừa", 75: "Tuyết lớn",
        80: "Mưa rào", 81: "Mưa rào mạnh", 82: "Mưa rất mạnh",
        95: "Sấm mưa", 96: "Mưa to", 99: "Mưa to",
    }

    # Default location
    location = {"name": "Hà Nội", "lat": 21.0285, "lon": 105.8542}
    error_message = None

    # Handle location from map click (GET)
    if request.method == 'GET':
        lat = request.args.get('lat', type=float)
        lon = request.args.get('lon', type=float)
        name = (request.args.get('name') or '').strip()

        if (
            lat is not None and lon is not None
            and math.isfinite(lat) and math.isfinite(lon)
            and -90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0
        ):
            location = {
                'name': name[:100] or get_city_from_coords(lat, lon),
                'lat': lat,
                'lon': lon
            }

    # Handle location search by text (POST)
    if request.method == 'POST':
        location_query = request.form.get('location', '').strip()
        if location_query:
            result = search_location(location_query)
            if result:
                location = result
            else:
                error_message = f"Không tìm thấy địa điểm '{location_query}'"

    dates, temp_max, temp_min, precipitation, wind, codes = get_weather_7_days(location['lat'], location['lon'])

    weather_data = None
    if dates:
        # Tính nhiệt độ trung bình
        avg_temp = sum((temp_max[i] + temp_min[i]) / 2 for i in range(len(dates))) / len(dates) if dates else 0

        # Chuẩn bị dữ liệu cho từng ngày
        daily_data = []
        for i in range(len(dates)):
            code = codes[i] if i < len(codes) else 0
            daily_data.append({
                'date': dates[i],
                'temp_max': temp_max[i] if i < len(temp_max) else 0,
                'temp_min': temp_min[i] if i < len(temp_min) else 0,
                'precipitation': precipitation[i] if i < len(precipitation) else 0,
                'wind': wind[i] if i < len(wind) else 0,
                'code': code,
                'icon': weather_icons.get(code, "❓"),
                'name': weather_names.get(code, f"Mã {code}")
            })

        weather_data = {
            'name': location['name'],
            'lat': location['lat'],
            'lon': location['lon'],
            'avg_temp': round(avg_temp, 1),
            'daily': daily_data
        }

    return render_template(
        'tools/weather.html',
        weather_data=weather_data,
        error_message=error_message,
        selected_location=location,
        **_get_tools_page_context(),
    )


@tools_bp.route('/weather-hourly', methods=['POST'])
@login_required
def weather_hourly():
    """API lấy dữ liệu thời tiết theo giờ"""
    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({'success': False, 'message': 'Dữ liệu JSON không hợp lệ'}), 400
        raw_lat = data.get('lat')
        raw_lon = data.get('lon')
        raw_date = data.get('date')

        if raw_lat is None or raw_lon is None or not isinstance(raw_date, str) or not raw_date.strip():
            return jsonify({'success': False, 'message': 'Thiếu thông tin'}), 400

        if isinstance(raw_lat, bool) or isinstance(raw_lon, bool):
            return jsonify({'success': False, 'message': 'Tọa độ không hợp lệ'}), 400
        try:
            lat = float(raw_lat)
            lon = float(raw_lon)
        except (TypeError, ValueError):
            return jsonify({'success': False, 'message': 'Tọa độ không hợp lệ'}), 400
        if not (math.isfinite(lat) and math.isfinite(lon) and -90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0):
            return jsonify({'success': False, 'message': 'Tọa độ ngoài phạm vi cho phép'}), 400

        date = raw_date.strip()
        try:
            datetime.strptime(date, '%Y-%m-%d')
        except ValueError:
            return jsonify({'success': False, 'message': 'Ngày không hợp lệ (YYYY-MM-DD)'}), 400

        # Weather icons mapping
        weather_icons = {
            0: "☀️", 1: "🌤️", 2: "⛅", 3: "☁️",
            45: "🌫️", 48: "🌫️",
            51: "🌧️", 53: "🌧️", 55: "🌧️",
            61: "🌧️", 63: "🌧️", 65: "🌧️",
            71: "❄️", 73: "❄️", 75: "❄️",
            80: "🌦️", 81: "🌦️", 82: "⛈️",
            95: "⛈️", 96: "⛈️", 99: "⛈️",
        }

        weather_names = {
            0: "Trời quang", 1: "Ít mây", 2: "Nhiều mây",
            3: "Nhiều mây", 45: "Sương mù", 48: "Sương mù",
            51: "Mưa phùn nhẹ", 53: "Mưa phùn vừa", 55: "Mưa phùn lớn",
            61: "Mưa nhẹ", 63: "Mưa vừa", 65: "Mưa lớn",
            71: "Tuyết nhẹ", 73: "Tuyết vừa", 75: "Tuyết lớn",
            80: "Mưa rào", 81: "Mưa rào mạnh", 82: "Mưa rất mạnh",
            95: "Sấm mưa", 96: "Mưa to", 99: "Mưa to",
        }

        times, temps, precipitation, codes, wind = get_weather_hourly(lat, lon, date)

        if not times:
            return jsonify({'success': False, 'message': 'Không thể lấy dữ liệu'}), 500

        hourly_data = []
        for i in range(len(times)):
            code = codes[i] if i < len(codes) else 0
            hourly_data.append({
                'time': times[i],
                'temp': temps[i] if i < len(temps) else 0,
                'precipitation': precipitation[i] if i < len(precipitation) else 0,
                'wind': wind[i] if i < len(wind) else 0,
                'code': code,
                'icon': weather_icons.get(code, "❓"),
                'name': weather_names.get(code, f"Mã {code}")
            })

        return jsonify({'success': True, 'data': hourly_data}), 200

    except Exception:
        _log_exception('weather_hourly failed')
        return jsonify({'success': False, 'message': 'Không thể lấy dữ liệu thời tiết.'}), 500


@tools_bp.route('/captcha-solver')
def captcha_solver():
    """Trang tiện ích giải captcha"""
    return render_template('tools/captcha_solver.html', **_get_tools_page_context())


@tools_bp.route('/solve-captcha', methods=['POST'])
@login_required
def solve_captcha():
    """API giải captcha qua autocaptcha.pro"""
    limited = _check_tool_rate_limit(bucket='tools', suffix='solve_captcha')
    if limited is not None:
        return limited

    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({'success': False, 'message': 'Dữ liệu JSON không hợp lệ'}), 400
        raw_img = data.get('img')
        if raw_img is None:
            raw_img = ''
        if not isinstance(raw_img, str):
            return jsonify({'success': False, 'message': 'Ảnh captcha không hợp lệ'}), 400
        img_data = raw_img.strip()
        raw_key = data.get('key')
        if raw_key is not None and not isinstance(raw_key, str):
            return jsonify({'success': False, 'message': 'API key không hợp lệ'}), 400
        key = (raw_key or '').strip() or os.getenv('AUTOCAPTCHA_KEY', '').strip()

        if not img_data:
            return jsonify({'success': False, 'message': 'Vui lòng dán hoặc chọn ảnh captcha'}), 400

        if len(img_data) > SOLVE_CAPTCHA_MAX_IMG_CHARS:
            return jsonify({'success': False, 'message': 'Ảnh captcha vượt quá giới hạn 2MB'}), 413

        if not img_data.startswith('data:image/'):
            return jsonify({'success': False, 'message': 'Ảnh không đúng định dạng data URL'}), 400

        if not key:
            return jsonify({'success': False, 'message': 'Chưa cấu hình API key giải captcha.'}), 400

        payload = {
            'key': key,
            'type': 'imagetotext',
            'img': img_data
        }

        response = requests.post(
            'https://autocaptcha.pro/apiv3/process',
            json=payload,
            headers={'Content-Type': 'application/json'},
            timeout=60,
            verify=True,
        )

        try:
            api_data = response.json()
        except Exception:
            return jsonify({'success': False, 'message': 'API captcha trả về dữ liệu không hợp lệ'}), 502

        if response.status_code >= 400:
            message = api_data.get('message') if isinstance(api_data, dict) else None
            return jsonify({'success': False, 'message': message or 'Lỗi từ API captcha'}), response.status_code

        result_text = ''
        if isinstance(api_data, dict):
            candidates = [
                api_data.get('text'),
                api_data.get('result'),
                api_data.get('captcha'),
                api_data.get('code')
            ]

            data_field = api_data.get('data')
            if isinstance(data_field, dict):
                candidates.extend([
                    data_field.get('text'),
                    data_field.get('result'),
                    data_field.get('captcha'),
                    data_field.get('code')
                ])

            for val in candidates:
                if isinstance(val, str) and val.strip():
                    result_text = val.strip()
                    break

        if not result_text:
            return jsonify({
                'success': False,
                'message': 'Không đọc được kết quả captcha từ API',
                'raw': api_data
            }), 502

        return jsonify({'success': True, 'result': result_text, 'raw': api_data}), 200

    except requests.Timeout:
        return jsonify({'success': False, 'message': 'Timeout khi gọi API captcha'}), 504
    except requests.RequestException:
        return jsonify({'success': False, 'message': 'Không thể kết nối API captcha'}), 502
    except Exception:
        _log_exception('solve_captcha failed')
        return jsonify({'success': False, 'message': 'Không thể giải captcha.'}), 500


# ============================================================
# TOOL: ĐỌC EMAIL (OAUTH2 & GRAPH API - DONGVANFB)
# ============================================================

DONGVANFB_TOOLS_API_BASE = 'https://tools.dongvanfb.net/api'
DONGVANFB_ALLOWED_CODE_TYPES = {
    'all', 'facebook', 'instagram', 'twitter', 'apple', 'tiktok',
    'amazon', 'lazada', 'kakaotalk', 'google', 'shopee', 'telegram', 'wechat',
}


def parse_mail_oauth_line(raw_line: str):
    """Phân tách chuỗi email|password|refresh_token|client_id (hoặc email|refresh_token|client_id)."""
    text_line = (raw_line or '').strip()
    if not text_line:
        return None
    normalized = re.sub(r'[ \t]*\|[ \t]*', '|', text_line)
    if '|' not in normalized:
        normalized = re.sub(r'[\t ]+', '|', normalized)
    parts = [p.strip() for p in normalized.split('|') if p.strip() != '']
    if len(parts) < 3:
        return {
            'valid': False,
            'email': parts[0] if parts else text_line[:60],
            'error': 'Sai định dạng (cần email|password|refresh_token|client_id)',
        }
    if len(parts) == 3:
        email_addr, pwd, refresh_token, client_id = parts[0], '', parts[1], parts[2]
    else:
        email_addr, pwd, refresh_token, client_id = parts[0], parts[1], parts[2], parts[3]
    if '@' not in email_addr:
        return {
            'valid': False,
            'email': email_addr[:80],
            'error': 'Địa chỉ email không hợp lệ',
        }
    return {
        'valid': True,
        'email': email_addr,
        'password': pwd,
        'refresh_token': refresh_token,
        'client_id': client_id,
    }


def _format_dongvan_sender(raw_from):
    if isinstance(raw_from, list):
        items = []
        for entry in raw_from:
            if isinstance(entry, dict):
                name = (entry.get('name') or '').strip()
                addr = (entry.get('address') or '').strip()
                if name and addr and name.lower() != addr.lower():
                    items.append(f'{name} <{addr}>')
                elif addr or name:
                    items.append(addr or name)
            elif entry:
                items.append(str(entry).strip())
        return ', '.join(items)
    if isinstance(raw_from, dict):
        name = (raw_from.get('name') or '').strip()
        addr = (raw_from.get('address') or '').strip()
        return f'{name} <{addr}>' if (name and addr) else (addr or name)
    return str(raw_from or '').strip()


def _strip_html_snippet(raw_html: str, max_len: int = 130) -> str:
    if not raw_html:
        return ''
    cleaned = re.sub(r'<style[\s\S]*?</style>', ' ', raw_html, flags=re.IGNORECASE)
    cleaned = re.sub(r'<script[\s\S]*?</script>', ' ', cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r'<[^>]+>', ' ', cleaned)
    cleaned = html.unescape(cleaned).replace('\xa0', ' ')
    cleaned = re.sub(r'\s+', ' ', cleaned).strip()
    if len(cleaned) > max_len:
        return cleaned[:max_len].rstrip() + '...'
    return cleaned


def _dongvan_headers():
    return {
        'Accept': 'application/json, text/plain, */*',
        'Content-Type': 'application/json',
        'Origin': 'https://dongvanfb.net',
        'Referer': 'https://dongvanfb.net/',
        'User-Agent': (
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
            'AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
        ),
    }


@tools_bp.route('/check-email')
@login_required
def check_email_page():
    return render_template('tools/check_email.html')


@tools_bp.route('/api/check-email', methods=['POST'])
@login_or_api_key_required
def api_check_email():
    limited = _check_tool_rate_limit(bucket='tools', suffix='check_email')
    if limited is not None:
        return limited
    data = _parse_json_dict()
    lines = data.get('lines') if data is not None else None
    if (not isinstance(lines, list) or not 1 <= len(lines) <= CHECK_EMAIL_MAX_LINES
            or any(not isinstance(line, str) or not line.strip()
                   or len(line) > CHECK_EMAIL_MAX_LINE_CHARS or '\n' in line or '\r' in line
                   for line in lines)):
        return jsonify(success=False, message='Cần từ 1 đến 5.000 dòng, mỗi dòng tối đa 16.384 ký tự.'), 400
    if sum(len(line.encode('utf-8')) for line in lines) > CHECK_EMAIL_MAX_BYTES:
        return jsonify(success=False, message='Mỗi lượt kiểm tra tối đa 16 MB.'), 413
    if not _CHECK_EMAIL_SLOTS.acquire(blocking=False):
        response = jsonify(success=False, message='Công cụ đang bận, vui lòng thử lại sau.')
        response.status_code = 429
        response.headers['Retry-After'] = '5'
        return response
    streaming = False
    try:
        pending = []
        statuses = ['unknown'] * len(lines)
        for index, line in enumerate(lines):
            parsed = parse_oauth2_account_line(line)
            if parsed:
                pending.append((index, f"{parsed['email']}|x|{parsed['refresh_token']}|{parsed['client_id']}"))
        if request.accept_mimetypes.best == 'text/event-stream':
            from services.email_check_stream import email_check_stream
            # The producer owns the capacity slot until it completes, including disconnects.
            streaming = True
            return email_check_stream(pending, statuses, _CHECK_EMAIL_SLOTS,
                check_oauth2_accounts_headless, current_app.logger)
        if pending:
            checked = check_oauth2_accounts_headless(
                [line for _, line in pending], max_workers=500, deadline_seconds=30.0)
            for local_index, (index, _) in enumerate(pending):
                status = checked.get(local_index, 'unknown')
                statuses[index] = status if status in ('live', 'die') else 'unknown'
        response = jsonify(success=True,
            results=[{'index': index, 'status': status} for index, status in enumerate(statuses)],
            counts={status: statuses.count(status) for status in ('live', 'die', 'unknown')})
        response.headers['Cache-Control'] = 'no-store'
        return response
    except Exception:
        current_app.logger.warning('Email checker batch failed')
        return jsonify(success=False, message='Chưa thể kiểm tra email, vui lòng thử lại sau.'), 503
    finally:
        if not streaming:
            _CHECK_EMAIL_SLOTS.release()


@tools_bp.route('/read-mail')
@login_required
def read_mail_page():
    """Trang công cụ Đọc Email qua OAuth2 / Graph API."""
    return render_template('tools/read_mail.html')


@tools_bp.route('/api/read-mail/messages', methods=['POST'])
@login_or_api_key_required
def api_read_mail_messages():
    """Đọc danh sách thư trong hòm mail (mặc định OAuth2, hỗ trợ Graph API)."""
    data = _parse_json_dict()
    if data is None:
        return jsonify({'success': False, 'status': False, 'message': 'Dữ liệu JSON không hợp lệ', 'messages': []}), 400
    mode = (data.get('mode') or data.get('typecheck') or 'oauth2').strip().lower() if isinstance(data.get('mode') or data.get('typecheck') or 'oauth2', str) else 'oauth2'
    if mode not in ('oauth2', 'graph'):
        mode = 'oauth2'

    raw_line = (data.get('line') or '').strip() if isinstance(data.get('line'), str) else ''
    if raw_line:
        parsed = parse_mail_oauth_line(raw_line)
        if not parsed or not parsed.get('valid'):
            return jsonify({
                'success': False,
                'status': False,
                'email': (parsed or {}).get('email') or '',
                'error_type': 'format',
                'message': (parsed or {}).get('error') or 'Dữ liệu đầu vào không hợp lệ',
                'messages': [],
            }), 400
        email_addr = parsed['email']
        pwd = parsed['password']
        refresh_token = parsed['refresh_token']
        client_id = parsed['client_id']
    else:
        email_addr = (data.get('email') or '').strip()
        pwd = (data.get('pass') or data.get('password') or '').strip()
        refresh_token = (data.get('refresh_token') or '').strip()
        client_id = (data.get('client_id') or '').strip()
        if not email_addr or '@' not in email_addr or not refresh_token or not client_id:
            return jsonify({
                'success': False,
                'status': False,
                'email': email_addr,
                'error_type': 'format',
                'message': 'Thiếu email, refresh_token hoặc client_id.',
                'messages': [],
            }), 400

    try:
        upstream_data = read_oauth_mail(email_addr, refresh_token, client_id)
    except requests.Timeout:
        return jsonify({
            'success': False,
            'status': False,
            'email': email_addr,
            'error_type': 'error',
            'message': 'Quá thời gian chờ phản hồi từ máy chủ mail.',
            'messages': [],
        }), 504
    except (requests.RequestException, ValueError):
        return jsonify({
            'success': False,
            'status': False,
            'email': email_addr,
            'error_type': 'error',
            'message': 'Lỗi kết nối tới máy chủ đọc mail!',
            'messages': [],
        }), 502

    if not isinstance(upstream_data, dict):
        return jsonify({
            'success': False,
            'status': False,
            'email': email_addr,
            'error_type': 'error',
            'message': 'Phản hồi máy chủ mail không hợp lệ.',
            'messages': [],
        }), 502

    ok = bool(upstream_data.get('status'))
    raw_messages = upstream_data.get('messages') if isinstance(upstream_data.get('messages'), list) else []
    normalized_messages = []
    for idx, msg in enumerate(raw_messages, start=1):
        if not isinstance(msg, dict):
            continue
        html_body = str(msg.get('message') or '')
        subject = str(msg.get('subject') or '').strip()
        normalized_messages.append({
            'stt': idx,
            'uid': msg.get('uid'),
            'date': str(msg.get('date') or '').strip(),
            'from': _format_dongvan_sender(msg.get('from')),
            'subject': subject,
            'snippet': _strip_html_snippet(html_body),
            'code': str(msg.get('code') or '').strip(),
            'message_html': html_body,
        })

    content_note = str(upstream_data.get('content') or '').strip()
    if not ok:
        return jsonify({
            'success': False,
            'status': False,
            'mode': mode,
            'email': str(upstream_data.get('email') or email_addr),
            'error_type': 'error',
            'message': content_note or 'Lỗi xác thực OAuth2 / Token hết hạn!',
            'messages': [],
        }), 200

    return jsonify({
        'success': True,
        'status': True,
        'mode': mode,
        'email': str(upstream_data.get('email') or email_addr),
        'code': str(upstream_data.get('code') or '').strip(),
        'content': content_note,
        'empty': len(normalized_messages) == 0,
        'messages': normalized_messages,
    }), 200


@tools_bp.route('/api/read-mail/code', methods=['POST'])
@login_or_api_key_required
def api_read_mail_code():
    """Lấy nhanh mã OTP từ hòm mail qua OAuth2 theo dịch vụ (facebook, instagram, tiktok, all...)."""
    data = _parse_json_dict()
    if data is None:
        return jsonify({'success': False, 'status': False, 'message': 'Dữ liệu JSON không hợp lệ'}), 400
    raw_type = data.get('type')
    service_type = raw_type.strip().lower() if isinstance(raw_type, str) else 'all'
    if service_type not in DONGVANFB_ALLOWED_CODE_TYPES:
        service_type = 'all'

    raw_line = (data.get('line') or '').strip() if isinstance(data.get('line'), str) else ''
    if raw_line:
        parsed = parse_mail_oauth_line(raw_line)
        if not parsed or not parsed.get('valid'):
            return jsonify({
                'success': False,
                'status': False,
                'email': (parsed or {}).get('email') or '',
                'message': (parsed or {}).get('error') or 'Dữ liệu đầu vào không hợp lệ',
            }), 400
        email_addr = parsed['email']
        refresh_token = parsed['refresh_token']
        client_id = parsed['client_id']
    else:
        email_addr = (data.get('email') or '').strip()
        refresh_token = (data.get('refresh_token') or '').strip()
        client_id = (data.get('client_id') or '').strip()
        if not email_addr or '@' not in email_addr or not refresh_token or not client_id:
            return jsonify({
                'success': False,
                'status': False,
                'email': email_addr,
                'message': 'Thiếu email, refresh_token hoặc client_id.',
            }), 400

    try:
        upstream_data = read_oauth_mail(email_addr, refresh_token, client_id, service_type=service_type)
    except requests.Timeout:
        return jsonify({
            'success': False,
            'status': False,
            'email': email_addr,
            'message': 'Quá thời gian chờ khi lấy mã xác nhận.',
        }), 504
    except (requests.RequestException, ValueError):
        return jsonify({
            'success': False,
            'status': False,
            'email': email_addr,
            'message': 'Lỗi kết nối tới máy chủ lấy mã!',
        }), 502

    if not isinstance(upstream_data, dict):
        return jsonify({
            'success': False,
            'status': False,
            'email': email_addr,
            'message': 'Phản hồi máy chủ không hợp lệ.',
        }), 502

    ok = bool(upstream_data.get('status'))
    return jsonify({
        'success': ok,
        'status': ok,
        'type': service_type,
        'email': str(upstream_data.get('email') or email_addr),
        'code': str(upstream_data.get('code') or '').strip(),
        'content': str(upstream_data.get('content') or '').strip(),
        'date': str(upstream_data.get('date') or '').strip(),
    }), 200


GETAUTH_LOGIN_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'getauth_lib.py')


def _parse_getauth_line(raw_line):
    """email|password[|recovery_email] hoặc email|password|refresh_token|client_id|recovery_email."""
    parts = [p.strip() for p in (raw_line or '').strip().split('|')]
    if len(parts) == 2:
        parts.append('')
    if len(parts) == 3:
        parts = [parts[0], parts[1], '', '', parts[2]]
    if len(parts) != 5 or not parts[0] or '@' not in parts[0] or not parts[1]:
        return None
    return {'email': parts[0], 'password': parts[1], 'refresh': parts[2], 'client_id': parts[3], 'recovery': parts[4]}


@tools_bp.route('/getauth-login')
@login_required
def getauth_login_page():
    """Trang GetAuth Login — Outlook/Hotmail login lấy refresh_token."""
    return render_template('tools/getauth_login.html', **_get_tools_page_context('getauth_login'))


@tools_bp.route('/api/getauth-login', methods=['POST'])
@login_or_api_key_required
def api_getauth_login():
    """Chạy getauth_lib.py qua stdin, trả về dòng email|password|refresh_token|client_id|recovery_email."""
    data = _parse_json_dict()
    if data is None:
        return jsonify({'success': False, 'message': 'Dữ liệu JSON không hợp lệ'}), 400
    raw_input = data.get('line') if data.get('line') is not None else data.get('input_str')
    if raw_input is not None and not isinstance(raw_input, str):
        return jsonify({'success': False, 'message': 'Dữ liệu dòng không hợp lệ.'}), 400
    lines = [l.strip() for l in (raw_input or '').splitlines() if l.strip()]
    if not lines:
        return jsonify({'success': False, 'message': 'Nhập ít nhất 1 dòng email|password[|recovery_email].'}), 400
    if len(lines) > GETAUTH_MAX_LINES:
        return jsonify({'success': False, 'message': f'Tối đa {GETAUTH_MAX_LINES} dòng mỗi lần chạy.'}), 400
    password_only = data.get('password_only') is True
    raw_fvia = data.get('fvia_token')
    fvia_token = raw_fvia.strip() if isinstance(raw_fvia, str) else ''
    results = []
    deadline = time.monotonic() + GETAUTH_TOTAL_BUDGET_SECONDS
    for raw in lines:
        parsed = _parse_getauth_line(raw)
        if not parsed:
            results.append({'email': raw[:80], 'success': False, 'message': 'Sai định dạng.'})
            continue
        remaining = deadline - time.monotonic()
        if remaining <= 1.0:
            results.append({'email': parsed['email'], 'success': False, 'message': 'Quá thời gian xử lý tối đa.'})
            continue
        stdin_line = f"{parsed['email']}|{parsed['password']}" if password_only else '|'.join(
            [parsed['email'], parsed['password'], parsed['refresh'], parsed['client_id'], parsed['recovery']])
        env = os.environ.copy()
        if fvia_token:
            env['FVIA_TOKEN'] = fvia_token
        try:
            proc = subprocess.run(
                [sys.executable, '-I', GETAUTH_LOGIN_SCRIPT],
                input=stdin_line + '\n', capture_output=True, text=True,
                encoding='utf-8', errors='replace', timeout=min(GETAUTH_TOTAL_BUDGET_SECONDS, remaining), env=env,
            )
        except subprocess.TimeoutExpired:
            results.append({'email': parsed['email'], 'success': False, 'message': 'Quá thời gian chờ.'})
            continue
        out = (proc.stdout or '').strip()
        fields = out.split('|')
        if proc.returncode == 0 and len(fields) == 5 and fields[0] == parsed['email'] and fields[2]:
            if password_only:
                fields[4] = parsed['recovery']
            results.append({'email': parsed['email'], 'success': True, 'line': '|'.join(fields)})
        else:
            if proc.stderr and has_app_context():
                current_app.logger.warning('getauth_lib failed for %s: %s', parsed['email'], proc.stderr.strip()[-300:])
            results.append({'email': parsed['email'], 'success': False, 'message': 'Login không trả về refresh token.'})
    ok = [r for r in results if r.get('success')]
    return jsonify({'success': bool(ok), 'results': results, 'lines': [r['line'] for r in ok]}), 200
