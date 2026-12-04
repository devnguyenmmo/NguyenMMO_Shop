# ============================================================
# API ROUTES - JSON ENDPOINTS
# ============================================================
# Cung cấp API dạng JSON cho các chức năng chính
# Mỗi response đều có format: { success, message, data }
# ============================================================

from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from utils.account_data import split_oauth_account_timestamp, without_oauth_timestamp
from utils.order_limits import MAX_ORDER_QUANTITY, parse_order_quantity
from app.utils.datetime_utils import utc_now, VN_TZ
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.request import Request, urlopen
from threading import Lock, local
import json
import math
import os
import re
import ssl
import threading
import time
import requests
from requests.adapters import HTTPAdapter
from read_email import classify_oauth_refresh_response, read_oauth_mail, refresh_oauth_token
try:
    from check_email import check_oauth2_accounts_headless
except ImportError:
    check_oauth2_accounts_headless = None
from flask import Blueprint, current_app, request, jsonify, g
from flask_login import login_required, current_user
from functools import wraps
from sqlalchemy import func
from sqlalchemy.orm import joinedload, selectinload
from werkzeug.security import generate_password_hash
from models import (
    db, User, Product, Order, OrderItem, WalletTransaction, ApiKey,
    AccountItem, Category, PrivateAccountDelivery, CreationMachineStat,
    DiscountUsage, Setting, IpQualityRecord,
)
from utils.ip_helper import get_real_ip
from utils.rate_limit import hit as _rl_hit, is_rate_limit_enabled, limiter as _rl_limiter

api_bp = Blueprint('api', __name__, url_prefix='/api')

LIVE_CHECK_TIMEOUT = 10
LIVE_CHECK_WORKERS = 20
LIVE_CHECK_CACHE_MINUTES = 30
LIVE_SALE_BUDGET_SECONDS = 20
LIVE_SALE_BUDGET_MAX_SECONDS = 75
LIVE_SALE_CHUNK_SIZE = 200
OAUTH2_CHECK_BATCH_SIZE = 400
try:
    OAUTH2_CHECK_WORKERS = max(10, min(100, int(os.getenv('OAUTH2_CHECK_WORKERS', '80'))))
except ValueError:
    OAUTH2_CHECK_WORKERS = 80
OAUTH2_TOKEN_TIMEOUT = (2.5, 4)
OAUTH2_SALE_BUDGET_SECONDS = 20
OAUTH2_SALE_BUDGET_MAX_SECONDS = 85
OAUTH2_SALE_CHUNK_SIZE = 1500
OAUTH2_WARMUP_URL = 'https://login.microsoftonline.com/common/oauth2/v2.0/token'
OAUTH2_WARMUP_INTERVAL_SECONDS = 45


class _SharedSSLAdapter(HTTPAdapter):
    """Dùng chung 1 SSLContext cho toàn bộ pool để tránh nạp chứng chỉ Windows lặp lại trên mỗi luồng."""
    def __init__(self, ssl_context, **kwargs):
        self._ssl_context = ssl_context
        super().__init__(**kwargs)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        pool_kwargs['ssl_context'] = self._ssl_context
        return super().init_poolmanager(connections, maxsize, block=block, **pool_kwargs)


# Mỗi luồng 1 Session Keep-Alive (requests.Session không thread-safe).
_OAUTH2_SSL_CONTEXT = ssl.create_default_context()
_OAUTH2_POOL = ThreadPoolExecutor(max_workers=OAUTH2_CHECK_WORKERS, thread_name_prefix='oauth2')
_OAUTH2_CONNECTION = local()


def _thread_oauth2_session():
    s = getattr(_OAUTH2_CONNECTION, 'session', None)
    if s is None:
        s = requests.Session()
        s.mount('https://', _SharedSSLAdapter(
            _OAUTH2_SSL_CONTEXT, pool_connections=1, pool_maxsize=2,
        ))
        _OAUTH2_CONNECTION.session = s
    return s
_OAUTH2_LAST_ACTIVITY = 0.0
_OAUTH2_WARMER_LOCK = Lock()
_OAUTH2_WARMER_STARTED = False
DONGVAN_CHECK_MAIL_URL = 'https://dongvanfb.net/api/check_mail'
_UUID_RE = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')
_EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')
_ACCOUNT_TIME_COUNT_CACHE = OrderedDict()
_ACCOUNT_TIME_COUNT_LOCK = Lock()
_ACCOUNT_TIME_COUNT_TTL_SECONDS = 20.0
_ACCOUNT_TIME_COUNT_MAX_ENTRIES = 512

# ==================== CHECK LIVE SERVICE ====================

def check_single_uid_live(uid):
    """Check live status của một UID qua Facebook Graph API"""
    uid = str(uid).strip()
    if not uid:
        return 'die'

    headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36',
        'Accept': '*/*',
        'Accept-Encoding': 'identity',
        'Accept-Language': 'vi,vi-VN;q=0.9,en-US;q=0.6,en;q=0.5',
        'Cache-Control': 'no-cache',
        'Pragma': 'no-cache',
        'Origin': 'https://timuid.com',
        'Referer': 'https://timuid.com/',
        'Sec-Fetch-Dest': 'empty',
        'Sec-Fetch-Mode': 'cors',
        'Sec-Fetch-Site': 'cross-site',
    }

    try:
        url = f'https://graph.facebook.com/{uid}/picture?redirect=false'
        req = Request(url, headers=headers)
        with urlopen(req, timeout=LIVE_CHECK_TIMEOUT) as response:
            body = response.read().decode(response.headers.get_content_charset('utf-8'))
            parsed = json.loads(body)
            picture_data = parsed.get('data') or {}
            has_size = 'width' in picture_data and 'height' in picture_data
            return 'live' if has_size else 'die'
    except Exception:
        return 'unknown'


def extract_uid_from_account(account_data):
    """Trích xuất UID từ account_data (format: uid|pass|...)"""
    if not account_data:
        return ''
    first_part = account_data.split('|')[0].strip()
    if first_part and first_part.isdigit():
        return first_part
    return first_part if first_part else ''


# Thời gian nhúng trong account_data dạng "HH:MM DD/MM/YYYY" (vd: 16:54 23/07/2026)
_ACCOUNT_TIME_RE = re.compile(r'(\d{1,2}):(\d{2})\s+(\d{1,2})/(\d{1,2})/(\d{4})')


def extract_account_time(account_data):
    """Trích thời gian dạng 'HH:MM DD/MM/YYYY' trong account_data nếu có.
    Trả về datetime, hoặc None nếu không tìm thấy / không hợp lệ."""
    if not account_data:
        return None
    _, unix_time = split_oauth_account_timestamp(account_data)
    if unix_time is not None:
        return datetime.fromtimestamp(unix_time, timezone.utc).astimezone(VN_TZ).replace(tzinfo=None)
    match = _ACCOUNT_TIME_RE.search(str(account_data))
    if not match:
        return None
    hh, mm, dd, mon, yyyy = (int(x) for x in match.groups())
    try:
        return datetime(yyyy, mon, dd, hh, mm)
    except ValueError:
        return None


def sort_accounts_oldest_first(accounts, untimed_first=False):
    """Sắp xếp account để bán/giao: ưu tiên account có time CŨ NHẤT trước.

    Với Hotmail/Outlook, untimed_first đưa dữ liệu không có time lên trước.
    Các danh mục khác giữ cách xếp dữ liệu không có time ở sau. Dùng cho
    cả bán thường lẫn giao đơn đặt trước, đảm bảo hàng tồn lâu được bán trước.
    """
    def _key(acc):
        t = extract_account_time(getattr(acc, 'account_data', None))
        if t is not None:
            return (1 if untimed_first else 0, t.replace(tzinfo=VN_TZ).timestamp(), acc.id)
        return (0 if untimed_first else 1, 0, acc.id)
    return sorted(accounts, key=_key)


def _email_inventory_untimed_first(product):
    return product.is_outlook_hotmail_inventory


def _vn_now_naive():
    """Giờ hiện tại theo Asia/Ho_Chi_Minh dạng naive (khớp time nhúng trong acc)."""
    return datetime.now(VN_TZ).replace(tzinfo=None)


def account_age_hours(account_data, now_vn=None):
    """Tuổi acc (giờ) tính từ time nhúng trong account_data. None nếu không có time."""
    t = extract_account_time(account_data)
    if t is None:
        return None
    if now_vn is None:
        now_vn = _vn_now_naive()
    return (now_vn - t).total_seconds() / 3600.0


def filter_accounts_by_age(accounts, min_hours, max_hours, now_vn=None):
    """Lọc list account theo khoảng TUỔI (giờ): min_hours <= tuổi <= max_hours.

    Acc không chứa time bị loại khi filter đang bật. min/max None => bỏ qua cận đó.
    """
    if min_hours is None and max_hours is None:
        return list(accounts)
    if now_vn is None:
        now_vn = _vn_now_naive()
    result = []
    for acc in accounts:
        age = account_age_hours(getattr(acc, 'account_data', None), now_vn)
        if age is None:
            continue
        if min_hours is not None and age < min_hours:
            continue
        if max_hours is not None and age > max_hours:
            continue
        result.append(acc)
    return result


def is_post_id_spam_qq_account_sellable(product, account_data, now=None):
    if not product or int(getattr(product, 'id', 0) or 0) != 7:
        return True

    raw = str(account_data or '').strip()
    if not raw:
        return False

    parts = [part.strip() for part in raw.split('|', 1)]
    if len(parts) != 2 or not parts[0] or not parts[1]:
        return False

    try:
        created_at_unix = int(parts[1])
    except (TypeError, ValueError):
        return False

    reference_time = now or datetime.utcnow()
    max_age_seconds = 28 * 24 * 60 * 60
    age_seconds = int(reference_time.timestamp()) - created_at_unix
    return 0 <= age_seconds <= max_age_seconds


def format_sold_account_data(product, account_data):
    if product and not getattr(product, 'category_check_oauth2_enabled', False) and int(getattr(product, 'id', 0) or 0) == 7:
        return extract_uid_from_account(account_data)
    return without_oauth_timestamp(account_data)


def get_live_check_cutoff(now=None):
    reference_time = now or datetime.utcnow()
    return reference_time - timedelta(minutes=LIVE_CHECK_CACHE_MINUTES)


def is_account_live_status_fresh(account, cutoff=None):
    cutoff = cutoff or get_live_check_cutoff()
    return bool(
        account.live_status in ('live', 'die')
        and account.live_checked_at
        and account.live_checked_at >= cutoff
    )


def check_uids_live(uids):
    """Check live danh sách UID song song với tổng wall-clock budget."""
    normalized_uids = [str(uid).strip() for uid in uids]
    results = {}
    pending_uids = []

    for uid in normalized_uids:
        if not uid:
            results[uid] = 'die'
        else:
            pending_uids.append(uid)

    if pending_uids:
        max_workers = min(LIVE_CHECK_WORKERS, len(pending_uids))
        deadline = time.monotonic() + LIVE_SALE_BUDGET_SECONDS
        executor = ThreadPoolExecutor(max_workers=max_workers)
        try:
            future_to_uid = {executor.submit(check_single_uid_live, uid): uid for uid in pending_uids}
            remaining = max(0.05, deadline - time.monotonic())
            try:
                for future in as_completed(future_to_uid, timeout=remaining):
                    uid = future_to_uid[future]
                    try:
                        results[uid] = future.result()
                    except Exception:
                        results[uid] = 'unknown'
            except TimeoutError:
                pass
            for future, uid in future_to_uid.items():
                if uid not in results:
                    future.cancel()
                    results[uid] = 'unknown'
        finally:
            executor.shutdown(wait=False, cancel_futures=True)

    return results


def _warm_single_oauth2_connection(_):
    try:
        _thread_oauth2_session().head(OAUTH2_WARMUP_URL, timeout=(2, 4))
    except requests.RequestException:
        pass


def warm_oauth2_connection_pool(count=None):
    """Mở sẵn kết nối HTTPS Keep-Alive tới Microsoft để đơn mua không bị trễ bắt tay TLS lạnh."""
    n = min(OAUTH2_CHECK_WORKERS, max(1, int(count or OAUTH2_CHECK_WORKERS)))
    list(_OAUTH2_POOL.map(_warm_single_oauth2_connection, range(n)))


def start_oauth2_pool_warmer():
    """Khởi động luồng nền giữ ấm pool kết nối OAuth2 (chỉ gọi khi chạy server thật)."""
    global _OAUTH2_WARMER_STARTED
    if os.getenv('OAUTH2_POOL_PREWARM', '1').strip() == '0':
        return
    with _OAUTH2_WARMER_LOCK:
        if _OAUTH2_WARMER_STARTED:
            return
        _OAUTH2_WARMER_STARTED = True

    def _loop():
        while True:
            try:
                idle_for = time.monotonic() - _OAUTH2_LAST_ACTIVITY
                if _OAUTH2_LAST_ACTIVITY == 0.0 or idle_for >= 30.0:
                    warm_oauth2_connection_pool(OAUTH2_CHECK_WORKERS)
            except Exception:
                pass
            time.sleep(OAUTH2_WARMUP_INTERVAL_SECONDS)

    threading.Thread(target=_loop, name='oauth2-pool-warmer', daemon=True).start()


def _check_oauth2_on_shared_connection(raw):
    return check_single_oauth2_live(raw, session=_thread_oauth2_session())


def check_oauth2_accounts_live(accounts_data):
    """Check OAuth2 with bounded headless checker; uncertain results remain unknown."""
    global _OAUTH2_LAST_ACTIVITY
    results = {}
    pending = []
    for idx, raw in enumerate(accounts_data):
        parsed = parse_oauth2_account_line(raw)
        if not parsed:
            results[idx] = 'unknown'
        else:
            pending.append((idx, f"{parsed['email']}|x|{parsed['refresh_token']}|{parsed['client_id']}"))
    if pending:
        _OAUTH2_LAST_ACTIVITY = time.monotonic()
        if check_oauth2_accounts_headless is not None:
            checked = check_oauth2_accounts_headless([line for _, line in pending], max_workers=OAUTH2_CHECK_WORKERS)
        else:
            statuses = _OAUTH2_POOL.map(_check_oauth2_on_shared_connection, [line for _, line in pending])
            checked = dict(enumerate(statuses))
        for local_idx, (idx, _) in enumerate(pending):
            results[idx] = checked.get(local_idx, 'unknown')
        _OAUTH2_LAST_ACTIVITY = time.monotonic()
    return results


def check_oauth2_dongvan(accounts_data):
    """DongvanFB trả mỗi dòng 1 JSON {email, status}. Thiếu kết quả/timeout giữ unknown, không suy ra DIE."""
    lines = []
    by_line = {}
    by_email = {}
    for idx, raw in enumerate(accounts_data):
        parsed = parse_oauth2_account_line(raw)
        if not parsed:
            continue
        # Chỉ gửi dữ liệu OAuth2 cần thiết, không gửi password/mail khôi phục.
        line = f"{parsed['email']}||{parsed['refresh_token']}|{parsed['client_id']}"
        lines.append(line)
        by_line.setdefault(line, []).append(idx)
        by_email.setdefault(parsed['email'].lower(), []).append(idx)
    results = {}
    if not lines:
        return results
    deadline = time.monotonic() + 20
    try:
        with requests.post(
            DONGVAN_CHECK_MAIL_URL, json={'emails': lines, 'type': 'oauth2'},
            headers={'Accept': 'text/event-stream'}, stream=True, timeout=(5, 15),
        ) as response:
            if response.status_code != 200:
                return results
            for raw_line in response.iter_lines(chunk_size=1024):
                if time.monotonic() > deadline:
                    break
                if not raw_line:
                    continue
                text = raw_line.decode('utf-8') if isinstance(raw_line, bytes) else raw_line
                text = text.strip()
                if text.startswith('data:'):
                    text = text[5:].strip()
                try:
                    event = json.loads(text)
                except ValueError:
                    continue
                if not isinstance(event, dict) or event.get('status') not in ('live', 'die', 'unknown'):
                    continue
                key = event.get('email')
                if not isinstance(key, str):
                    continue
                ids = by_line.get(key.strip(), [])
                if not ids and '|' not in key:
                    matches = by_email.get(key.strip().lower(), [])
                    ids = matches if len(matches) == 1 else []
                for idx in ids:
                    results[idx] = event['status']
                if len(results) == len(accounts_data):
                    break
    except (requests.RequestException, UnicodeError):
        pass  # Giữ kết quả đã nhận; phần còn thiếu vẫn unknown, không xuất bán.
    return results


def parse_oauth2_account_line(account_data):
    """Tách email, refresh_token, client_id từ chuỗi Hotmail/Outlook (3+ trường)."""
    if not account_data:
        return None
    parts = [p.strip() for p in str(account_data).strip().split('|')]
    if len(parts) < 3 or '@' not in parts[0]:
        return None
    if len(parts) == 3:
        email_addr, refresh_token, client_id = parts[0], parts[1], parts[2]
    else:
        email_addr, refresh_token, client_id = parts[0], parts[2], parts[3]
    if _UUID_RE.match(refresh_token) and not _UUID_RE.match(client_id):
        refresh_token, client_id = client_id, refresh_token
    if not refresh_token or not client_id:
        return None
    return {'email': email_addr, 'refresh_token': refresh_token, 'client_id': client_id}


def check_single_oauth2_live(account_data, session=None):
    """Đổi token qua read_email. Chỉ kết luận DIE khi có bằng chứng tài khoản bị khóa/xóa."""
    parsed = parse_oauth2_account_line(account_data)
    if not parsed:
        return 'unknown'
    try:
        resp = refresh_oauth_token(
            parsed['refresh_token'], parsed['client_id'],
            session=session or _thread_oauth2_session(),
            timeout=OAUTH2_TOKEN_TIMEOUT,
        )
        try:
            payload = resp.json()
        except ValueError:
            payload = None
    except requests.RequestException:
        return 'unknown'
    outcome = classify_oauth_refresh_response(resp.status_code, payload)
    if outcome == 'live':
        return 'live'
    if outcome == 'die' and isinstance(payload, dict):
        try:
            codes = {int(code) for code in (payload.get('error_codes') or [])}
        except (TypeError, ValueError):
            codes = set()
        description = str(payload.get('error_description') or '').lower()
        if codes & {50057} or 'user account is disabled' in description:
            return 'die'
    return 'unknown'


def _is_oauth2_account(account):
    product = getattr(account, 'product', None)
    if product is None and getattr(account, 'product_id', None):
        product = db.session.get(Product, account.product_id)
    return bool(product and product.category_check_oauth2_enabled)


def check_accounts_oauth2_and_classify(accounts, force=False):
    """Check OAuth2 Hotmail/Outlook cho danh sách account và phân loại LIVE / DIE."""
    live_accounts = []
    die_accounts = []
    now = datetime.utcnow()
    cutoff = get_live_check_cutoff(now)
    accounts_to_check = []

    for acc in accounts:
        if not force and is_account_live_status_fresh(acc, cutoff):
            if acc.live_status == 'live':
                live_accounts.append(acc)
            else:
                die_accounts.append(acc)
            continue
        accounts_to_check.append(acc)

    if accounts_to_check:
        statuses = check_oauth2_accounts_live([acc.account_data for acc in accounts_to_check])
        for idx, acc in enumerate(accounts_to_check):
            status = statuses.get(idx, 'unknown')
            if status == 'live':
                acc.live_status = 'live'
                acc.live_checked_at = now
                live_accounts.append(acc)
            elif status == 'die':
                acc.live_status = 'die'
                acc.live_checked_at = now
                die_accounts.append(acc)
            else:
                acc.live_status = 'unknown'
                acc.live_checked_at = None

    return {'live': live_accounts, 'die': die_accounts}


def check_accounts_live_and_classify(accounts, force=False):
    """
    Check live cho danh sách account và phân loại thành LIVE và DIE.
    Tự động dùng check OAuth2 Hotmail/Outlook nếu danh mục sản phẩm bật check_oauth2_enabled.
    Trả về: {'live': [account, ...], 'die': [account, ...]}
    """
    oauth2_accounts = [acc for acc in accounts if _is_oauth2_account(acc)]
    fb_accounts = [acc for acc in accounts if not _is_oauth2_account(acc)]

    live_accounts = []
    die_accounts = []

    if oauth2_accounts:
        oauth2_res = check_accounts_oauth2_and_classify(oauth2_accounts, force=force)
        live_accounts.extend(oauth2_res['live'])
        die_accounts.extend(oauth2_res['die'])

    now = datetime.utcnow()
    cutoff = get_live_check_cutoff(now)
    accounts_to_check = []

    for acc in fb_accounts:
        uid = extract_uid_from_account(acc.account_data)
        if not uid:
            acc.live_status = 'die'
            acc.live_checked_at = now
            die_accounts.append(acc)
            continue

        if not force and is_account_live_status_fresh(acc, cutoff):
            if acc.live_status == 'live':
                live_accounts.append(acc)
            else:
                die_accounts.append(acc)
            continue

        accounts_to_check.append((acc, uid))

    if accounts_to_check:
        statuses = check_uids_live([uid for _, uid in accounts_to_check])
        for acc, uid in accounts_to_check:
            status = statuses.get(uid, 'unknown')
            if status == 'live':
                acc.live_status = 'live'
                acc.live_checked_at = now
                live_accounts.append(acc)
            elif status == 'die':
                acc.live_status = 'die'
                acc.live_checked_at = now
                die_accounts.append(acc)
            else:
                acc.live_status = 'unknown'
                acc.live_checked_at = None

    return {'live': live_accounts, 'die': die_accounts}


def mark_die_accounts_deleted(accounts):
    """Đưa acc DIE chưa bán vào thùng rác, giữ cost_price để tính chi phí."""
    now = datetime.utcnow()
    deleted_count = 0
    for acc in accounts:
        if not acc.is_sold and not acc.is_deleted:
            acc.is_deleted = True
            acc.deleted_at = now
            deleted_count += 1
    return deleted_count


def persist_live_check_inventory(product):
    """Ghi acc DIE (và live_status) sau check lúc mua; cập nhật tồn kho."""
    if product is not None:
        product.sync_stock()
    db.session.commit()


TRASH_RETENTION_DAYS = 3


def purge_expired_trashed_accounts(days=TRASH_RETENTION_DAYS):
    """Xóa vĩnh viễn acc trong thùng rác quá `days` ngày (tính từ deleted_at).

    Chỉ xóa acc CHƯA BÁN để giữ lịch sử đơn hàng; acc đã bán giữ lại dù ở thùng rác.
    Thùng rác luôn lưu full account_data cho đến khi hết hạn.
    Acc cũ vào thùng rác mà chưa có deleted_at -> gán deleted_at=now để bắt đầu
    tính đủ 3 ngày (không xóa ngay để không mất hàng oan).
    Trả về số dòng đã xóa.
    """
    try:
        now = datetime.utcnow()
        # Backfill acc rác cũ chưa có mốc thời gian: bắt đầu đếm 3 ngày từ giờ.
        trash = AccountItem.deletable_trash_query()
        trash.filter(AccountItem.deleted_at.is_(None)).update(
            {AccountItem.deleted_at: now}, synchronize_session=False,
        )
        cutoff = now - timedelta(days=days)
        count = trash.filter(AccountItem.deleted_at < cutoff).delete(synchronize_session=False)
        db.session.commit()
        return count
    except Exception:
        db.session.rollback()
        return 0


class AccountsAlreadySold(Exception):
    """Một hoặc nhiều account vừa bị đơn khác lấy mất (mua đồng thời)."""


def claim_accounts_for_order_item(accounts, order_item_id):
    """Đánh dấu đã bán NGUYÊN TỬ cho danh sách account (kho chung).

    UPDATE ... WHERE is_sold = FALSE và kiểm tra rowcount: nếu 2 đơn mua đồng
    thời cùng chọn trúng một account thì chỉ một đơn chốt được, đơn còn lại
    nhận AccountsAlreadySold và phải rollback (không trừ tiền, không giao trùng).
    """
    ids = [acc.id for acc in accounts]
    if not ids:
        return
    now = utc_now()
    updated = (
        AccountItem.query
        .filter(
            AccountItem.id.in_(ids),
            db.or_(AccountItem.is_sold.is_(False), AccountItem.is_sold.is_(None)),
        )
        .update(
            {'is_sold': True, 'order_item_id': order_item_id, 'sold_at': now},
            synchronize_session=False,
        )
    )
    if updated != len(ids):
        raise AccountsAlreadySold()
    for acc in accounts:
        # Đồng bộ object trong session với giá trị vừa ghi (không phát sinh UPDATE khác giá trị).
        acc.is_sold = True
        acc.order_item_id = order_item_id
        acc.sold_at = now


def _prioritize_candidates_for_live_check(ordered_candidates, preserve_order=False):
    """Đưa acc đã check ra 'unknown' (vd AADSTS70000 service abuse) xuống cuối hàng đợi
    để không lãng phí thời gian check lặp lại ở đầu mọi đơn hàng."""
    if preserve_order:
        return ordered_candidates
    primary = []
    deferred = []
    for acc in ordered_candidates:
        if getattr(acc, 'live_status', None) == 'unknown' and extract_account_time(acc.account_data) is None:
            deferred.append(acc)
        else:
            primary.append(acc)
    return primary + deferred


def _sale_check_budget_seconds(required, oauth2_check):
    """Tính ngân sách thời gian check live theo số lượng mua, kẹp dưới timeout Cloudflare (100s)."""
    base = OAUTH2_SALE_BUDGET_SECONDS if oauth2_check else LIVE_SALE_BUDGET_SECONDS
    cap = OAUTH2_SALE_BUDGET_MAX_SECONDS if oauth2_check else LIVE_SALE_BUDGET_MAX_SECONDS
    qty = max(1, int(required or 1))
    per_account = 0.045 if oauth2_check else 0.06
    return min(cap, max(base, base + qty * per_account))


def _select_live_accounts_oldest_first_with_meta(ordered_candidates, required, oauth2_check):
    """Lấy đúng `required` account cũ nhất để check live; nếu thiếu m acc (die/lỗi)
    thì chỉ gọi đúng m acc cũ nhất kế tiếp để check cho tới khi đủ số lượng.
    Đơn số lượng lớn được chia chunk để kiểm soát deadline trước timeout proxy."""
    live_accounts = []
    cursor = 0
    total = len(ordered_candidates)
    timed_out = False
    deadline = time.monotonic() + _sale_check_budget_seconds(required, oauth2_check)
    chunk_cap = OAUTH2_SALE_CHUNK_SIZE if oauth2_check else LIVE_SALE_CHUNK_SIZE

    while len(live_accounts) < required and cursor < total:
        if time.monotonic() > deadline:
            timed_out = True
            break  # Hết thời gian chờ: dừng sớm tránh treo request/bot hoặc 524 Cloudflare.
        need = required - len(live_accounts)
        batch_size = min(need, chunk_cap)
        batch = ordered_candidates[cursor:cursor + batch_size]
        cursor += len(batch)
        if not batch:
            break

        classified = (
            check_accounts_oauth2_and_classify(batch, force=True)
            if oauth2_check
            else check_accounts_live_and_classify(batch, force=True)
        )
        live_accounts.extend(classified['live'])
        mark_die_accounts_deleted(classified['die'])

    return live_accounts, timed_out


def _select_live_accounts_oldest_first(ordered_candidates, required, oauth2_check):
    live_accounts, _ = _select_live_accounts_oldest_first_with_meta(
        ordered_candidates, required, oauth2_check
    )
    return live_accounts


def get_accounts_for_sale(product, quantity, user_id=None, min_hours=None, max_hours=None):
    """Chọn account để bán, có xét tồn kho độc lập theo user.

    Nếu min_hours/max_hours được set (lọc Time acc), CHẶN THẬT: chỉ bán account
    có tuổi (tính theo giờ VN từ time nhúng trong account_data) nằm trong khoảng.
    """
    if product.private_user_stock_enabled and user_id is None:
        raise ValueError('Thiếu user_id khi mua sản phẩm dùng kho riêng')

    now = datetime.utcnow()
    oauth2_check = product.category_check_oauth2_enabled
    base_query = product.available_accounts_query(user_id)

    # Lọc theo tuổi acc (Time acc) — ràng buộc thật danh sách acc được phép bán.
    if min_hours is not None or max_hours is not None:
        eligible_accounts = filter_accounts_by_age(
            base_query.order_by(AccountItem.id.asc()).all(), min_hours, max_hours
        )
        eligible_ids = [acc.id for acc in eligible_accounts]
        base_query = base_query.filter(AccountItem.id.in_(eligible_ids or [-1]))

    if not oauth2_check and int(getattr(product, 'id', 0) or 0) == 7:
        filtered_accounts = [
            acc for acc in base_query.order_by(AccountItem.id.asc()).all()
            if is_post_id_spam_qq_account_sellable(product, acc.account_data, now)
        ]
        available_count = len(filtered_accounts)

        if available_count < quantity:
            return {
                'success': False,
                'code': 'NOT_ENOUGH_ACCOUNTS',
                'available': available_count,
                'required': quantity,
                'message': f'Sản phẩm hiện chỉ còn {available_count} tài khoản, không đủ {quantity} tài khoản để thanh toán.',
                'accounts': [],
                'checked_live': False,
            }

        return {
            'success': True,
            'code': None,
            'available': available_count,
            'required': quantity,
            'message': None,
            'accounts': filtered_accounts[:quantity],
            'checked_live': False,
        }

    available_count = base_query.count()

    if available_count < quantity:
        return {
            'success': False,
            'code': 'NOT_ENOUGH_ACCOUNTS',
            'available': available_count,
            'required': quantity,
            'message': f'Sản phẩm hiện chỉ còn {available_count} tài khoản, không đủ {quantity} tài khoản để thanh toán.',
            'accounts': [],
            'checked_live': False,
        }

    # Hotmail/Outlook: dọn dòng không time trước, rồi time cũ nhất; ổn định theo ID.
    untimed_first = _email_inventory_untimed_first(product)
    ordered_candidates = sort_accounts_oldest_first(
        base_query.order_by(AccountItem.id.asc()).all(), untimed_first=untimed_first
    )

    if not product.effective_check_live_when_selling:
        return {
            'success': True,
            'code': None,
            'available': available_count,
            'required': quantity,
            'message': None,
            'accounts': ordered_candidates[:quantity],
            'checked_live': False,
        }

    prioritized_candidates = _prioritize_candidates_for_live_check(ordered_candidates, preserve_order=untimed_first)
    live_accounts, timed_out = _select_live_accounts_oldest_first_with_meta(
        prioritized_candidates, quantity, oauth2_check
    )

    if len(live_accounts) < quantity:
        # Mua hết kho: giao số live thật, tính tiền theo số giao (không fail cả đơn).
        if live_accounts and quantity == available_count:
            return {
                'success': True,
                'code': None,
                'partial': True,
                'available': available_count,
                'available_live': len(live_accounts),
                'required': quantity,
                'timed_out': timed_out,
                'message': None,
                'accounts': live_accounts,
                'checked_live': True,
            }
        if timed_out:
            fail_message = (
                f'Quá thời gian kiểm tra live (mới đạt {len(live_accounts)}/{quantity} tài khoản). '
                'Vui lòng chia nhỏ số lượng mỗi đơn hoặc thử lại.'
            )
        else:
            fail_message = 'Tạm hết hàng'
        return {
            'success': False,
            'code': 'NOT_ENOUGH_LIVE_ACCOUNTS',
            'available': available_count,
            'available_live': len(live_accounts),
            'required': quantity,
            'timed_out': timed_out,
            'message': fail_message,
            'accounts': [],
            'checked_live': True,
        }

    return {
        'success': True,
        'code': None,
        'available': available_count,
        'available_live': len(live_accounts),
        'required': quantity,
        'message': None,
        'accounts': live_accounts[:quantity],
        'checked_live': True,
    }


# ==================== PRE-ORDER (ĐẶT TRƯỚC) ====================

PREORDER_MIN_DEFAULT = 1
PREORDER_MAX_DEFAULT = 50
PREORDER_MAX_PER_USER_DEFAULT = 1
PREORDER_MAX_WAITING_ORDERS_DEFAULT = 5
PREORDER_MAX_WAITING_ACCOUNTS_DEFAULT = 100


def get_preorder_config():
    """Đọc cấu hình đặt trước dùng chung toàn hệ thống từ Setting.

    Trả về dict cấu hình. min/max được kẹp về khoảng hợp lệ (min>=1, max>=min);
    max_per_user là số đơn đặt trước đang chờ tối đa mỗi user (>=1).

    Giới hạn TỔNG toàn hệ thống có 2 chế độ độc lập, bật 1 / 2 / cả hai:
      - limit_orders_enabled + max_waiting_orders: chặn theo TỔNG SỐ ĐƠN đang chờ.
      - limit_accounts_enabled + max_waiting_accounts: chặn theo TỔNG SỐ ACC
        (số lượng đặt) chưa giao đang chờ.
    Đạt ngưỡng của chế độ đang bật -> ngừng nhận đặt trước."""
    from models import Setting

    def _flag(key, default='0'):
        return (Setting.get_value(key, default) or default).strip() == '1'

    enabled = (Setting.get_value('preorder_enabled', '1') or '1').strip() == '1'
    min_qty = Setting.get_int_value('preorder_min_qty', PREORDER_MIN_DEFAULT)
    max_qty = Setting.get_int_value('preorder_max_qty', PREORDER_MAX_DEFAULT)
    max_per_user = Setting.get_int_value('preorder_max_per_user', PREORDER_MAX_PER_USER_DEFAULT)
    limit_orders_enabled = _flag('preorder_limit_orders_enabled', '1')
    limit_accounts_enabled = _flag('preorder_limit_accounts_enabled', '0')
    max_waiting_orders = Setting.get_int_value('preorder_max_waiting_orders', PREORDER_MAX_WAITING_ORDERS_DEFAULT)
    max_waiting_accounts = Setting.get_int_value('preorder_max_waiting_accounts', PREORDER_MAX_WAITING_ACCOUNTS_DEFAULT)
    if min_qty < 1:
        min_qty = 1
    if max_qty < min_qty:
        max_qty = min_qty
    if max_per_user < 1:
        max_per_user = 1
    if max_waiting_orders < 1:
        max_waiting_orders = 1
    if max_waiting_accounts < 1:
        max_waiting_accounts = 1
    return {
        'enabled': enabled, 'min_qty': min_qty, 'max_qty': max_qty,
        'max_per_user': max_per_user,
        'limit_orders_enabled': limit_orders_enabled,
        'limit_accounts_enabled': limit_accounts_enabled,
        'max_waiting_orders': max_waiting_orders,
        'max_waiting_accounts': max_waiting_accounts,
    }


def _take_available_accounts(product, user_id, limit):
    """Lấy TỐI ĐA `limit` account khả dụng để giao dần cho đơn đặt trước.

    Khác get_accounts_for_sale (all-or-nothing): hàm này trả về bao nhiêu lấy
    được bấy nhiêu (có thể ít hơn limit) để phục vụ giao từng phần khi hàng về
    nhỏ giọt. Vẫn tôn trọng kho riêng theo user, sản phẩm id 7 và check-live.
    """
    if limit <= 0:
        return []

    base_query = product.available_accounts_query(user_id)
    oauth2_check = product.category_check_oauth2_enabled

    # Sản phẩm id 7: lọc theo điều kiện sellable, không check live.
    if not oauth2_check and int(getattr(product, 'id', 0) or 0) == 7:
        now = datetime.utcnow()
        result = []
        for acc in base_query.order_by(AccountItem.id.asc()).all():
            if is_post_id_spam_qq_account_sellable(product, acc.account_data, now):
                result.append(acc)
                if len(result) >= limit:
                    break
        return result

    # Đơn đặt trước: TRƯỚC KHI CHỐT phải bảo đảm acc giao là live. Bất kể
    # check_live_when_selling bật hay tắt, luôn lấy đúng số cần giao cũ nhất để
    # check và chỉ bù đúng số acc die/lỗi cho tới khi đủ hoặc hết kho.
    untimed_first = _email_inventory_untimed_first(product)
    ordered_candidates = _prioritize_candidates_for_live_check(
        sort_accounts_oldest_first(base_query.order_by(AccountItem.id.asc()).all(), untimed_first=untimed_first),
        preserve_order=untimed_first,
    )
    return _select_live_accounts_oldest_first(ordered_candidates, limit, oauth2_check)


def _account_cost_of(delivered_entry, fallback_cost):
    """Lấy chi phí của 1 dòng đã giao (AccountItem kho thường hoặc
    PrivateAccountDelivery kho riêng)."""
    direct_cost = getattr(delivered_entry, 'cost_price', None)
    if direct_cost is not None:
        return direct_cost or 0
    account_item_id = getattr(delivered_entry, 'account_item_id', None)
    if account_item_id is not None:
        acc = db.session.get(AccountItem, account_item_id)
        if acc is not None and acc.cost_price is not None:
            return acc.cost_price or 0
    return fallback_cost or 0


def _finalize_preorder_item_if_complete(item, order):
    """Nếu item đã giao ĐỦ số lượng -> chốt snapshot chi phí; nếu cả đơn đã đủ
    thì set preorder_status='fulfilled'."""
    if item.remaining_qty > 0:
        return
    product = item.product
    fallback_cost = (product.cost_price if product else 0) or 0
    total_cost = sum(_account_cost_of(a, fallback_cost) for a in item.delivered_accounts)
    qty = item.quantity or 1
    item.cost_price = total_cost / qty if qty else 0
    item.cost_snapshot = True
    if all(it.remaining_qty <= 0 for it in order.items):
        order.preorder_status = 'fulfilled'


def fulfill_preorders_for_product(product, commit=True):
    """Tự động giao (giao dần từng phần, FIFO theo thời điểm đặt) cho các đơn
    đặt trước còn chờ của sản phẩm này. Trả về số account đã giao."""
    if product is None:
        return 0

    waiting_items = (
        OrderItem.query
        .join(Order, OrderItem.order_id == Order.id)
        .filter(
            OrderItem.product_id == product.id,
            Order.is_preorder.is_(True),
            Order.preorder_status == 'waiting',
            Order.status != 'cancelled',
        )
        .order_by(Order.created_at.asc(), OrderItem.id.asc())
        .all()
    )
    if not waiting_items:
        return 0

    total_delivered = 0
    for item in waiting_items:
        order = item.order
        # Khoá dòng đơn (PostgreSQL) để không giao song song với thao tác hoàn
        # tiền / một tiến trình giao khác; đọc lại trạng thái sau khi khoá.
        _lock_order_row(order)
        if order.preorder_status != 'waiting' or order.status == 'cancelled':
            continue
        remaining = item.remaining_qty
        if remaining <= 0:
            _finalize_preorder_item_if_complete(item, order)
            continue

        accounts = _take_available_accounts(product, order.user_id, remaining)
        if not accounts:
            continue

        if not product.private_user_stock_enabled:
            try:
                with db.session.begin_nested():
                    claim_accounts_for_order_item(accounts, item.id)
            except AccountsAlreadySold:
                # Account vừa bị đơn mua khác lấy: bỏ qua lượt này, chu kỳ sau giao tiếp.
                continue
        for acc in accounts:
            if product.private_user_stock_enabled:
                db.session.add(PrivateAccountDelivery(
                    user_id=order.user_id,
                    order_item_id=item.id,
                    product_id=product.id,
                    account_item_id=acc.id,
                    account_data=format_sold_account_data(product, acc.account_data),
                ))
        total_delivered += len(accounts)
        # Đẩy các bản ghi giao vừa tạo xuống DB rồi làm mới quan hệ đang cache
        # để delivered_qty đọc đúng số vừa giao (nếu không item.accounts /
        # item.private_account_deliveries vẫn giữ giá trị cũ trong session).
        db.session.flush()
        db.session.expire(item, ['accounts', 'private_account_deliveries'])
        _finalize_preorder_item_if_complete(item, order)

    product.sync_stock()

    if commit:
        try:
            db.session.commit()
        except Exception:
            db.session.rollback()
            raise

    return total_delivered


def fulfill_all_waiting_preorders():
    """Quét tất cả sản phẩm đang có đơn đặt trước còn chờ và tự giao (FIFO).

    Dùng cho scheduler chạy nền: bất kể hàng về bằng đường nào (thêm account,
    chuyển kho, sửa DB trực tiếp, hay tồn kho có sẵn từ trước khi bật tính năng),
    cứ có đơn đặt trước đang chờ và còn hàng là giao trong vòng 1 chu kỳ. Trả về
    tổng số account đã giao trong lượt này."""
    product_ids = [
        pid for (pid,) in (
            db.session.query(OrderItem.product_id)
            .join(Order, OrderItem.order_id == Order.id)
            .filter(
                Order.is_preorder.is_(True),
                Order.preorder_status == 'waiting',
                Order.status != 'cancelled',
                OrderItem.product_id.isnot(None),
            )
            .distinct()
            .all()
        )
    ]
    if not product_ids:
        return 0

    total_delivered = 0
    for pid in product_ids:
        product = db.session.get(Product, pid)
        if product is None or getattr(product, 'is_deleted', False):
            continue
        try:
            total_delivered += fulfill_preorders_for_product(product, commit=True)
        except Exception:
            db.session.rollback()
    return total_delivered


def _lock_order_row(order):
    """Khoá dòng đơn hàng (SELECT ... FOR UPDATE trên PostgreSQL) đến hết
    transaction và đọc lại trạng thái đặt trước mới nhất từ DB.

    Dùng chung cho giao hàng đặt trước và hoàn tiền để hai thao tác không chạy
    chồng lên cùng một đơn (tránh vừa giao acc vừa hoàn tiền, hoặc hoàn 2 lần).
    """
    if order is None:
        return
    db.session.flush()
    if db.engine.dialect.name == 'postgresql':
        db.session.execute(db.text("SELECT id FROM orders WHERE id = :id FOR UPDATE"), {'id': order.id})
    db.session.refresh(order, attribute_names=['preorder_status', 'status'])


def refund_preorder_remaining(order):
    """Hoàn tiền phần CHƯA giao của đơn đặt trước, cộng lại số dư user và đánh
    dấu preorder_status='refunded'. KHÔNG commit (caller tự commit + audit).
    Trả về số tiền đã hoàn.

    Chống hoàn 2 lần trên cả PostgreSQL và SQLite: chỉ chấp nhận đơn có
    preorder_status='waiting' và status <> 'cancelled', chốt bằng UPDATE có điều kiện.
    """
    if not order or not order.is_preorder:
        return 0
    _lock_order_row(order)
    if order.preorder_status != 'waiting' or order.status == 'cancelled':
        return 0

    refund_total = 0.0
    for item in order.items:
        db.session.expire(item, ['accounts', 'private_account_deliveries'])
        item_remaining = item.remaining_qty
        if item_remaining > 0:
            refund_total += (item.price_at_purchase or 0) * item_remaining

    refund_total = round(min(refund_total, max(0.0, float(order.total_amount or 0))))

    if refund_total <= 0:
        # Không còn gì để hoàn -> nếu đã giao đủ thì coi như fulfilled.
        if order.preorder_remaining_qty <= 0:
            order.preorder_status = 'fulfilled'
        return 0

    # Chốt trạng thái nguyên tử trên mọi DB (kể cả SQLite không có FOR UPDATE).
    claimed = db.session.execute(
        db.text(
            "UPDATE orders SET preorder_status = 'refunded' "
            "WHERE id = :id AND is_preorder = :yes AND preorder_status = 'waiting' AND status <> 'cancelled'"
        ),
        {'id': order.id, 'yes': True},
    )
    if claimed.rowcount != 1:
        db.session.expire(order, ['preorder_status', 'status'])
        return 0

    # Cộng tiền nguyên tử (bỏ qua nếu đơn thuộc admin vì admin không bị trừ số dư khi đặt).
    order_user = db.session.get(User, order.user_id)
    if order_user is None or not order_user.is_admin():
        db.session.execute(
            db.text("UPDATE users SET balance = COALESCE(balance, 0) + :amount WHERE id = :uid"),
            {'amount': refund_total, 'uid': order.user_id},
        )
        user_obj = order.__dict__.get('user') or order_user
        if user_obj is not None:
            db.session.expire(user_obj, ['balance'])

    recalc_refunded_preorder_financials(order)
    order.preorder_status = 'refunded'
    # Chưa giao được gì mà hoàn toàn bộ -> đơn coi như đã hủy, không phải
    # "Thành công" trong danh sách đơn hàng.
    if order.preorder_delivered_qty <= 0:
        order.status = 'cancelled'
    return refund_total


def recalc_refunded_preorder_financials(order):
    """Đưa đơn đặt trước về đúng phần ĐÃ giao sau khi hoàn phần còn thiếu:
    quantity = số đã giao, cost_price = chi phí thực của account đã giao
    (cost_snapshot=True để không hiện 'Cần backfill'), total_amount trừ đi
    phần đã hoàn. KHÔNG commit."""
    reduced_amount = 0.0
    for item in order.items:
        item_remaining = item.remaining_qty
        if item_remaining <= 0:
            continue
        reduced_amount += (item.price_at_purchase or 0) * item_remaining
        delivered = item.delivered_qty
        product = item.product
        fallback_cost = (product.cost_price if product else 0) or 0
        total_cost = sum(_account_cost_of(a, fallback_cost) for a in item.delivered_accounts)
        item.quantity = delivered
        item.cost_price = (total_cost / delivered) if delivered else 0
        item.cost_snapshot = True

    if reduced_amount > 0:
        order.total_amount = max(0.0, (order.total_amount or 0) - reduced_amount)
        if order.total_before_discount:
            order.total_before_discount = max(0.0, order.total_before_discount - reduced_amount)
    return reduced_amount


def preorder_reserved_qty(product_or_id):
    """Tổng số account đang bị các đơn đặt trước còn chờ (waiting) giữ chỗ cho
    sản phẩm này = tổng phần CHƯA giao. Dùng để không bán phần kho đã hứa cho
    đơn đặt trước sớm hơn: hàng về ưu tiên fill đơn đặt trước trước, chỉ phần
    dư mới cho khách mua mới. Nhận cả object Product lẫn id."""
    product_id = getattr(product_or_id, 'id', product_or_id)
    if not product_id:
        return 0
    waiting_items = (
        OrderItem.query
        .join(Order, OrderItem.order_id == Order.id)
        .filter(
            OrderItem.product_id == product_id,
            Order.is_preorder.is_(True),
            Order.preorder_status == 'waiting',
        )
        .all()
    )
    return sum(item.remaining_qty for item in waiting_items)


def count_waiting_preorders():
    """Thống kê đơn đặt trước đang chờ (waiting) trên TOÀN hệ thống.

    Trả về dict {orders, accounts}: số ĐƠN đang chờ và tổng số ACC (phần chưa
    giao) đang chờ. Dùng để chặn nhận thêm đặt trước theo 2 chế độ giới hạn."""
    waiting_orders = (
        Order.query
        .filter(
            Order.is_preorder.is_(True),
            Order.preorder_status == 'waiting',
        )
        .all()
    )
    total_accounts = 0
    for order in waiting_orders:
        total_accounts += sum(item.remaining_qty for item in order.items)
    return {'orders': len(waiting_orders), 'accounts': total_accounts}


# ==================== HELPER FUNCTIONS ====================

def success_response(message='Thành công', data=None, status_code=200):
    """Response thành công"""
    response = {
        'success': True,
        'message': message,
        'data': data
    }
    return jsonify(response), status_code


def error_response(message='Đã xảy ra lỗi', status_code=400, headers=None):
    """Response lỗi"""
    response = {
        'success': False,
        'message': message,
        'data': None
    }
    resp = jsonify(response)
    if headers:
        for k, v in headers.items():
            resp.headers[k] = v
    return resp, status_code


def _rate_limit_error(message, retry_after):
    retry = max(1, int(retry_after or 1))
    resp = jsonify({
        'success': False,
        'message': message,
        'data': None,
        'retry_after': retry,
    })
    resp.status_code = 429
    resp.headers['Retry-After'] = str(retry)
    return resp


def _get_json_dict():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return None
    return data


def _parse_pagination(default_per_page=10):
    raw_page = request.args.get('page')
    raw_per_page = request.args.get('per_page')
    if raw_page is None or raw_page == '':
        page = 1
    else:
        try:
            page = int(raw_page)
        except (TypeError, ValueError):
            return None, None
    if raw_per_page is None or raw_per_page == '':
        per_page = default_per_page
    else:
        try:
            per_page = int(raw_per_page)
        except (TypeError, ValueError):
            return None, None
    if page < 1 or page > 10_000 or per_page < 1 or per_page > 100:
        return None, None
    return page, per_page


def _extract_bearer_token():
    auth_header = (request.headers.get('Authorization') or '').strip()
    if not auth_header.lower().startswith('bearer'):
        return False, ''
    parts = auth_header.split(None, 1)
    return True, (parts[1].strip() if len(parts) == 2 else '')


def _api_key_has_scope(api_key, *, is_admin_route=False):
    if api_key is None:
        return True
    raw_scopes = (getattr(api_key, 'scopes', None) or '').strip()
    if not raw_scopes:
        return True
    tokens = {s.strip().lower() for s in re.split(r'[\s,;]+', raw_scopes) if s.strip()}
    if '*' in tokens or 'all' in tokens:
        return True
    if is_admin_route:
        return 'admin' in tokens
    if request.method in ('POST', 'PUT', 'PATCH', 'DELETE'):
        return 'write' in tokens or 'admin' in tokens
    return 'read' in tokens or 'write' in tokens or 'admin' in tokens


def _authenticate_bearer_token(raw_key, *, touch_last_used=True):
    if not raw_key or len(raw_key) < 16:
        return None, None
    candidate_keys = ApiKey.query.filter_by(
        key_prefix=raw_key[:16],
        is_active=True,
    ).all()
    matched_key = None
    for key in candidate_keys:
        if key.verify_key(raw_key):
            matched_key = key
            break
    if not matched_key or not matched_key.user or not matched_key.user.is_active:
        return None, None
    if touch_last_used:
        matched_key.last_used_at = utc_now()
        try:
            db.session.commit()
        except Exception:
            db.session.rollback()
    g.api_key = matched_key
    g.api_user = matched_key.user
    g._bearer_auth_only = True
    return matched_key.user, matched_key


def admin_required_api(f):
    """Decorator kiểm tra quyền admin cho API"""
    @wraps(f)
    def decorated(*args, **kwargs):
        user = get_auth_user()
        if not user or not getattr(user, 'id', None):
            return error_response('Vui lòng đăng nhập', 401)
        if not user.is_admin():
            return error_response('Bạn không có quyền truy cập', 403)
        if not _api_key_has_scope(getattr(g, 'api_key', None), is_admin_route=True):
            return error_response('API key không có quyền admin', 403)
        return f(*args, **kwargs)
    return decorated


def login_required_api(f):
    """Decorator kiểm tra đăng nhập cho API (hỗ trợ session cookie hoặc Authorization: Bearer)."""
    @wraps(f)
    def decorated(*args, **kwargs):
        has_bearer, raw_key = _extract_bearer_token()
        if has_bearer:
            user, _ = _authenticate_bearer_token(raw_key)
            if not user:
                return error_response('Token không hợp lệ hoặc đã bị thu hồi', 401)
            return f(*args, **kwargs)
        if 'token' in request.args:
            return error_response(
                'Xác thực qua query parameter ?token= đã bị tắt. Vui lòng dùng header Authorization: Bearer <token>.',
                401,
            )
        if getattr(g, '_bearer_auth_only', False):
            if getattr(g, 'api_user', None) and g.api_user.is_active:
                return f(*args, **kwargs)
            return error_response('Token không hợp lệ hoặc đã bị thu hồi', 401)
        if not current_user.is_authenticated or not current_user.is_active:
            return error_response('Vui lòng đăng nhập', 401)
        g.api_user = current_user
        return f(*args, **kwargs)
    return decorated


def login_or_api_key_required(f):
    """Decorator cho phép auth bằng Authorization: Bearer <token> hoặc session web hợp lệ."""
    @wraps(f)
    def decorated(*args, **kwargs):
        has_bearer, raw_key = _extract_bearer_token()
        if has_bearer:
            user, api_key = _authenticate_bearer_token(raw_key)
            if not user:
                return error_response('Token không hợp lệ hoặc đã bị thu hồi', 401)
            if not _api_key_has_scope(api_key, is_admin_route=False):
                return error_response('API key không đủ quyền thực hiện thao tác này', 403)
            return f(*args, **kwargs)

        if 'token' in request.args:
            return error_response(
                'Xác thực qua query parameter ?token= đã bị tắt. Vui lòng dùng header Authorization: Bearer <token>.',
                401,
            )

        if not getattr(g, '_bearer_auth_only', False) and current_user.is_authenticated and current_user.is_active:
            g.api_user = current_user
            return f(*args, **kwargs)

        return error_response('Vui lòng đăng nhập hoặc cung cấp header Authorization: Bearer <token>', 401)
    return decorated


def get_auth_user():
    """Lấy user đã xác thực (session hoặc API key)"""
    return getattr(g, 'api_user', current_user)


def resolve_request_user():
    """Phân giải user từ Authorization: Bearer <token> hoặc session web.

    Không chấp nhận query parameter ?token=. Không trả về response lỗi — chỉ
    trả về User (hoặc None nếu không xác thực được), đồng thời set g.api_user.
    """
    has_bearer, raw_key = _extract_bearer_token()
    if has_bearer:
        user, _ = _authenticate_bearer_token(raw_key, touch_last_used=False)
        return user

    if 'token' in request.args:
        return None

    if not getattr(g, '_bearer_auth_only', False) and current_user.is_authenticated and current_user.is_active:
        g.api_user = current_user
        return current_user

    return None


# ==================== CREATION STATS API ====================

@api_bp.route('/creation-stats/push', methods=['POST'])
@login_or_api_key_required
@admin_required_api
def push_creation_stats():
    """Nhận snapshot thống kê tạo acc từ tool desktop theo từng máy/slot."""
    data = _get_json_dict()
    if data is None:
        return error_response('Dữ liệu JSON không hợp lệ', 400)

    raw_machine_name = data.get('machine_name')
    raw_machine_id = data.get('machine_id')
    if raw_machine_name is not None and not isinstance(raw_machine_name, str):
        return error_response('machine_name không hợp lệ', 400)
    if raw_machine_id is not None and not isinstance(raw_machine_id, str):
        return error_response('machine_id không hợp lệ', 400)
    machine_name = str(raw_machine_name or '').strip()[:120]
    machine_id = str(raw_machine_id or '').strip()[:64]
    if not machine_name:
        return error_response('Thiếu tên máy', 400)
    if not machine_id:
        return error_response('Thiếu mã máy', 400)

    existing_name = CreationMachineStat.query.filter(
        CreationMachineStat.machine_name == machine_name,
        CreationMachineStat.machine_id != machine_id,
    ).first()
    if existing_name:
        return error_response('Tên máy đã được máy khác sử dụng, vui lòng đổi tên máy trong main.py', 409)

    slots = data.get('slots') if data.get('slots') is not None else []
    if not isinstance(slots, list) or len(slots) > 500:
        return error_response('Dữ liệu slots không hợp lệ', 400)

    def _int_nonneg(value):
        try:
            return max(0, int(value or 0))
        except (TypeError, ValueError):
            return 0

    def _float_nonneg(value):
        try:
            return max(0.0, float(value or 0))
        except (TypeError, ValueError):
            return 0.0

    elapsed_seconds = _float_nonneg(data.get('session_elapsed_seconds'))
    now = utc_now()
    updated = 0

    for item in slots:
        if not isinstance(item, dict):
            continue
        slot_name = str(item.get('slot') or item.get('slot_name') or '').strip()[:50]
        if not slot_name:
            continue
        row = CreationMachineStat.query.filter_by(
            machine_id=machine_id,
            slot_name=slot_name,
        ).first()
        if row is None:
            row = CreationMachineStat(machine_name=machine_name, machine_id=machine_id, slot_name=slot_name)
            db.session.add(row)
        row.machine_name = machine_name
        row.machine_id = machine_id
        row.total = _int_nonneg(item.get('total'))
        row.live = _int_nonneg(item.get('live'))
        row.die = _int_nonneg(item.get('die'))
        row.fail = _int_nonneg(item.get('fail'))
        row.elapsed_seconds = elapsed_seconds
        row.avg_loop_seconds = _float_nonneg(item.get('avg_loop_seconds')) if item.get('avg_loop_seconds') is not None else None
        row.last_seen_at = now
        updated += 1

    try:
        db.session.commit()
    except Exception:
        db.session.rollback()
        current_app.logger.exception('push_creation_stats failed')
        return error_response('Lưu thống kê lỗi, vui lòng thử lại', 500)

    return success_response('Đã cập nhật thống kê tạo', {'updated': updated})


# ==================== IP QUALITY API ====================
# Đọc/ghi trực tiếp file checkip.txt (không dùng DB)

from utils.ip_quality import load_ip_stats, append_record, remove_uid_from_file


def _get_ip_quality_enabled():
    raw = str(Setting.get_value('ip_quality_check_enabled', '1') or '').strip().lower()
    return raw not in {'0', 'false', 'off', 'no', 'disabled'}


def _get_ip_trial_samples():
    return max(1, Setting.get_int_value('ip_trial_samples', 10))


def _get_ip_good_rate_percent():
    raw = Setting.get_value('ip_good_rate_percent', '75')
    try:
        value = float(raw)
    except (TypeError, ValueError):
        value = 75.0
    return min(100.0, max(0.0, value))


def _classify_ip_quality(live, die):
    total = int(live or 0) + int(die or 0)
    trial_samples = _get_ip_trial_samples()
    good_rate_percent = _get_ip_good_rate_percent()
    if total < trial_samples:
        return 'TRIAL', total, trial_samples, good_rate_percent
    live_rate = (int(live or 0) / total) if total > 0 else 0.0
    return ('GOOD' if live_rate > (good_rate_percent / 100.0) else 'BAD'), total, trial_samples, good_rate_percent


@api_bp.route('/ip-quality/push', methods=['POST'])
@login_or_api_key_required
@admin_required_api
def push_ip_quality():
    """Nhận 1 record IP|uid|LIVE/DIE từ tool desktop — ghi vào checkip.txt."""
    data = _get_json_dict()
    if data is None:
        return error_response('Dữ liệu JSON không hợp lệ', 400)

    raw_ip_val = data.get('ip')
    raw_uid_val = data.get('uid')
    raw_status_val = data.get('status')
    if not isinstance(raw_ip_val, str) or not isinstance(raw_status_val, str):
        return error_response('Dữ liệu không hợp lệ', 400)
    if raw_uid_val is not None and not isinstance(raw_uid_val, str):
        return error_response('uid không hợp lệ', 400)
    raw_ip = raw_ip_val.strip()
    uid = (raw_uid_val or '').strip()[:64]
    status = raw_status_val.strip().upper()

    if not raw_ip:
        return error_response('Thiếu IP', 400)
    if len(raw_ip) > 45:
        return error_response('IP không hợp lệ', 400)
    if status not in {'LIVE', 'DIE'}:
        return error_response('Status phải là LIVE hoặc DIE', 400)

    # Auto xóa trùng theo uid trong file (mỗi uid chỉ giữ 1 dòng mới nhất)
    if uid:
        remove_uid_from_file(uid)

    try:
        append_record(raw_ip, uid or '', status)
    except Exception:
        current_app.logger.exception('push_ip_quality failed')
        return error_response('Lỗi ghi dữ liệu IP, vui lòng thử lại', 500)

    return success_response('Đã ghi kết quả IP', {'ip': raw_ip, 'uid': uid, 'status': status})


@api_bp.route('/ip-quality/check', methods=['GET'])
@login_or_api_key_required
@admin_required_api
def check_ip_quality():
    """Kiểm tra IP là GOOD/BAD/TRIAL — đọc từ checkip.txt."""
    raw_ip = str(request.args.get('ip') or '').strip()
    if not raw_ip:
        return error_response('Thiếu tham số ip', 400)

    stats = load_ip_stats()
    ip_data = stats.get(raw_ip, {'live': 0, 'die': 0})
    live = ip_data['live']
    die = ip_data['die']
    enabled = _get_ip_quality_enabled()

    if enabled:
        result, total, trial_samples, good_rate_percent = _classify_ip_quality(live, die)
    else:
        total = live + die
        trial_samples = _get_ip_trial_samples()
        good_rate_percent = _get_ip_good_rate_percent()
        result = 'TRIAL'

    live_rate = (live / total) if total > 0 else 0.0
    return success_response('OK', {
        'ip': raw_ip,
        'enabled': enabled,
        'result': result,
        'live': live,
        'die': die,
        'total': total,
        'live_rate': live_rate,
        'trial_samples': trial_samples,
        'good_rate_percent': good_rate_percent,
    })


# ==================== AUTH API ====================

@api_bp.route('/auth/register', methods=['POST'])
def api_register():
    """API đăng ký tài khoản mới"""
    data = _get_json_dict()
    if data is None:
        return error_response('Dữ liệu JSON không hợp lệ', 400)

    # API đăng ký không qua OTP email như form web -> giới hạn theo IP để chặn tạo tài khoản hàng loạt.
    ok_reg, retry_reg = _rl_hit(f'api_register:{get_real_ip()}', 5, 3600)
    if not ok_reg:
        return _rate_limit_error('Đăng ký quá nhiều lần. Vui lòng thử lại sau.', retry_reg)

    raw_username = data.get('username')
    raw_email = data.get('email')
    raw_password = data.get('password')
    if not isinstance(raw_username, str) or not isinstance(raw_email, str) or not isinstance(raw_password, str):
        return error_response('Dữ liệu không hợp lệ', 400)

    username = raw_username.strip()
    email = raw_email.strip()
    password = raw_password

    # Validate
    if not username or len(username) < 3 or len(username) > 80:
        return error_response('Tên đăng nhập phải từ 3 đến 80 ký tự', 400)
    if not email or len(email) > 120 or not _EMAIL_RE.match(email):
        return error_response('Email không hợp lệ', 400)
    if not password or len(password) < 8 or len(password) > 128:
        return error_response('Mật khẩu phải từ 8 đến 128 ký tự', 400)

    # Kiểm tra trùng (không phân biệt hoa/thường + cân bằng thời gian hash + thông báo trung tính)
    existing_user = User.query.filter(
        (func.lower(User.username) == username.lower())
        | (func.lower(User.email) == email.lower())
    ).first()
    if existing_user:
        generate_password_hash(password)
        return error_response('Không thể đăng ký với thông tin này. Vui lòng kiểm tra lại.', 409)

    try:
        user = User(
            username=username,
            email=email,
            role='user',
            is_active=True
        )
        user.set_password(password)
        db.session.add(user)
        db.session.commit()

        return success_response('Đăng ký thành công', {
            'id': user.id,
            'username': user.username,
            'email': user.email
        }, 201)
    except Exception:
        db.session.rollback()
        return error_response('Đã xảy ra lỗi khi đăng ký', 500)


@api_bp.route('/auth/login', methods=['POST'])
def api_login():
    """API đăng nhập"""
    data = _get_json_dict()
    if data is None:
        return error_response('Dữ liệu JSON không hợp lệ', 400)

    raw_username = data.get('username')
    raw_password = data.get('password')
    if not isinstance(raw_username, str) or not isinstance(raw_password, str):
        return error_response('Dữ liệu không hợp lệ', 400)

    username = raw_username.strip()
    password = raw_password

    if not username or not password:
        return error_response('Vui lòng nhập đầy đủ thông tin', 400)

    # Dùng chung bộ đếm chống dò mật khẩu với form đăng nhập web (theo IP và theo user,
    # CHỈ tăng bộ đếm khi đăng nhập thất bại để người dùng hợp lệ không bị khóa oan).
    ip = get_real_ip()
    login_name = username.lower()
    if is_rate_limit_enabled():
        ip_rem = _rl_limiter.remaining(f'login_fail_ip:{ip}', 10, 300)
        user_rem = _rl_limiter.remaining(f'login_fail_user:{login_name}', 20, 900)
        if ip_rem <= 0 or user_rem <= 0:
            return _rate_limit_error(
                'Đăng nhập sai quá nhiều lần. Vui lòng thử lại sau.',
                300 if ip_rem <= 0 else 900,
            )

    user = User.query.filter(
        (User.username == username) | (User.email == username)
    ).first()

    if not user or not user.check_password(password):
        ok_ip, retry_ip = _rl_hit(f'login_fail_ip:{ip}', 10, 300)
        ok_user, retry_user = _rl_hit(f'login_fail_user:{login_name}', 20, 900)
        if not ok_ip or not ok_user:
            return _rate_limit_error(
                'Đăng nhập sai quá nhiều lần. Vui lòng thử lại sau.',
                max(retry_ip if not ok_ip else 0, retry_user if not ok_user else 0, 1),
            )
        return error_response('Tên đăng nhập hoặc mật khẩu không đúng', 401)

    if not user.is_active:
        return error_response('Tài khoản đã bị khóa', 403)

    # Tạo API token tự động khi đăng nhập (không lưu plaintext key_value)
    existing_tokens = ApiKey.query.filter_by(user_id=user.id, is_active=True).count()
    token = None

    if existing_tokens < 3:
        token_name = f"Auto Token {existing_tokens + 1}"
        raw_key = ApiKey.generate_key()
        scopes = 'read,write,admin' if user.is_admin() else 'read,write'

        api_key = ApiKey(
            user_id=user.id,
            name=token_name,
            key_prefix=raw_key[:16],
            key_hash=ApiKey.hash_key(raw_key),
            key_value=None,
            scopes=scopes,
            expires_at=utc_now() + timedelta(days=30),
            is_active=True,
        )
        db.session.add(api_key)
        db.session.commit()
        token = raw_key

    return success_response('Đăng nhập thành công', {
        'id': user.id,
        'username': user.username,
        'email': user.email,
        'role': user.role,
        'token': token
    })


@api_bp.route('/auth/logout', methods=['POST'])
@login_required_api
def api_logout():
    """API đăng xuất: thu hồi Bearer token hiện tại và/hoặc xoay vòng session."""
    from flask_login import logout_user

    raw_body = request.get_data(cache=True)
    data = None
    if raw_body and raw_body.strip():
        data = _get_json_dict()
        if data is None:
            return error_response('Dữ liệu JSON không hợp lệ', 400)

    user = get_auth_user()
    api_key = getattr(g, 'api_key', None)
    rotate = bool(data and data.get('rotate_session'))
    revoke_all = bool(data and data.get('revoke_all'))

    if api_key is not None:
        api_key.is_active = False
        if revoke_all:
            ApiKey.query.filter_by(user_id=user.id, is_active=True).update(
                {'is_active': False}, synchronize_session=False
            )
        if rotate:
            user.rotate_session()
        db.session.commit()
    else:
        user.rotate_session()
        if revoke_all:
            ApiKey.query.filter_by(user_id=user.id, is_active=True).update(
                {'is_active': False}, synchronize_session=False
            )
        db.session.commit()
        logout_user()

    return success_response('Đăng xuất thành công')


@api_bp.route('/auth/me', methods=['GET'])
@login_or_api_key_required
def api_me():
    """API lấy thông tin user hiện tại"""
    user = get_auth_user()
    return success_response(data={
        'id': user.id,
        'username': user.username,
        'email': user.email,
        'role': user.role,
        'is_active': user.is_active,
        'balance': float(user.balance),
        'balance_infinite': user.is_admin()
    })


# ==================== USER API ====================

@api_bp.route('/users', methods=['GET'])
@login_or_api_key_required
@admin_required_api
def api_get_users():
    """API lấy danh sách user (admin)"""
    page, per_page = _parse_pagination(default_per_page=10)
    if page is None:
        return error_response('Tham số phân trang không hợp lệ (1 <= page <= 10000, 1 <= per_page <= 100)', 400)

    users = User.query.order_by(User.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    return success_response(data={
        'items': [{'id': u.id, 'username': u.username, 'email': u.email,
                   'role': u.role, 'is_active': u.is_active,
                   'created_at': u.created_at.isoformat()} for u in users.items],
        'total': users.total,
        'page': users.page,
        'per_page': per_page,
        'pages': users.pages
    })


@api_bp.route('/users/<int:user_id>', methods=['GET'])
@login_or_api_key_required
@admin_required_api
def api_get_user(user_id):
    """API lấy chi tiết user (admin)"""
    user = User.query.get(user_id)
    if not user:
        return error_response('User không tồn tại', 404)

    return success_response(data={
        'id': user.id,
        'username': user.username,
        'email': user.email,
        'role': user.role,
        'is_active': user.is_active,
        'created_at': user.created_at.isoformat()
    })


@api_bp.route('/users', methods=['POST'])
@login_or_api_key_required
@admin_required_api
def api_create_user():
    """API tạo user mới (admin)"""
    data = _get_json_dict()
    if data is None:
        return error_response('Dữ liệu JSON không hợp lệ', 400)

    raw_username = data.get('username')
    raw_email = data.get('email')
    raw_password = data.get('password')
    if not isinstance(raw_username, str) or not isinstance(raw_email, str) or not isinstance(raw_password, str):
        return error_response('Vui lòng nhập đầy đủ thông tin hợp lệ', 400)

    username = raw_username.strip()
    email = raw_email.strip()
    password = raw_password

    role = data.get('role', 'user')
    if role is None:
        role = 'user'
    if not isinstance(role, str):
        return error_response('Role không hợp lệ (chỉ user/admin)', 400)
    role = role.strip().lower()
    if role not in ('user', 'admin'):
        return error_response('Role không hợp lệ (chỉ user/admin)', 400)

    is_active = True
    if 'is_active' in data:
        if not isinstance(data['is_active'], bool):
            return error_response('is_active phải là kiểu boolean', 400)
        is_active = data['is_active']

    if not username or len(username) < 3 or len(username) > 80:
        return error_response('Tên đăng nhập phải từ 3 đến 80 ký tự', 400)
    if not email or len(email) > 120 or not _EMAIL_RE.match(email):
        return error_response('Email không hợp lệ', 400)
    if not password or len(password) < 8 or len(password) > 128:
        return error_response('Mật khẩu phải từ 8 đến 128 ký tự', 400)

    if User.query.filter(func.lower(User.username) == username.lower()).first():
        return error_response('Tên đăng nhập đã tồn tại', 409)
    if User.query.filter(func.lower(User.email) == email.lower()).first():
        return error_response('Email đã được sử dụng', 409)

    try:
        user = User(username=username, email=email, role=role, is_active=is_active)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()

        return success_response('Tạo user thành công', {
            'id': user.id, 'username': user.username, 'email': user.email, 'role': user.role
        }, 201)
    except Exception:
        db.session.rollback()
        return error_response('Đã xảy ra lỗi', 500)


@api_bp.route('/users/<int:user_id>', methods=['PUT'])
@login_or_api_key_required
@admin_required_api
def api_update_user(user_id):
    """API cập nhật user (admin)"""
    user = User.query.get(user_id)
    if not user:
        return error_response('User không tồn tại', 404)

    data = _get_json_dict()
    if data is None:
        return error_response('Dữ liệu JSON không hợp lệ', 400)

    old_role = user.role
    old_is_active = bool(user.is_active)
    actor = get_auth_user()

    new_username = user.username
    if 'username' in data:
        if not isinstance(data['username'], str) or not data['username'].strip() or len(data['username'].strip()) > 80:
            return error_response('Tên đăng nhập không hợp lệ', 400)
        new_username = data['username'].strip()
        existing = User.query.filter(func.lower(User.username) == new_username.lower(), User.id != user_id).first()
        if existing:
            return error_response('Tên đăng nhập đã tồn tại', 409)

    new_email = user.email
    if 'email' in data:
        if (not isinstance(data['email'], str) or not data['email'].strip()
                or len(data['email'].strip()) > 120 or not _EMAIL_RE.match(data['email'].strip())):
            return error_response('Email không hợp lệ', 400)
        new_email = data['email'].strip()
        existing = User.query.filter(func.lower(User.email) == new_email.lower(), User.id != user_id).first()
        if existing:
            return error_response('Email đã được sử dụng', 409)

    password_changed = False
    new_password = None
    if 'password' in data:
        pw_val = data['password']
        if pw_val is None:
            pw_val = ''
        if not isinstance(pw_val, str):
            return error_response('Mật khẩu không hợp lệ', 400)
        if pw_val != '':
            if len(pw_val) < 8 or len(pw_val) > 128:
                return error_response('Mật khẩu phải từ 8 đến 128 ký tự', 400)
            new_password = pw_val
            password_changed = True

    new_role = old_role
    if 'role' in data:
        role_value = data['role']
        if not isinstance(role_value, str):
            return error_response('Role không hợp lệ (chỉ user/admin)', 400)
        new_role = role_value.strip().lower()
        if new_role not in ('user', 'admin'):
            return error_response('Role không hợp lệ (chỉ user/admin)', 400)

    new_is_active = old_is_active
    if 'is_active' in data:
        if not isinstance(data['is_active'], bool):
            return error_response('is_active phải là kiểu boolean', 400)
        new_is_active = data['is_active']

    if actor and user.id == actor.id:
        if new_role != 'admin':
            return error_response('Không thể tự hạ quyền admin của chính mình', 403)
        if not new_is_active:
            return error_response('Không thể tự khóa tài khoản của chính mình', 403)

    if old_role == 'admin' and old_is_active and (new_role != 'admin' or not new_is_active):
        other_active_admins = User.query.filter(
            User.role == 'admin',
            User.is_active.is_(True),
            User.id != user.id,
        ).count()
        if other_active_admins == 0:
            return error_response('Không thể hạ quyền hoặc khóa admin hoạt động cuối cùng', 400)

    user.username = new_username
    user.email = new_email
    user.role = new_role
    user.is_active = new_is_active
    if password_changed:
        user.set_password(new_password)

    if password_changed or (new_role != old_role) or (new_is_active != old_is_active):
        user.rotate_session()

    try:
        db.session.commit()
        return success_response('Cập nhật thành công', {
            'id': user.id, 'username': user.username, 'email': user.email, 'role': user.role
        })
    except Exception:
        db.session.rollback()
        return error_response('Đã xảy ra lỗi', 500)


@api_bp.route('/users/<int:user_id>', methods=['DELETE'])
@login_or_api_key_required
@admin_required_api
def api_delete_user(user_id):
    """API xóa user (admin)"""
    user = User.query.get(user_id)
    if not user:
        return error_response('User không tồn tại', 404)

    if user.id == get_auth_user().id:
        return error_response('Không thể xóa tài khoản của chính mình', 403)

    if user.role == 'admin' and user.is_active:
        other_active_admins = User.query.filter(
            User.role == 'admin',
            User.is_active.is_(True),
            User.id != user.id,
        ).count()
        if other_active_admins == 0:
            return error_response('Không thể xóa admin hoạt động cuối cùng', 400)

    try:
        db.session.delete(user)
        db.session.commit()
        return success_response('Xóa user thành công')
    except Exception:
        db.session.rollback()
        return error_response('Đã xảy ra lỗi', 500)


@api_bp.route('/users/<int:user_id>/toggle-status', methods=['POST'])
@login_or_api_key_required
@admin_required_api
def api_toggle_user_status(user_id):
    """API khóa/mở khóa user (admin)"""
    user = User.query.get(user_id)
    if not user:
        return error_response('User không tồn tại', 404)

    if user.id == get_auth_user().id:
        return error_response('Không thể khóa tài khoản của chính mình', 403)

    if user.role == 'admin' and user.is_active:
        other_active_admins = User.query.filter(
            User.role == 'admin',
            User.is_active.is_(True),
            User.id != user.id,
        ).count()
        if other_active_admins == 0:
            return error_response('Không thể khóa admin hoạt động cuối cùng', 400)

    user.is_active = not user.is_active
    user.rotate_session()
    try:
        db.session.commit()
        return success_response(f"Tài khoản đã {'mở khóa' if user.is_active else 'khóa'}", {
            'is_active': user.is_active
        })
    except Exception:
        db.session.rollback()
        return error_response('Đã xảy ra lỗi', 500)


# ==================== CATEGORY API ====================

@api_bp.route('/categories', methods=['GET'])
@login_or_api_key_required
def api_get_categories():
    """API lấy danh sách danh mục"""
    cats = Category.catalog_order(include_hidden=False)
    return success_response(data=[{
        'id': c.id,
        'name': c.name,
        'icon': c.icon,
        'description': c.description,
        'product_count': len(c.products),
        'created_at': c.created_at.isoformat()
    } for c in cats])


@api_bp.route('/categories', methods=['POST'])
@login_or_api_key_required
@admin_required_api
def api_create_category():
    """API tạo danh mục (admin)"""
    data = _get_json_dict()
    if data is None:
        return error_response('Dữ liệu JSON không hợp lệ', 400)

    raw_name = data.get('name')
    if not isinstance(raw_name, str) or not raw_name.strip():
        return error_response('Vui lòng nhập tên danh mục', 400)
    name = raw_name.strip()
    icon = data.get('icon')
    description = data.get('description')
    if icon is not None and not isinstance(icon, str):
        return error_response('icon không hợp lệ', 400)
    if description is not None and not isinstance(description, str):
        return error_response('description không hợp lệ', 400)

    if Category.query.filter_by(name=name).first():
        return error_response('Danh mục đã tồn tại', 409)

    try:
        cat = Category(name=name, icon=icon, description=description)
        db.session.add(cat)
        db.session.commit()
        return success_response('Tạo danh mục thành công', {
            'id': cat.id, 'name': cat.name
        }, 201)
    except Exception:
        db.session.rollback()
        return error_response('Đã xảy ra lỗi', 500)


@api_bp.route('/categories/<int:cat_id>', methods=['PUT'])
@login_or_api_key_required
@admin_required_api
def api_update_category(cat_id):
    """API cập nhật danh mục (admin)"""
    cat = Category.query.get(cat_id)
    if not cat:
        return error_response('Danh mục không tồn tại', 404)

    data = _get_json_dict()
    if data is None:
        return error_response('Dữ liệu JSON không hợp lệ', 400)

    if 'name' in data:
        if not isinstance(data['name'], str) or not data['name'].strip():
            return error_response('Tên danh mục không hợp lệ', 400)
        new_name = data['name'].strip()
        existing = Category.query.filter(Category.name == new_name, Category.id != cat_id).first()
        if existing:
            return error_response('Tên danh mục đã tồn tại', 409)
        cat.name = new_name
    if 'icon' in data:
        if data['icon'] is not None and not isinstance(data['icon'], str):
            return error_response('icon không hợp lệ', 400)
        cat.icon = data['icon']
    if 'description' in data:
        if data['description'] is not None and not isinstance(data['description'], str):
            return error_response('description không hợp lệ', 400)
        cat.description = data['description']

    try:
        db.session.commit()
        return success_response('Cập nhật thành công', {'id': cat.id, 'name': cat.name})
    except Exception:
        db.session.rollback()
        return error_response('Đã xảy ra lỗi', 500)


@api_bp.route('/categories/<int:cat_id>', methods=['DELETE'])
@login_or_api_key_required
@admin_required_api
def api_delete_category(cat_id):
    """API xóa danh mục (admin)"""
    cat = Category.query.get(cat_id)
    if not cat:
        return error_response('Danh mục không tồn tại', 404)

    if Product.query.filter_by(category_id=cat.id).first():
        return error_response('Không thể xóa danh mục còn sản phẩm', 400)

    try:
        db.session.delete(cat)
        db.session.commit()
        return success_response('Xóa danh mục thành công')
    except Exception as e:
        db.session.rollback()
        return error_response('Đã xảy ra lỗi', 500)


# ==================== PRODUCT API ====================

@api_bp.route('/products', methods=['GET'])
@login_or_api_key_required
def api_get_products():
    """API lấy danh sách sản phẩm"""
    page, per_page = _parse_pagination(default_per_page=10)
    if page is None:
        return error_response('Tham số phân trang không hợp lệ (1 <= page <= 10000, 1 <= per_page <= 100)', 400)
    category = request.args.get('category')
    category_id = request.args.get('category_id', type=int)
    search = request.args.get('search')

    query = Product.catalog_query().filter_by(is_deleted=False)
    if category_id:
        query = query.filter(Product.category_id == category_id)
    elif category:
        query = query.filter(Product.category == category)
    if search:
        query = query.filter(Product.name.ilike(f'%{search}%'))

    category_positions = {cat.id: index for index, cat in enumerate(Category.catalog_order(include_hidden=False))}
    category_order = db.case(category_positions, value=Product.category_id, else_=len(category_positions)) if category_positions else Product.category_id
    products = query.order_by(category_order, Product.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    return success_response(data={
        'items': [{
            'id': p.id, 'name': p.name, 'description': p.description,
            'price': p.effective_price, 'stock': p.available_stock_for_user(get_auth_user().id), 'image': p.image,
            'category': {
                'id': p.cat.id, 'name': p.cat.name, 'icon': p.cat.icon
            } if p.cat else p.category,
            'created_at': p.created_at.isoformat()
        } for p in products.items],
        'total': products.total,
        'page': products.page,
        'per_page': per_page,
        'pages': products.pages
    })


@api_bp.route('/products/<int:product_id>', methods=['GET'])
@login_or_api_key_required
def api_get_product(product_id):
    """API lấy chi tiết sản phẩm"""
    product = Product.catalog_query().filter_by(id=product_id).first()
    if not product:
        return error_response('Sản phẩm không tồn tại', 404)

    user_stock = product.available_stock_for_user(get_auth_user().id)
    return success_response(data={
        'id': product.id,
        'name': product.name,
        'description': product.description,
        'price': product.effective_price,
        'stock': user_stock,
        'available_accounts': user_stock,
        'image': product.image,
        'category': {
            'id': product.cat.id, 'name': product.cat.name, 'icon': product.cat.icon
        } if product.cat else product.category,
        'is_in_stock': user_stock > 0,
        'created_at': product.created_at.isoformat()
    })


@api_bp.route('/products', methods=['POST'])
@login_or_api_key_required
@admin_required_api
def api_create_product():
    """API tạo sản phẩm mới (admin)"""
    data = _get_json_dict()
    if data is None:
        return error_response('Dữ liệu JSON không hợp lệ', 400)

    raw_name = data.get('name')
    if not isinstance(raw_name, str) or not raw_name.strip():
        return error_response('Vui lòng nhập tên sản phẩm hợp lệ', 400)
    name = raw_name.strip()
    price = data.get('price')
    stock = data.get('stock', 0)

    if price is None or isinstance(price, bool):
        return error_response('Vui lòng nhập giá sản phẩm hợp lệ', 400)
    try:
        price_val = float(price)
        if not math.isfinite(price_val) or price_val < 0:
            return error_response('Giá sản phẩm không hợp lệ', 400)
    except (TypeError, ValueError):
        return error_response('Giá sản phẩm không hợp lệ', 400)

    if isinstance(stock, bool):
        return error_response('Số lượng tồn kho không hợp lệ', 400)
    try:
        stock_val = int(stock if stock is not None else 0)
        if stock_val < 0:
            return error_response('Số lượng tồn kho không hợp lệ', 400)
    except (TypeError, ValueError):
        return error_response('Số lượng tồn kho không hợp lệ', 400)

    try:
        cat = None
        cat_id = data.get('category_id')
        if cat_id is not None:
            if isinstance(cat_id, bool) or not isinstance(cat_id, int):
                return error_response('category_id không hợp lệ', 400)
            cat = Category.query.get(cat_id)
        product = Product(
            name=name,
            description=str(data.get('description') or ''),
            price=price_val,
            stock=stock_val,
            category_id=cat_id,
            category=cat.name if cat else (data.get('category') if isinstance(data.get('category'), str) else None),
            image=data.get('image') if isinstance(data.get('image'), str) else None,
        )
        db.session.add(product)
        db.session.commit()

        return success_response('Tạo sản phẩm thành công', {
            'id': product.id, 'name': product.name, 'price': product.price
        }, 201)
    except Exception:
        db.session.rollback()
        return error_response('Đã xảy ra lỗi', 500)


@api_bp.route('/products/<int:product_id>', methods=['PUT'])
@login_or_api_key_required
@admin_required_api
def api_update_product(product_id):
    """API cập nhật sản phẩm (admin)"""
    product = Product.query.get(product_id)
    if not product:
        return error_response('Sản phẩm không tồn tại', 404)

    data = _get_json_dict()
    if data is None:
        return error_response('Dữ liệu JSON không hợp lệ', 400)

    if 'name' in data:
        if not isinstance(data['name'], str) or not data['name'].strip():
            return error_response('Tên sản phẩm không hợp lệ', 400)
        product.name = data['name'].strip()
    if 'description' in data:
        if data['description'] is not None and not isinstance(data['description'], str):
            return error_response('Mô tả không hợp lệ', 400)
        product.description = data['description']
    if 'price' in data:
        if isinstance(data['price'], bool):
            return error_response('Giá không hợp lệ', 400)
        try:
            p_val = float(data['price'])
            if not math.isfinite(p_val) or p_val < 0:
                return error_response('Giá không hợp lệ', 400)
        except (TypeError, ValueError):
            return error_response('Giá không hợp lệ', 400)
        product.price = p_val
    if 'stock' in data:
        if isinstance(data['stock'], bool):
            return error_response('Tồn kho không hợp lệ', 400)
        try:
            s_val = int(data['stock'])
            if s_val < 0:
                return error_response('Tồn kho không hợp lệ', 400)
        except (TypeError, ValueError):
            return error_response('Tồn kho không hợp lệ', 400)
        product.stock = s_val
    if 'category_id' in data:
        cid = data['category_id']
        if cid is not None and (isinstance(cid, bool) or not isinstance(cid, int)):
            return error_response('category_id không hợp lệ', 400)
        product.category_id = cid
        cat = Category.query.get(cid) if cid is not None else None
        product.category = cat.name if cat else None
    elif 'category' in data:
        if data['category'] is not None and not isinstance(data['category'], str):
            return error_response('category không hợp lệ', 400)
        product.category = data['category']
    if 'image' in data:
        if data['image'] is not None and not isinstance(data['image'], str):
            return error_response('image không hợp lệ', 400)
        product.image = data['image']

    try:
        db.session.commit()
        return success_response('Cập nhật thành công', {
            'id': product.id, 'name': product.name, 'price': product.price
        })
    except Exception:
        db.session.rollback()
        return error_response('Đã xảy ra lỗi', 500)


@api_bp.route('/products/<int:product_id>', methods=['DELETE'])
@login_or_api_key_required
@admin_required_api
def api_delete_product(product_id):
    """API xóa sản phẩm (admin)"""
    product = Product.query.get(product_id)
    if not product:
        return error_response('Sản phẩm không tồn tại', 404)

    try:
        OrderItem.query.filter_by(product_id=product.id).update({'product_id': None}, synchronize_session=False)
        db.session.delete(product)
        db.session.commit()
        return success_response('Xóa sản phẩm thành công')
    except Exception:
        db.session.rollback()
        return error_response('Đã xảy ra lỗi', 500)


@api_bp.route('/products/<int:product_id>/accounts', methods=['POST'])
@login_or_api_key_required
@admin_required_api
def api_add_accounts(product_id):
    """API thêm tài khoản vào sản phẩm (admin) - mỗi dòng = 1 tài khoản"""
    product = Product.query.get(product_id)
    if not product:
        return error_response('Sản phẩm không tồn tại', 404)

    data = _get_json_dict()
    if data is None:
        return error_response('Dữ liệu JSON không hợp lệ', 400)

    raw_accounts = data.get('accounts')
    if not isinstance(raw_accounts, str) or not raw_accounts.strip():
        return error_response('Vui lòng nhập danh sách tài khoản', 400)

    lines = [line.strip() for line in raw_accounts.strip().split('\n') if line.strip()]
    if not lines:
        return error_response('Không có tài khoản hợp lệ', 400)
    if len(lines) > 50_000:
        return error_response('Số lượng dòng tài khoản vượt giới hạn (tối đa 50.000)', 400)

    try:
        new_accounts = []
        for line in lines:
            account = AccountItem(
                product_id=product.id,
                account_data=line,
                cost_price=product.cost_price or 0
            )
            db.session.add(account)
            new_accounts.append(account)

        db.session.flush()
        # Imports stage rows only; explicit admin checks classify them separately.
        dead_removed = 0
        live_added = 0

        product.sync_stock()
        # The background scheduler fulfills preorders outside the import request.
        preorder_delivered = 0
        db.session.commit()

        return success_response(f'Đã thêm {len(new_accounts)} tài khoản, loại {dead_removed} acc die', {
            'added': len(new_accounts),
            'live_added': live_added,
            'dead_removed': dead_removed,
            'preorder_delivered': preorder_delivered,
            'total_available': product.available_stock
        }, 201)
    except Exception:
        db.session.rollback()
        return error_response('Đã xảy ra lỗi', 500)


@api_bp.route('/products/<int:product_id>/accounts', methods=['GET'])
@login_or_api_key_required
@admin_required_api
def api_get_accounts(product_id):
    """API lấy danh sách tài khoản của sản phẩm (admin)"""
    product = Product.query.get(product_id)
    if not product:
        return error_response('Sản phẩm không tồn tại', 404)

    page, per_page = _parse_pagination(default_per_page=20)
    if page is None:
        return error_response('Tham số phân trang không hợp lệ (1 <= page <= 10000, 1 <= per_page <= 100)', 400)
    status = request.args.get('status')  # 'sold' hoặc 'available'

    query = AccountItem.query.filter_by(product_id=product.id, is_deleted=False)
    if status == 'sold':
        query = query.filter_by(is_sold=True)
    elif status == 'available':
        query = query.filter_by(is_sold=False)

    accounts = query.order_by(AccountItem.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    return success_response(data={
        'items': [{
            'id': a.id,
            'account_data': a.account_data,
            'is_sold': a.is_sold,
            'order_item_id': a.order_item_id,
            'sold_at': a.sold_at.isoformat() if a.sold_at else None,
            'created_at': a.created_at.isoformat()
        } for a in accounts.items],
        'total': accounts.total,
        'available': AccountItem.query.filter_by(product_id=product.id, is_sold=False, is_deleted=False).count(),
        'sold': AccountItem.query.filter_by(product_id=product.id, is_sold=True, is_deleted=False).count(),
        'page': accounts.page,
        'per_page': per_page,
        'pages': accounts.pages
    })


# ==================== ORDER API ====================

def _api_buy_vip_tool_product(product, user, quantity, total, unit_price,
                              total_before_discount, discount_amount, discount_obj,
                              admin_infinite_balance, discount_code_label=None):
    """Mua VIP tool qua API/modal: trừ tiền nguyên tử, tạo đơn, cấp/gia hạn VIP
    trong cùng một transaction (giống nhánh form ở routes.products)."""
    from models import UserToolVip, DiscountUsage
    from routes.products import _vip_tool_label
    from app.utils.datetime_utils import format_vn_datetime
    from utils.audit import write_audit_log

    days_total = product.vip_days_per_unit * quantity
    resolved_code = discount_code_label if discount_code_label is not None else (
        discount_obj.code if discount_obj and discount_amount > 0 else None
    )
    order = Order(
        user_id=user.id,
        total_amount=total,
        total_before_discount=total_before_discount if discount_amount > 0 else None,
        discount_code=resolved_code if discount_amount > 0 else None,
        discount_amount=discount_amount,
        status='pending',
    )
    db.session.add(order)
    db.session.flush()
    db.session.add(OrderItem(
        order_id=order.id,
        product_id=product.id,
        product_name=product.name,
        quantity=quantity,
        price_at_purchase=unit_price,
        cost_price=product.cost_price or 0,
        cost_snapshot=True,
    ))

    if not admin_infinite_balance:
        result = db.session.execute(
            db.text("UPDATE users SET balance = balance - :total WHERE id = :uid AND balance >= :total"),
            {'uid': user.id, 'total': total}
        )
        if result.rowcount == 0:
            db.session.rollback()
            return error_response('Số dư không đủ cần nạp thêm', 400)

    if not product.consume_vip_stock(quantity):
        db.session.rollback()
        return error_response('Gói tool này đã hết số lượng mở bán.', 400)
    product.sync_stock()

    vip_rows = UserToolVip.grant_or_extend(user.id, product.vip_tool_key, days_total)

    if discount_obj and discount_amount > 0:
        discount_obj.used_count = (discount_obj.used_count or 0) + 1
        db.session.add(DiscountUsage(
            discount_id=discount_obj.id,
            user_id=user.id,
            order_id=order.id,
            code=discount_obj.code,
            discount_amount=discount_amount,
            order_total_before=total_before_discount,
            order_total_after=total,
        ))

    try:
        db.session.commit()
    except Exception:
        db.session.rollback()
        return error_response('Đã xảy ra lỗi khi đặt hàng. Vui lòng thử lại.', 500)

    expires_list = [row.expires_at for row in vip_rows if row.expires_at]
    expires_at = min(expires_list) if expires_list else None
    summary = f'Đã kích hoạt VIP {_vip_tool_label(product.vip_tool_key)} thêm {days_total} ngày.'
    if expires_at:
        summary += f' Hạn dùng đến {format_vn_datetime(expires_at, with_seconds=False)}.'

    write_audit_log(
        action='order.purchase',
        action_label='Mua VIP tool',
        target_type='order',
        target_id=order.id,
        target_label=order.order_code,
        status='success',
        metadata={
            'order_id': order.id,
            'product_id': product.id,
            'vip_tool_key': product.vip_tool_key,
            'quantity': quantity,
            'days_granted': days_total,
            'total_amount': total,
            'source': 'api',
        },
    )
    return success_response('Đặt hàng thành công', {
        'order_id': order.id,
        'order_code': order.order_code,
        'total_amount': order.total_amount,
        'accounts': [summary],
        'vip': {
            'tool_key': product.vip_tool_key,
            'days_granted': days_total,
            'expires_at': expires_at.isoformat() if expires_at else None,
        },
    })


@api_bp.route('/orders', methods=['POST'])
@login_or_api_key_required
def api_create_order():
    """API tạo đơn hàng (mua hàng)"""
    data = _get_json_dict()
    if data is None:
        return error_response('Dữ liệu JSON không hợp lệ', 400)

    raw_pid = data.get('product_id')
    if isinstance(raw_pid, bool):
        return error_response('product_id không hợp lệ', 400)
    if isinstance(raw_pid, int):
        product_id = raw_pid
    elif isinstance(raw_pid, str) and raw_pid.strip().isdigit():
        product_id = int(raw_pid.strip())
    else:
        return error_response('product_id không hợp lệ', 400)
    if product_id <= 0:
        return error_response('product_id không hợp lệ', 400)

    quantity = data.get('quantity', 1)

    product = Product.catalog_query().filter_by(id=product_id).first()
    if not product:
        return error_response('Sản phẩm không tồn tại', 404)

    quantity = parse_order_quantity(quantity)
    if quantity is None:
        return error_response(f'Số lượng phải là số nguyên từ 1 đến {MAX_ORDER_QUANTITY}.', 400)

    # Lọc Time acc (tuỳ chọn): chỉ nhận khi client bật và gửi khoảng tuổi hợp lệ.
    def _parse_age(name):
        val = data.get(name, None)
        if val is None or val == '' or isinstance(val, bool):
            return None
        try:
            val = float(val)
        except (TypeError, ValueError):
            return None
        return val if math.isfinite(val) and val >= 0 else None

    min_hours = _parse_age('min_hours')
    max_hours = _parse_age('max_hours')
    if min_hours is not None and max_hours is not None and min_hours > max_hours:
        min_hours, max_hours = max_hours, min_hours

    user = get_auth_user()

    # Giá đơn vị cuối cùng: giá riêng user/product + ưu đãi active tốt nhất (mã giảm / giảm theo SL).
    from routes.discounts import calculate_product_order_pricing
    pricing = calculate_product_order_pricing(product, user_id=user.id, quantity=quantity)
    total = pricing['total_after_discount']
    discount_obj = pricing['discount_code_obj']
    discount_code_label = pricing['discount_code_label']
    discount_amount = pricing['discount_amount']
    total_before_discount = pricing['total_before_discount']
    unit_price = pricing['unit_price_after_discount']

    admin_infinite_balance = user.is_admin()
    if not admin_infinite_balance:
        can = db.session.execute(
            db.text("SELECT 1 FROM users WHERE id = :uid AND balance >= :total"),
            {'uid': user.id, 'total': total}
        ).scalar()
        if not can:
            return error_response('Số dư không đủ cần nạp thêm', 400)

    # Sản phẩm VIP tool là hàng số (không có kho account): cấp/gia hạn quyền VIP
    # thay vì lấy account. Trước đây API rơi xuống nhánh kho -> báo "còn 0 tài khoản".
    if product.is_vip_tool_product:
        return _api_buy_vip_tool_product(
            product, user, quantity, total, unit_price,
            total_before_discount, discount_amount, discount_obj, admin_infinite_balance,
            discount_code_label=discount_code_label,
        )

    if product.contact_admin:  # admin giao tay: chỉ bán qua web/bot (có link liên hệ admin)
        return error_response('Sản phẩm này cần liên hệ admin nhận hàng, vui lòng mua trên web hoặc bot Telegram.', 400)

    # Ưu tiên đơn đặt trước: kho phải để dành đủ cho các đơn đặt trước đang chờ
    # (FIFO). Khách mua mới chỉ được lấy phần dư ngoài số đã đặt trước.
    reserved = preorder_reserved_qty(product) if not product.private_user_stock_enabled else 0
    if reserved > 0 and not admin_infinite_balance:
        sellable_now = max(0, product.available_stock_for_user(user.id) - reserved)
        if quantity > sellable_now:
            return jsonify({
                'success': False,
                'code': 'RESERVED_FOR_PREORDER',
                'required': quantity,
                'available': sellable_now,
                'message': 'Hàng về đang được ưu tiên giao cho các đơn đặt trước. '
                           'Vui lòng thử lại sau hoặc đặt trước để giữ chỗ.'
            }), 400

    try:
        sale_result = get_accounts_for_sale(
            product, quantity, user_id=user.id,
            min_hours=min_hours, max_hours=max_hours
        )
        if not sale_result['success']:
            persist_live_check_inventory(product)

            response = {
                'success': False,
                'code': sale_result['code'],
                'required': quantity,
                'message': sale_result['message']
            }
            if sale_result['code'] == 'NOT_ENOUGH_ACCOUNTS':
                response['available'] = sale_result['available']
            if sale_result['code'] == 'NOT_ENOUGH_LIVE_ACCOUNTS':
                response['available_live'] = sale_result['available_live']
            return jsonify(response), 400

        accounts_to_sell = sale_result['accounts']
        delivered_n = len(accounts_to_sell)
        if delivered_n != quantity and delivered_n > 0:
            quantity = delivered_n
            pricing = calculate_product_order_pricing(product, user_id=user.id, quantity=quantity)
            total = pricing['total_after_discount']
            discount_obj = pricing['discount_code_obj']
            discount_code_label = pricing['discount_code_label']
            discount_amount = pricing['discount_amount']
            total_before_discount = pricing['total_before_discount']
            unit_price = pricing['unit_price_after_discount']

        # Tạo đơn hàng (đã giao tài khoản cho khách -> mặc định là thành công)
        order = Order(
            user_id=user.id,
            total_amount=total,
            total_before_discount=total_before_discount if discount_amount > 0 else None,
            discount_code=discount_code_label if discount_amount > 0 else None,
            discount_amount=discount_amount,
            status='pending',
        )
        db.session.add(order)
        db.session.flush()

        delivered_cost_total = sum((acc.cost_price if acc.cost_price is not None else product.cost_price or 0) for acc in accounts_to_sell)
        delivered_unit_cost = delivered_cost_total / quantity if quantity else 0

        order_item = OrderItem(
            order_id=order.id,
            product_id=product.id,
            product_name=product.name,
            quantity=quantity,
            price_at_purchase=unit_price,
            cost_price=delivered_unit_cost,
            cost_snapshot=True
        )
        db.session.add(order_item)
        db.session.flush()

        # Giao tài khoản cho khách
        account_data_list = []
        if not product.private_user_stock_enabled:
            try:
                claim_accounts_for_order_item(accounts_to_sell, order_item.id)
            except AccountsAlreadySold:
                db.session.rollback()
                return error_response('Kho vừa thay đổi do có đơn mua cùng lúc, vui lòng thử lại.', 409)
        for acc in accounts_to_sell:
            if product.private_user_stock_enabled:
                db.session.add(PrivateAccountDelivery(
                    user_id=user.id,
                    order_item_id=order_item.id,
                    product_id=product.id,
                    account_item_id=acc.id,
                    account_data=format_sold_account_data(product, acc.account_data),
                ))
            account_data_list.append(format_sold_account_data(product, acc.account_data))

        # Sync stock và trừ tiền
        product.sync_stock()
        if not admin_infinite_balance:
            result = db.session.execute(
                db.text("UPDATE users SET balance = balance - :total WHERE id = :uid AND balance >= :total"),
                {'uid': user.id, 'total': total}
            )
            if result.rowcount == 0:
                db.session.rollback()
                return error_response('Số dư không đủ cần nạp thêm', 400)

        if discount_obj and discount_amount > 0:
            discount_obj.used_count = (discount_obj.used_count or 0) + 1
            db.session.add(DiscountUsage(
                discount_id=discount_obj.id,
                user_id=user.id,
                order_id=order.id,
                code=discount_obj.code,
                discount_amount=discount_amount,
                order_total_before=total_before_discount,
                order_total_after=total,
            ))

        db.session.commit()

        return success_response('Đặt hàng thành công', {
            'order_id': order.id,
            'order_code': order.order_code,
            'total_amount': order.total_amount,
            'accounts': account_data_list
        }, 201)
    except Exception:
        db.session.rollback()
        current_app.logger.exception('api_create_order failed')
        return error_response('Đã xảy ra lỗi khi tạo đơn hàng, vui lòng thử lại', 500)


@api_bp.route('/orders/my-orders', methods=['GET'])
@login_or_api_key_required
def api_my_orders():
    """API lấy lịch sử đơn hàng của user hiện tại"""
    page, per_page = _parse_pagination(default_per_page=10)
    if page is None:
        return error_response('Tham số phân trang không hợp lệ (1 <= page <= 10000, 1 <= per_page <= 100)', 400)

    orders = (
        Order.query
        .options(
            selectinload(Order.items).selectinload(OrderItem.accounts),
            selectinload(Order.items).selectinload(OrderItem.private_account_deliveries),
        )
        .filter_by(user_id=get_auth_user().id)
        .order_by(Order.created_at.desc())
        .paginate(page=page, per_page=per_page, error_out=False)
    )

    return success_response(data={
        'items': [{
            'id': o.id,
            'order_code': o.order_code,
            'total_amount': o.total_amount,
            'status': o.status,
            'created_at': o.created_at.isoformat(),
            'items': [{
                'product_name': i.product_name,
                'quantity': i.quantity,
                'price_at_purchase': i.price_at_purchase,
                'subtotal': i.subtotal(),
                'accounts': i.delivered_account_lines
            } for i in o.items]
        } for o in orders.items],
        'total': orders.total,
        'page': orders.page,
        'per_page': per_page,
        'pages': orders.pages
    })


@api_bp.route('/orders/<int:order_id>', methods=['GET'])
@login_or_api_key_required
def api_order_detail(order_id):
    """API lấy chi tiết đơn hàng"""
    order = Order.query.filter_by(id=order_id, user_id=get_auth_user().id).first()
    if not order:
        # Thử lấy cho admin
        if get_auth_user().is_admin():
            order = Order.query.get(order_id)
        if not order:
            return error_response('Đơn hàng không tồn tại', 404)

    return success_response(data={
        'id': order.id,
        'order_code': order.order_code,
        'user_id': order.user_id,
        'total_amount': order.total_amount,
        'status': order.status,
        'created_at': order.created_at.isoformat(),
        'items': [{
            'product_name': i.product_name,
            'quantity': i.quantity,
            'price_at_purchase': i.price_at_purchase,
            'subtotal': i.subtotal(),
            'accounts': i.delivered_account_lines
        } for i in order.items]
    })


@api_bp.route('/orders/all', methods=['GET'])
@login_or_api_key_required
@admin_required_api
def api_all_orders():
    """API lấy tất cả đơn hàng (admin)"""
    page, per_page = _parse_pagination(default_per_page=10)
    if page is None:
        return error_response('Tham số phân trang không hợp lệ (1 <= page <= 10000, 1 <= per_page <= 100)', 400)

    orders = (
        Order.query
        .options(joinedload(Order.user))
        .order_by(Order.created_at.desc())
        .paginate(page=page, per_page=per_page, error_out=False)
    )

    return success_response(data={
        'items': [{
            'id': o.id,
            'order_code': o.order_code,
            'user_id': o.user_id,
            'username': o.user.username if o.user else None,
            'total_amount': o.total_amount,
            'status': o.status,
            'created_at': o.created_at.isoformat()
        } for o in orders.items],
        'total': orders.total,
        'page': orders.page,
        'per_page': per_page,
        'pages': orders.pages
    })


# ==================== STATS API ====================

@api_bp.route('/stats', methods=['GET'])
@login_or_api_key_required
@admin_required_api
def api_stats():
    """API lấy thống kê (admin)"""
    total_users = User.query.count()
    total_products = Product.query.filter_by(is_deleted=False).count()
    total_orders = Order.query.count()
    total_revenue = db.session.query(func.sum(Order.total_amount)).scalar() or 0

    # Top sản phẩm
    top_products = db.session.query(
        OrderItem.product_name,
        func.sum(OrderItem.quantity).label('total_sold'),
        func.sum(OrderItem.quantity * OrderItem.price_at_purchase).label('total_revenue')
    ).group_by(OrderItem.product_name).order_by(
        func.sum(OrderItem.quantity).desc()
    ).limit(5).all()

    # Top user
    top_users = db.session.query(
        User.username,
        func.sum(Order.total_amount).label('total_spent'),
        func.count(Order.id).label('order_count')
    ).join(Order).group_by(User.id).order_by(
        func.sum(Order.total_amount).desc()
    ).limit(5).all()

    return success_response(data={
        'total_users': total_users,
        'total_products': total_products,
        'total_orders': total_orders,
        'total_revenue': total_revenue,
        'top_products': [{'name': p[0], 'total_sold': p[1], 'total_revenue': p[2]} for p in top_products],
        'top_users': [{'username': u[0], 'total_spent': u[1], 'order_count': u[2]} for u in top_users]
    })


# ==================== WALLET API ====================

@api_bp.route('/wallet/create-qr', methods=['POST'])
@login_or_api_key_required
def api_wallet_create_qr():
    """
    API tạo mã QR VietQR để nạp tiền
    Dựa trên qr.py: dùng bank_id=970422, account_no=0002092885414
    Dùng chung giới hạn số tiền và thời hạn với trang nạp tiền.
    """
    from routes.wallet import (
        wallet_deposits_enabled, parse_deposit_amount, create_vietqr_url,
        generate_random_description, notify_deposit_created, count_active_pending_deposits,
        EXPIRY_MINUTES, MIN_DEPOSIT_AMOUNT, MAX_DEPOSIT_AMOUNT, MAX_PENDING_DEPOSITS_PER_USER,
        MB_BANK_ID, MB_ACCOUNT_NO, MB_ACCOUNT_NAME,
    )
    if not wallet_deposits_enabled():
        return error_response("Chức năng nạp tiền đang tạm đóng. Vui lòng quay lại sau.", 503)

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return error_response('Dữ liệu không hợp lệ', 400)

    amount = parse_deposit_amount(data.get('amount'))
    if amount is None:
        return error_response(
            f'Số tiền nạp phải là số nguyên từ {MIN_DEPOSIT_AMOUNT:,} đến {MAX_DEPOSIT_AMOUNT:,} VND'.replace(',', '.'), 400)

    user = get_auth_user()
    if count_active_pending_deposits(user.id) >= MAX_PENDING_DEPOSITS_PER_USER:
        return error_response(
            f'Bạn đang có {MAX_PENDING_DEPOSITS_PER_USER} lệnh nạp chưa hoàn tất. Hãy hoàn tất hoặc hủy bớt.', 429)

    # Tạo description ngẫu nhiên 10 ký tự có NDA đầu tiên
    description = generate_random_description()

    # Tạo URL QR theo format VietQR
    template = "compact2"
    qr_url = create_vietqr_url(amount, description)

    # Tính thời gian hết hạn theo cấu hình chung.
    expired_at = utc_now() + timedelta(minutes=EXPIRY_MINUTES)

    # Lưu giao dịch
    transaction = WalletTransaction(
        user_id=user.id,
        amount=amount,
        description=description,
        qr_url=qr_url,
        status='pending',
        expired_at=expired_at
    )
    try:
        db.session.add(transaction)
        db.session.commit()
    except Exception:
        db.session.rollback()
        return error_response('Không thể tạo giao dịch nạp tiền, vui lòng thử lại', 500)

    notify_deposit_created()
    from utils.audit import write_audit_log
    write_audit_log(
        action='wallet.deposit_request',
        action_label='Tạo yêu cầu nạp tiền (Public API)',
        target_type='wallet',
        target_id=transaction.id,
        target_label=transaction.transaction_code,
        status='success',
        actor=user,
        metadata={'amount': amount, 'transaction_code': transaction.transaction_code},
    )

    return success_response('Tạo QR thành công', {
        'transaction_id': transaction.id,
        'transaction_code': transaction.transaction_code,
        'amount': amount,
        'description': description,
        'qr_url': qr_url,
        'bank_id': MB_BANK_ID,
        'account_no': MB_ACCOUNT_NO,
        'account_name': MB_ACCOUNT_NAME,
        'template': template,
        'expired_at': expired_at.isoformat() + 'Z',
        'expiry_seconds': EXPIRY_MINUTES * 60
    }, 201)


@api_bp.route('/wallet/confirm-deposit/<int:transaction_id>', methods=['POST'])
@login_or_api_key_required
def api_wallet_confirm_deposit(transaction_id):
    """Only confirm a deposit after matching the bank transaction."""
    if transaction_id < 1 or transaction_id > 2_147_483_647:
        return error_response("Giao dịch không tồn tại", 404)
    user = get_auth_user()
    transaction = WalletTransaction.query.filter_by(
        id=transaction_id,
        user_id=user.id
    ).first()

    if not transaction:
        return error_response("Giao dịch không tồn tại", 404)

    if transaction.status == "cancelled":
        return error_response("Giao dịch đã bị hủy", 400)

    if transaction.status != "completed" and not transaction.credited:
        from routes.wallet import reconcile_wallet_transaction, _fetch_mb_bank_history
        bank_transactions = _fetch_mb_bank_history()
        reconcile_wallet_transaction(
            transaction,
            bank_transactions=bank_transactions,
            bank_available=(bank_transactions is not None),
        )
        if bank_transactions is None and transaction.status == "pending":
            return error_response("Chưa kết nối được lịch sử ngân hàng. Vui lòng thử lại sau.", 503)

    if transaction.status == "completed" and transaction.credited:
        return success_response("Nạp tiền thành công", {
            "transaction_code": transaction.transaction_code,
            "amount": transaction.amount,
            "new_balance": transaction.user.balance
        })
    if transaction.status == "expired":
        return error_response("Giao dịch đã hết hạn", 400)
    if transaction.status == "cancelled":
        return error_response("Giao dịch đã bị hủy", 400)
    return error_response("Chưa tìm thấy giao dịch chuyển khoản. Hệ thống sẽ tiếp tục kiểm tra tự động.", 409)


@api_bp.route('/wallet/transactions', methods=['GET'])
@login_or_api_key_required
def api_wallet_transactions():
    """API lấy lịch sử giao dịch ví"""
    page, per_page = _parse_pagination(default_per_page=10)
    if page is None:
        return error_response('Tham số phân trang không hợp lệ (1 <= page <= 10000, 1 <= per_page <= 100)', 400)

    from models import WalletTransaction
    transactions = WalletTransaction.query.filter_by(
        user_id=get_auth_user().id
    ).order_by(WalletTransaction.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    return success_response(data={
        'items': [{
            'id': t.id,
            'transaction_code': t.transaction_code,
            'amount': t.amount,
            'description': t.description,
            'status': t.status,
            'created_at': t.created_at.isoformat()
        } for t in transactions.items],
        'total': transactions.total,
        'page': transactions.page,
        'per_page': per_page,
        'pages': transactions.pages
    })


@api_bp.route('/wallet/balance', methods=['GET'])
@login_or_api_key_required
def api_wallet_balance():
    """API lấy số dư ví"""
    from models import WalletTransaction
    total_deposited = db.session.query(func.sum(WalletTransaction.amount)).filter(
        WalletTransaction.user_id == get_auth_user().id,
        WalletTransaction.status == 'completed'
    ).scalar() or 0

    user = get_auth_user()
    return success_response(data={
        'balance': user.balance,
        'balance_infinite': user.is_admin(),
        'total_deposited': total_deposited
    })


# ==================== REALTIME STOCK API ====================

@api_bp.route('/products/stock/all', methods=['GET'])
def api_get_all_stock():
    """API lấy tồn kho tất cả sản phẩm (public, không cần auth)"""
    from routes.main import _snapshot_public_stocks, _resolve_user_stocks
    snapshot = _snapshot_public_stocks()
    products = snapshot['all_products']
    stocks = _resolve_user_stocks(snapshot, products)
    stock_data = {}
    for p in products:
        available = stocks[p.id]
        stock_data[str(p.id)] = {
            'stock': available,
            'available': available
        }
    return success_response(data=stock_data)


@api_bp.route('/products/<int:product_id>/stock', methods=['GET'])
def api_get_product_stock(product_id):
    """API lấy tồn kho của một sản phẩm (public, không cần auth)"""
    from routes.main import _snapshot_public_stocks, _resolve_user_stocks
    snapshot = _snapshot_public_stocks()
    product = next((p for p in snapshot['all_products'] if p.id == product_id), None)
    if not product:
        return error_response('Sản phẩm không tồn tại', 404)

    available = _resolve_user_stocks(snapshot, [product])[product_id]
    return success_response(data={
        'product_id': product.id,
        'stock': available,
        'available': available
    })


@api_bp.route('/settings/time-acc', methods=['GET'])
def api_get_time_acc_settings():
    """Trả về cấu hình Time acc cho frontend."""
    from models import Setting
    enabled = Setting.get_value('time_acc_enabled', '1') == '1'
    default_min = float(Setting.get_value('time_acc_default_min', '0') or 0)
    default_max = float(Setting.get_value('time_acc_default_max', '720') or 720)
    return jsonify({'enabled': enabled, 'default_min': default_min, 'default_max': default_max})


@api_bp.route('/products/<int:product_id>/account-time-count', methods=['GET'])
def api_get_product_account_time_count(product_id):
    """Đếm số account đạt yêu cầu theo khoảng TUỔI acc (Time acc).

    Query: min_hours, max_hours (giờ, số thực không âm hữu hạn). Có cache ngắn hạn
    (20s) và lọc/giới hạn ở tầng SQL để chống DoS.
    """
    product = Product.catalog_query().filter_by(id=product_id).first()
    if not product:
        return error_response('Sản phẩm không tồn tại', 404)

    def _parse_hours(name):
        raw = request.args.get(name)
        if raw is None:
            return None, True
        raw = str(raw).strip()
        if raw == '':
            return None, True
        try:
            val = float(raw)
        except (TypeError, ValueError):
            return None, False
        if not math.isfinite(val) or val < 0:
            return None, False
        return val, True

    min_hours, ok_min = _parse_hours('min_hours')
    max_hours, ok_max = _parse_hours('max_hours')
    if not ok_min or not ok_max:
        return error_response('Tham số min_hours/max_hours không hợp lệ', 400)

    user = resolve_request_user()
    user_id = user.id if user is not None else (current_user.id if current_user.is_authenticated else None)
    user_scope = user_id if product.private_user_stock_enabled else None

    cache_key = (product.id, user_scope, min_hours, max_hours)
    now_mono = time.monotonic()
    with _ACCOUNT_TIME_COUNT_LOCK:
        cached = _ACCOUNT_TIME_COUNT_CACHE.get(cache_key)
        if cached is not None and now_mono < cached[0]:
            _ACCOUNT_TIME_COUNT_CACHE.move_to_end(cache_key)
            matched_count, total_available = cached[1]
        else:
            cached = None

    if cached is None:
        base_q = product.available_accounts_query(user_id)
        total_available = base_q.count()
        if min_hours is None and max_hours is None:
            matched_count = total_available
        else:
            now_vn = _vn_now_naive()
            rows = (
                base_q.filter(AccountItem.account_data.like('%:%/%'))
                .with_entities(AccountItem.account_data)
                .order_by(AccountItem.id.asc())
                .limit(MAX_ORDER_QUANTITY)
                .all()
            )
            matched_count = 0
            for (acc_data,) in rows:
                age = account_age_hours(acc_data, now_vn)
                if age is None:
                    continue
                if min_hours is not None and age < min_hours:
                    continue
                if max_hours is not None and age > max_hours:
                    continue
                matched_count += 1

        with _ACCOUNT_TIME_COUNT_LOCK:
            now_store = time.monotonic()
            stale = [k for k, v in _ACCOUNT_TIME_COUNT_CACHE.items() if now_store >= v[0]]
            for k in stale:
                del _ACCOUNT_TIME_COUNT_CACHE[k]
            while len(_ACCOUNT_TIME_COUNT_CACHE) >= _ACCOUNT_TIME_COUNT_MAX_ENTRIES:
                _ACCOUNT_TIME_COUNT_CACHE.popitem(last=False)
            _ACCOUNT_TIME_COUNT_CACHE[cache_key] = (
                now_store + _ACCOUNT_TIME_COUNT_TTL_SECONDS,
                (matched_count, total_available),
            )

    resp = success_response(data={
        'product_id': product.id,
        'min_hours': min_hours,
        'max_hours': max_hours,
        'count': matched_count,
        'total_available': total_available,
    })
    resp[0].headers['Cache-Control'] = 'private, max-age=15'
    return resp


# ==================== PUBLIC READ MAIL API (NO LOGIN) ====================

_PUBLIC_READ_MAIL_BATCH_KEYS = ('lines', 'emails', 'accounts', 'list', 'items', 'batch')
_PUBLIC_READ_MAIL_RATE_LIMIT = 100
_PUBLIC_READ_MAIL_RATE_WINDOW = 60
_PUBLIC_READ_MAIL_MAX_LINE_LEN = 8192
_PUBLIC_READ_MAIL_MAX_TOKEN_LEN = 4096
_PUBLIC_READ_MAIL_MAX_CLIENT_ID_LEN = 128
_PUBLIC_READ_MAIL_MAX_EMAIL_LEN = 320


def _is_single_email_address(value):
    if not isinstance(value, str):
        return False
    addr = value.strip()
    if not addr or len(addr) > _PUBLIC_READ_MAIL_MAX_EMAIL_LEN:
        return False
    if any(ch in addr for ch in ('\r', '\n', '\t', ' ', ',', ';')):
        return False
    if addr.count('@') != 1:
        return False
    local_part, domain = addr.split('@', 1)
    return bool(local_part and domain and '.' in domain and not domain.startswith('.') and not domain.endswith('.'))


def _public_read_mail_response(payload, status_code=200):
    resp = jsonify(payload)
    resp.status_code = status_code
    resp.headers['Cache-Control'] = 'no-store'
    if is_rate_limit_enabled():
        client_ip = get_real_ip()
        rem = _rl_limiter.remaining(
            f'public_read_mail:{client_ip}',
            _PUBLIC_READ_MAIL_RATE_LIMIT,
            _PUBLIC_READ_MAIL_RATE_WINDOW,
        )
        resp.headers['X-RateLimit-Limit'] = str(_PUBLIC_READ_MAIL_RATE_LIMIT)
        resp.headers['X-RateLimit-Remaining'] = str(rem)
    return resp


@api_bp.route('/read-mail', methods=['POST'])
def api_public_read_mail():
    """API đọc thư công khai không cần đăng nhập (OAuth2 Hotmail/Outlook).

    Giới hạn:
    - Tối đa 1 email mỗi lần gọi (từ chối dữ liệu nhiều dòng hoặc danh sách).
    - Tối đa 100 lượt đọc thư mỗi phút cho mỗi IP (bucket `public_read_mail`).
    """
    from routes.tools import (
        DONGVANFB_ALLOWED_CODE_TYPES,
        _format_dongvan_sender,
        _strip_html_snippet,
        parse_mail_oauth_line,
    )

    data = _get_json_dict()
    if data is None:
        return _public_read_mail_response({
            'success': False,
            'status': False,
            'error_type': 'format',
            'message': 'Dữ liệu JSON không hợp lệ',
            'messages': [],
        }, 400)

    if any(key in data and data.get(key) is not None for key in _PUBLIC_READ_MAIL_BATCH_KEYS):
        return _public_read_mail_response({
            'success': False,
            'status': False,
            'error_type': 'limit',
            'message': 'API chỉ cho phép đọc tối đa 1 email mỗi lần gọi.',
            'messages': [],
        }, 400)

    raw_type = data.get('type')
    if raw_type is not None and not isinstance(raw_type, str):
        return _public_read_mail_response({
            'success': False,
            'status': False,
            'error_type': 'format',
            'message': 'Tham số type không hợp lệ.',
            'messages': [],
        }, 400)
    service_type = raw_type.strip().lower() if isinstance(raw_type, str) and raw_type.strip() else 'all'
    if service_type not in DONGVANFB_ALLOWED_CODE_TYPES:
        service_type = 'all'

    raw_line_val = data.get('line')
    raw_email_val = data.get('email')
    if (raw_line_val is not None and not isinstance(raw_line_val, str)) or (
        raw_email_val is not None and not isinstance(raw_email_val, str)
    ):
        return _public_read_mail_response({
            'success': False,
            'status': False,
            'error_type': 'limit',
            'message': 'API chỉ cho phép đọc tối đa 1 email mỗi lần gọi.',
            'messages': [],
        }, 400)

    raw_line = (raw_line_val or '').strip()
    if raw_line:
        if len(raw_line) > _PUBLIC_READ_MAIL_MAX_LINE_LEN:
            return _public_read_mail_response({
                'success': False,
                'status': False,
                'error_type': 'format',
                'message': 'Dữ liệu đầu vào vượt quá độ dài cho phép.',
                'messages': [],
            }, 400)
        non_empty_lines = [ln.strip() for ln in raw_line.splitlines() if ln.strip()]
        if len(non_empty_lines) > 1:
            return _public_read_mail_response({
                'success': False,
                'status': False,
                'error_type': 'limit',
                'message': 'API chỉ cho phép đọc tối đa 1 email mỗi lần gọi (không gửi nhiều dòng).',
                'messages': [],
            }, 400)
        parsed = parse_mail_oauth_line(non_empty_lines[0])
        if not parsed or not parsed.get('valid'):
            return _public_read_mail_response({
                'success': False,
                'status': False,
                'email': (parsed or {}).get('email') or '',
                'error_type': 'format',
                'message': (parsed or {}).get('error') or 'Dữ liệu đầu vào không hợp lệ',
                'messages': [],
            }, 400)
        email_addr = parsed['email']
        refresh_token = parsed['refresh_token']
        client_id = parsed['client_id']
        if raw_email_val and raw_email_val.strip() and raw_email_val.strip().lower() != email_addr.lower():
            return _public_read_mail_response({
                'success': False,
                'status': False,
                'error_type': 'limit',
                'message': 'API chỉ cho phép đọc tối đa 1 email mỗi lần gọi.',
                'messages': [],
            }, 400)
    else:
        raw_rt = data.get('refresh_token')
        raw_cid = data.get('client_id')
        if (raw_rt is not None and not isinstance(raw_rt, str)) or (
            raw_cid is not None and not isinstance(raw_cid, str)
        ):
            return _public_read_mail_response({
                'success': False,
                'status': False,
                'error_type': 'format',
                'message': 'Tham số refresh_token hoặc client_id không hợp lệ.',
                'messages': [],
            }, 400)
        email_addr = (raw_email_val or '').strip()
        refresh_token = (raw_rt or '').strip()
        client_id = (raw_cid or '').strip()

    if not _is_single_email_address(email_addr):
        is_multi = bool(
            email_addr and (
                any(ch in email_addr for ch in ('\r', '\n', ',', ';'))
                or email_addr.count('@') > 1
            )
        )
        return _public_read_mail_response({
            'success': False,
            'status': False,
            'email': '' if is_multi else email_addr[:80],
            'error_type': 'limit' if is_multi else 'format',
            'message': (
                'API chỉ cho phép đọc tối đa 1 email mỗi lần gọi.'
                if is_multi
                else 'Thiếu hoặc sai định dạng địa chỉ email.'
            ),
            'messages': [],
        }, 400)

    if not refresh_token or not client_id:
        return _public_read_mail_response({
            'success': False,
            'status': False,
            'email': email_addr,
            'error_type': 'format',
            'message': 'Thiếu email, refresh_token hoặc client_id.',
            'messages': [],
        }, 400)

    if (
        len(refresh_token) > _PUBLIC_READ_MAIL_MAX_TOKEN_LEN
        or len(client_id) > _PUBLIC_READ_MAIL_MAX_CLIENT_ID_LEN
        or any(ch in refresh_token for ch in ('\r', '\n', '\t', ' '))
        or any(ch in client_id for ch in ('\r', '\n', '\t', ' ', ',', ';', '@'))
    ):
        return _public_read_mail_response({
            'success': False,
            'status': False,
            'email': email_addr,
            'error_type': 'format',
            'message': 'refresh_token hoặc client_id không hợp lệ.',
            'messages': [],
        }, 400)

    try:
        upstream_data = read_oauth_mail(email_addr, refresh_token, client_id, service_type=service_type)
    except requests.Timeout:
        return _public_read_mail_response({
            'success': False,
            'status': False,
            'email': email_addr,
            'type': service_type,
            'error_type': 'error',
            'message': 'Quá thời gian chờ phản hồi từ máy chủ mail.',
            'messages': [],
        }, 504)
    except (requests.RequestException, ValueError):
        return _public_read_mail_response({
            'success': False,
            'status': False,
            'email': email_addr,
            'type': service_type,
            'error_type': 'error',
            'message': 'Lỗi kết nối tới máy chủ đọc mail!',
            'messages': [],
        }, 502)

    if not isinstance(upstream_data, dict):
        return _public_read_mail_response({
            'success': False,
            'status': False,
            'email': email_addr,
            'type': service_type,
            'error_type': 'error',
            'message': 'Phản hồi máy chủ mail không hợp lệ.',
            'messages': [],
        }, 502)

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
        return _public_read_mail_response({
            'success': False,
            'status': False,
            'type': service_type,
            'email': str(upstream_data.get('email') or email_addr),
            'error_type': 'auth',
            'message': content_note or 'Lỗi xác thực OAuth2 / Token hết hạn!',
            'code': '',
            'messages': [],
        }, 200)

    return _public_read_mail_response({
        'success': True,
        'status': True,
        'type': service_type,
        'email': str(upstream_data.get('email') or email_addr),
        'code': str(upstream_data.get('code') or '').strip(),
        'date': str(upstream_data.get('date') or '').strip(),
        'content': content_note,
        'empty': len(normalized_messages) == 0,
        'count': len(normalized_messages),
        'messages': normalized_messages,
    }, 200)
