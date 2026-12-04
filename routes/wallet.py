# ============================================================
# ROUTE: VÍ & NẠP TIỀN (WALLET)
# ============================================================
# Chứa các route: nạp tiền, lịch sử giao dịch, tạo VietQR
# ============================================================

import hashlib
import json
import math
import os
import re
import secrets
import string
import threading
import time
import requests
from datetime import datetime, timedelta, timezone
from app.utils.datetime_utils import utc_now, VN_TZ
from flask import Blueprint, render_template, redirect, url_for, flash, request, jsonify, make_response, current_app
from flask_login import login_required, current_user
from models import db, User, WalletTransaction, Setting, Order
from sqlalchemy import or_
from sqlalchemy.exc import IntegrityError
from urllib.parse import urlencode, quote
from utils.audit import write_audit_log

wallet_bp = Blueprint('wallet', __name__, url_prefix='/wallet')

# Cấu hình VietQR (MB Bank - theo qr.py của user)
MB_BANK_ID = "970422"          # Mã BIN ngân hàng MB Bank
MB_ACCOUNT_NO = "0002092885414"  # Số tài khoản (có số 0 đầu)
MB_ACCOUNT_NAME = "Nguyen Duy Anh"  # Tên tài khoản

# Thời gian hết hạn (3 phút)
EXPIRY_MINUTES = 3

# Sự kiện báo cho worker nền biết vừa có giao dịch nạp mới -> bắt đầu quét.
# Worker chỉ chạy khi có người tạo đơn nạp, thay vì poll vô hạn 30s/lần.
_deposit_event = threading.Event()

# Lock ngăn race condition khi nhiều thread (worker nền + frontend poll) cùng
# cố cộng tiền cho một giao dịch tại cùng một thời điểm.
_credit_lock = threading.Lock()



def wallet_deposits_enabled():
    value = str(Setting.get_value("wallet_deposit_enabled", "1") or "").strip().lower()
    return value not in {"0", "false", "off", "no", "disabled"}

def notify_deposit_created():
    """Đánh thức worker đối soát nạp tiền ngay khi có đơn nạp mới được tạo."""
    _deposit_event.set()


# API lịch sử giao dịch MB Bank. Token lấy từ Setting 'mb_bank_history_token'
# (admin cập nhật ở Dashboard) hoặc biến môi trường; không hardcode trong mã nguồn.
DEFAULT_MB_BANK_HISTORY_TOKEN = os.environ.get('MB_BANK_HISTORY_TOKEN', '').strip()
MB_BANK_API_CONNECT_TIMEOUT = 5
MB_BANK_API_READ_TIMEOUT = 20
MB_BANK_API_TIMEOUT = (MB_BANK_API_CONNECT_TIMEOUT, MB_BANK_API_READ_TIMEOUT)
MB_BANK_API_MAX_ATTEMPTS = 2
MB_BANK_API_RETRY_DELAY = 0.5
AMOUNT_TOLERANCE = 0.01

# Giới hạn số tiền một lần nạp (VND, số nguyên).
MIN_DEPOSIT_AMOUNT = 10_000
MAX_DEPOSIT_AMOUNT = 500_000_000
MAX_PENDING_DEPOSITS_PER_USER = 5
_BANK_TOKEN_RE = re.compile(r'^[A-Za-z0-9_-]{6,128}$')
_SENTINEL_BANK_REFS = frozenset({'', '0', 'null', 'none', 'nil', '-', 'n/a', 'na', 'undefined'})
_OUTGOING_TYPES = frozenset({'out', 'debit', 'dr', 'd', 'withdrawal', 'withdraw', 'outgoing'})
_BAD_BANK_STATUSES = frozenset({'failed', 'fail', 'reversed', 'reverse', 'cancelled', 'canceled', 'rejected', 'error'})


def parse_deposit_amount(value):
    """Trả về số tiền nạp hợp lệ (int) hoặc None.

    Chặn NaN/Infinity (NaN vượt qua mọi phép so sánh '<' và trong PostgreSQL
    NaN lớn hơn mọi số -> số dư NaN sẽ mua được vô hạn), số lẻ và ngoài khoảng.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        if value < MIN_DEPOSIT_AMOUNT or value > MAX_DEPOSIT_AMOUNT:
            return None
        return value
    try:
        amount = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(amount) or amount != int(amount):
        return None
    amount = int(amount)
    if amount < MIN_DEPOSIT_AMOUNT or amount > MAX_DEPOSIT_AMOUNT:
        return None
    return amount


def count_active_pending_deposits(user_id):
    now = utc_now()
    return WalletTransaction.query.filter(
        WalletTransaction.user_id == user_id,
        WalletTransaction.status == 'pending',
        or_(WalletTransaction.credited.is_(False), WalletTransaction.credited.is_(None)),
        or_(WalletTransaction.expired_at.is_(None), WalletTransaction.expired_at > now),
    ).count()


def is_valid_bank_history_token(token):
    return bool(token and _BANK_TOKEN_RE.match(token))


def get_mb_bank_history_api_url():
    token = (Setting.get_value('mb_bank_history_token', DEFAULT_MB_BANK_HISTORY_TOKEN) or '').strip()
    if not token:
        token = DEFAULT_MB_BANK_HISTORY_TOKEN
    if not is_valid_bank_history_token(token):
        return None
    return f"https://api.sieuthicode.net/historyapimbbank/{token}"


# Mức khuyến mãi nạp tiền mặc định (sắp xếp theo mức tối thiểu giảm dần)
DEFAULT_DEPOSIT_BONUS_TIERS = [
    {'min': 8000000, 'bonus_pct': 7},
    {'min': 5000000, 'bonus_pct': 6},
    {'min': 3000000, 'bonus_pct': 5},
    {'min': 2000000, 'bonus_pct': 4},
    {'min': 1000000, 'bonus_pct': 3},
    {'min': 500000, 'bonus_pct': 2},
]


def _sanitize_bonus_tiers(tiers):
    """Chuẩn hóa danh sách mức khuyến mãi: min >= 0, 0 <= bonus_pct <= 100, sắp xếp giảm dần."""
    sanitized = []
    if not isinstance(tiers, list):
        return sanitized
    for tier in tiers:
        if not isinstance(tier, dict):
            continue
        try:
            min_f = float(tier.get('min'))
            pct_f = float(tier.get('bonus_pct'))
            if not math.isfinite(min_f) or not math.isfinite(pct_f):
                continue
            min_amount = max(0, int(min_f))
            bonus_pct = max(0, min(100, int(pct_f)))
        except (TypeError, ValueError, OverflowError):
            continue
        sanitized.append({'min': min_amount, 'bonus_pct': bonus_pct})
    sanitized.sort(key=lambda t: t['min'], reverse=True)
    return sanitized


def get_deposit_bonus_tiers():
    """Đọc mức khuyến mãi nạp tiền từ Setting, fallback về mặc định nếu chưa cấu hình/không hợp lệ."""
    raw = Setting.get_value('deposit_bonus_tiers', None)
    if raw is None:
        return list(DEFAULT_DEPOSIT_BONUS_TIERS)
    try:
        tiers = json.loads(raw)
    except (TypeError, ValueError):
        return list(DEFAULT_DEPOSIT_BONUS_TIERS)
    return _sanitize_bonus_tiers(tiers)


def get_deposit_bonus(amount):
    """Trả về (bonus_pct, bonus_amount) áp dụng cho số tiền nạp dựa trên mức khuyến mãi hiện tại."""
    try:
        amount_value = float(amount)
    except (TypeError, ValueError, OverflowError):
        return 0, 0
    if not math.isfinite(amount_value) or amount_value <= 0:
        return 0, 0
    for tier in get_deposit_bonus_tiers():
        if amount_value >= tier['min']:
            bonus_pct = tier['bonus_pct']
            bonus_amount = round(amount_value * bonus_pct / 100)
            return bonus_pct, bonus_amount
    return 0, 0


def generate_random_description():
    """Tạo nội dung chuyển khoản ngẫu nhiên 10 ký tự an toàn mật mã có NDA ở đầu."""
    chars = string.ascii_uppercase + string.digits
    for _ in range(5):
        random_part = ''.join(secrets.choice(chars) for _ in range(10))
        code = f"NDA{random_part}"
        try:
            exists = db.session.query(WalletTransaction.id).filter_by(description=code).first()
            if exists is None:
                return code
        except Exception:
            return code
    return f"NDA{''.join(secrets.choice(chars) for _ in range(10))}"


def create_vietqr_url(amount, description):
    """
    Tạo URL ảnh QR VietQR cho MB Bank
    Dựa trên mẫu qr.py của user

    Quy ước VietQR:
    - BANK_ID: 970422 (mã BIN của MB Bank)
    - ACCOUNT_NO: Số tài khoản người nhận
    - AMOUNT: Số tiền chuyển khoản
    - DESCRIPTION: Nội dung chuyển khoản (có NDA đầu tiên)
    - TEMPLATE: compact2 (540x640)
    """
    template = "compact2"
    query = urlencode(
        {'amount': int(amount), 'addInfo': str(description), 'accountName': MB_ACCOUNT_NAME},
        quote_via=quote,
    )
    return f"https://img.vietqr.io/image/{MB_BANK_ID}-{MB_ACCOUNT_NO}-{template}.png?{query}"


@wallet_bp.route('/')
@login_required
def index():
    """Trang chủ ví - tổng quan số dư và lịch sử"""
    reconcile_user_pending_transactions(current_user.id)

    # Lấy 10 giao dịch gần nhất
    recent_transactions = WalletTransaction.query.filter_by(
        user_id=current_user.id
    ).order_by(WalletTransaction.created_at.desc()).limit(10).all()

    # Tính tổng nạp tiền
    total_deposited = WalletTransaction.completed_total_for_user(current_user.id)

    # Tính tổng đã tiêu (đơn không bị huỷ)
    total_spent = db.session.query(db.func.sum(Order.total_amount)).filter(
        Order.user_id == current_user.id,
        Order.status != 'cancelled',
    ).scalar() or 0

    return render_template('wallet/index.html',
                           user=current_user,
                           recent_transactions=recent_transactions,
                           total_deposited=total_deposited,
                           total_spent=total_spent)


def _auto_expire_transactions():
    """Tự động xử lý các giao dịch pending đã quá hạn (dùng UTC chuẩn)"""
    now = utc_now()
    updated = WalletTransaction.query.filter(
        WalletTransaction.status == 'pending',
        or_(WalletTransaction.credited.is_(False), WalletTransaction.credited.is_(None)),
        WalletTransaction.expired_at <= now
    ).update({'status': 'expired', 'updated_at': now}, synchronize_session=False)
    if updated:
        db.session.commit()
    else:
        db.session.rollback()
    return updated


def set_uncredited_transaction_status(transaction, status):
    """Đổi trạng thái có điều kiện, không ghi đè giao dịch vừa được cộng tiền.

    Caller chịu trách nhiệm commit/rollback như complete_wallet_transaction.
    """
    if status not in ('expired', 'cancelled'):
        raise ValueError('Unsupported deposit status')
    now = utc_now()
    changed = WalletTransaction.query.filter(
        WalletTransaction.id == transaction.id,
        WalletTransaction.status.in_(['pending', 'expired']),
        or_(WalletTransaction.credited.is_(False), WalletTransaction.credited.is_(None)),
    ).update({'status': status, 'updated_at': now}, synchronize_session=False)
    db.session.expire(transaction)
    return changed == 1


def _is_postgres():
    try:
        return db.engine.dialect.name == 'postgresql'
    except Exception:
        return False


def _bank_ref_used_by_other(transaction_ref, transaction_id):
    """Mã giao dịch ngân hàng này đã được dùng để cộng tiền cho đơn nạp khác chưa?"""
    if not transaction_ref:
        return False
    return db.session.query(WalletTransaction.id).filter(
        WalletTransaction.transaction_ref == transaction_ref,
        WalletTransaction.credited.is_(True),
        WalletTransaction.id != transaction_id,
    ).first() is not None


def _manual_deposit_already_credited_for_bank_tx(bank_transaction, exclude_transaction_id=None):
    """Chặn replay khi 1 lệnh chuyển khoản chứa nhiều mã và 1 đơn đã được duyệt tay (transaction_ref=NULL)."""
    credit_amount = _parse_bank_amount(bank_transaction.get('creditAmount'))
    if not math.isfinite(credit_amount) or credit_amount <= 0:
        return False
    cutoff = utc_now() - timedelta(hours=72)
    q = WalletTransaction.query.filter(
        WalletTransaction.credited.is_(True),
        WalletTransaction.status == 'completed',
        or_(WalletTransaction.transaction_ref.is_(None), WalletTransaction.transaction_ref == ''),
        WalletTransaction.created_at >= cutoff,
    )
    if exclude_transaction_id is not None:
        q = q.filter(WalletTransaction.id != exclude_transaction_id)
    for row in q.all():
        try:
            row_amt = float(row.amount or 0)
        except (TypeError, ValueError):
            continue
        if abs(credit_amount - row_amt) > AMOUNT_TOLERANCE:
            continue
        if _bank_tx_matches_code(bank_transaction, row.description):
            return True
    return False


def find_matching_bank_ref_for_manual_approval(transaction):
    """Tìm refNo ngân hàng (best-effort, không chặn duyệt tay nếu bank lỗi).

    Trả về tuple (ref_or_none, conflict_bool):
    - Nếu giao dịch khớp bank đã dùng cho đơn nạp khác đã cộng tiền -> (ref, True).
    - Nếu khớp bank hợp lệ -> (ref, False).
    - Nếu chưa cấu hình / bank lỗi / chưa thấy giao dịch -> (None, False).
    """
    if not transaction or not get_mb_bank_history_api_url():
        return None, False
    try:
        bank_transactions = _fetch_mb_bank_history()
        if not bank_transactions:
            return None, False
        matched = check_bank_transaction(
            transaction.description,
            transaction.amount,
            bank_transactions=bank_transactions,
            exclude_transaction_id=transaction.id,
            min_created_at=transaction.created_at,
            check_ref_unused=False,
        )
        if not matched:
            return None, False
        ref = bank_transaction_ref(matched)
        if _bank_ref_used_by_other(ref, transaction.id):
            return ref, True
        return ref, False
    except Exception:
        return None, False


def complete_wallet_transaction(transaction, source='auto', transaction_ref=None):
    """Hoàn tất giao dịch nạp tiền và chỉ cộng số dư đúng một lần.

    An toàn cả khi nhiều thread/tiến trình (Render + app chạy local cùng DB)
    đối soát song song:
    - Chốt giao dịch bằng UPDATE có điều kiện (credited = FALSE AND status IN ('pending', 'expired'))
      và kiểm tra rowcount, nên chỉ một bên thắng và đơn đã hủy/từ chối không thể bị cộng lại.
    - Cộng tiền bằng UPDATE users SET balance = balance + :x (nguyên tử), không
      đọc-sửa-ghi qua ORM -> không ghi đè khoản trừ tiền mua hàng đồng thời.
    - Một giao dịch ngân hàng (refNo) chỉ được cộng cho MỘT đơn nạp; vừa dùng
      advisory lock theo refNo (PostgreSQL) vừa có partial UNIQUE index ở DB.
    Caller chịu trách nhiệm commit (giữ nguyên hợp đồng cũ).
    """
    if not transaction:
        return None

    tx_id = transaction.id
    tx_user_id = transaction.user_id
    tx_amount = transaction.amount
    tx_code = transaction.transaction_code
    clean_ref = str(transaction_ref).strip()[:100] if transaction_ref else None
    if clean_ref and clean_ref.lower() in _SENTINEL_BANK_REFS:
        clean_ref = None

    with _credit_lock:
        db.session.flush()
        if clean_ref and _is_postgres():
            db.session.execute(
                db.text("SELECT pg_advisory_xact_lock(hashtext(:k))"),
                {'k': f'wallet-bank-ref:{clean_ref}'},
            )
        if _bank_ref_used_by_other(clean_ref, tx_id):
            return None

        bonus_pct, bonus_amount = get_deposit_bonus(tx_amount)
        total_credited = tx_amount + bonus_amount
        if not math.isfinite(total_credited) or total_credited <= 0:
            return None
        now = utc_now()

        try:
            with db.session.begin_nested():
                claimed = db.session.execute(
                    db.text(
                        "UPDATE wallet_transactions "
                        "SET status = 'completed', credited = :yes, source = :source, "
                        "    transaction_ref = COALESCE(:ref, transaction_ref), updated_at = :now "
                        "WHERE id = :id AND (credited IS NULL OR credited = :no) "
                        "  AND status IN ('pending', 'expired')"
                    ),
                    {'yes': True, 'no': False, 'source': source, 'ref': clean_ref, 'now': now, 'id': tx_id},
                )
                if claimed.rowcount != 1:
                    db.session.expire(transaction)
                    return None

                balance_after = db.session.execute(
                    db.text("UPDATE users SET balance = COALESCE(balance, 0) + :amount WHERE id = :uid RETURNING balance"),
                    {'amount': total_credited, 'uid': tx_user_id},
                ).scalar()
                if balance_after is None:
                    raise RuntimeError(f'User {tx_user_id} not found while crediting wallet transaction {tx_id}')
        except IntegrityError:
            db.session.expire(transaction)
            return None

        # Đồng bộ lại object ORM (cả user trong identity_map dù chưa nạp quan hệ transaction.user).
        user_obj = transaction.__dict__.get('user')
        if user_obj is None:
            user_obj = db.session.identity_map.get((User, (tx_user_id,), None))
        final_ref = clean_ref or transaction.__dict__.get('transaction_ref')
        db.session.expire(transaction)
        if user_obj is not None:
            db.session.expire(user_obj)

    return {
        'amount': tx_amount,
        'bonus_pct': bonus_pct,
        'bonus_amount': bonus_amount,
        'total_credited': total_credited,
        'transaction_code': tx_code,
        'balance_before': balance_after - total_credited,
        'balance_after': balance_after,
        'source': source,
        'transaction_ref': final_ref,
    }


def _normalize_bank_text(value):
    text = str(value or '')
    text = text.strip().upper()
    text = re.sub(r'\s+', '', text)
    return text


def _normalize_bank_text_loose(value):
    """Strip tất cả ký tự không phải A-Z / 0-9.
    Dùng làm fallback khi bank MB chèn dấu cách, chấm, gạch ngang
    vào giữa mã (vd: 'NDAC7R9ZAQ ZLA' thay vì 'NDAC7R9ZAQZLA')."""
    return re.sub(r'[^A-Z0-9]', '', str(value or '').upper())


def _bank_tx_matches_code(bank_transaction, description):
    """Khớp mã nạp riêng từng trường description/addDescription (không ghép dính 2 trường)."""
    normalized_code = _normalize_bank_text(description)
    loose_code = _normalize_bank_text_loose(description)
    if len(normalized_code) < 6 or len(loose_code) < 6:
        return False

    boundary_pat = re.compile(rf'(?<![A-Z0-9]){re.escape(normalized_code)}(?![A-Z0-9])')
    is_standard_nda = bool(re.match(r'^NDA[A-Z0-9]{10}$', loose_code))

    for field in (bank_transaction.get('description'), bank_transaction.get('addDescription')):
        if not field:
            continue
        raw_upper = str(field).upper()
        if boundary_pat.search(raw_upper):
            return True
        field_norm = _normalize_bank_text(raw_upper)
        field_loose = _normalize_bank_text_loose(raw_upper)
        if is_standard_nda:
            if normalized_code in field_norm or loose_code in field_loose:
                return True
        else:
            # Mã ngắn/legacy: vẫn hỗ trợ tách bằng dấu cách/chấm nếu khớp trọn vẹn token hoặc chuẩn hóa chặt.
            if normalized_code in field_norm:
                return True
    return False


def _parse_bank_amount(value):
    if value is None or isinstance(value, bool):
        return 0
    if isinstance(value, (int, float)):
        return float(value)

    raw_text = str(value).strip()
    if not raw_text:
        return 0

    # Nếu là chuỗi số chuẩn (kể cả scientific notation như '5e4' hoặc '-50000.00'), parse trực tiếp trước.
    if re.fullmatch(r'[+-]?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?', raw_text):
        try:
            # Riêng dạng '50.000' hoặc '1.000.000' (dấu chấm ngăn nghìn kiểu VN) phải xử lý bên dưới.
            if '.' in raw_text and 'e' not in raw_text.lower():
                parts = raw_text.lstrip('+-').split('.')
                if len(parts) >= 2 and 1 <= len(parts[0]) <= 3 and parts[0] != '0' and all(len(p) == 3 for p in parts[1:]):
                    pass
                else:
                    return float(raw_text)
            else:
                return float(raw_text)
        except (ValueError, OverflowError):
            return 0

    match = re.search(r'-?\d[\d.,\s]*', raw_text)
    if not match:
        return 0
    text = re.sub(r'\s+', '', match.group(0)).rstrip('.,')
    if not text or text == '-':
        return 0

    if ',' in text and '.' in text:
        # Dấu xuất hiện cuối là phần thập phân: hỗ trợ cả 50,000.00 và 50.000,00.
        if text.rfind('.') > text.rfind(','):
            text = text.replace(',', '')
        else:
            text = text.replace('.', '').replace(',', '.')
    elif '.' in text:
        parts = text.split('.')
        lead = parts[0].lstrip('-')
        if len(parts) >= 2 and 1 <= len(lead) <= 3 and lead != '0' and all(len(part) == 3 and part.isdigit() for part in parts[1:]):
            text = ''.join(parts)
    elif ',' in text:
        parts = text.split(',')
        lead = parts[0].lstrip('-')
        if len(parts) >= 2 and 1 <= len(lead) <= 3 and lead != '0' and all(len(part) == 3 and part.isdigit() for part in parts[1:]):
            text = ''.join(parts)
        else:
            text = text.replace(',', '.')

    try:
        return float(text)
    except (ValueError, OverflowError):
        return 0


def parse_bank_transaction_utc(bank_transaction):
    """Parse thời gian giao dịch ngân hàng về UTC naive (hoặc None nếu thiếu/không parse được)."""
    if not isinstance(bank_transaction, dict):
        return None
    raw_value = (
        bank_transaction.get('transactionDate')
        or bank_transaction.get('transaction_time')
        or bank_transaction.get('transactionTime')
        or bank_transaction.get('bookingDate')
        or bank_transaction.get('createdAt')
        or bank_transaction.get('date')
    )
    if not raw_value:
        return None
    text = str(raw_value).strip()
    if not text:
        return None

    # ISO-8601 có timezone (vd ...Z hoặc +07:00) -> chuyển chuẩn sang UTC naive.
    if 'T' in text or text.endswith('Z') or re.search(r'[+-]\d{2}:?\d{2}$', text):
        try:
            dt = datetime.fromisoformat(text.replace('Z', '+00:00'))
            if dt.tzinfo is not None:
                return dt.astimezone(timezone.utc).replace(tzinfo=None)
            return dt.replace(tzinfo=VN_TZ).astimezone(timezone.utc).replace(tzinfo=None)
        except ValueError:
            pass

    for fmt in (
        '%d/%m/%Y %H:%M:%S',
        '%d/%m/%Y %H:%M',
        '%Y-%m-%d %H:%M:%S',
        '%Y-%m-%d %H:%M',
        '%d-%m-%Y %H:%M:%S',
        '%d-%m-%Y %H:%M',
    ):
        try:
            local_dt = datetime.strptime(text, fmt).replace(tzinfo=VN_TZ)
            return local_dt.astimezone(timezone.utc).replace(tzinfo=None)
        except ValueError:
            continue
    return None


def _request_mb_bank_history_json(url):
    """Gọi API lịch sử MB Bank với retry cho lỗi mạng/timeout tạm thời (chặn redirect)."""
    attempts = max(1, int(MB_BANK_API_MAX_ATTEMPTS))
    last_exc = None
    for attempt in range(1, attempts + 1):
        try:
            response = requests.get(url, timeout=MB_BANK_API_TIMEOUT, allow_redirects=False)
            status_code = getattr(response, 'status_code', None)
            if isinstance(status_code, int) and 300 <= status_code < 400:
                raise requests.HTTPError('Unexpected redirect from bank API')
            response.raise_for_status()
            return response.json()
        except (requests.Timeout, requests.ConnectionError) as exc:
            last_exc = exc
            if attempt < attempts:
                if MB_BANK_API_RETRY_DELAY > 0:
                    time.sleep(MB_BANK_API_RETRY_DELAY)
                continue
            raise
        except (requests.RequestException, ValueError):
            raise
    raise last_exc


def invalidate_bank_history_cache():
    with _bank_history_lock:
        _bank_history_cache['at'] = None
        _bank_history_cache['data'] = None


def _fetch_mb_bank_history_uncached():
    url = get_mb_bank_history_api_url()
    if not url:
        current_app.logger.warning('Không thể tự cộng tiền: chưa cấu hình token API MB Bank.')
        return None
    try:
        data = _request_mb_bank_history_json(url)
    except (requests.RequestException, ValueError) as exc:
        # Không ghi URL/exception đầy đủ vì URL chứa token ngân hàng.
        current_app.logger.warning('Không thể tải lịch sử MB Bank (%s).', type(exc).__name__)
        return None

    if not isinstance(data, dict) or data.get('status') != 'success':
        current_app.logger.warning('API MB Bank từ chối lịch sử; kiểm tra token và lỗi trong Admin > Nạp tiền.')
        return None

    transactions = data.get('TranList')
    if not isinstance(transactions, list) or any(not isinstance(tx, dict) for tx in transactions):
        current_app.logger.warning('API MB Bank trả về danh sách giao dịch không hợp lệ.')
        return None

    return transactions


# Cache rất ngắn + single-flight cho API lịch sử ngân hàng: nhiều khách mở trang
# ví / trang chờ thanh toán (poll vài giây/lần) cùng lúc chỉ tạo 1 lượt gọi API
# ngoài, giảm độ trễ và tránh bị khuếch đại tải khi có flood request.
BANK_HISTORY_CACHE_SECONDS = 5
BANK_HISTORY_ERROR_CACHE_SECONDS = 3
_bank_history_cache = {'at': None, 'data': None}
_bank_history_lock = threading.Lock()
_bank_fetch_state = threading.local()


def _fetch_mb_bank_history():
    with _bank_history_lock:
        now = time.monotonic()
        cached_at = _bank_history_cache['at']
        cached = _bank_history_cache['data']
        if cached_at is not None:
            ttl = BANK_HISTORY_CACHE_SECONDS if cached is not None else BANK_HISTORY_ERROR_CACHE_SECONDS
            if now - cached_at < ttl:
                _bank_fetch_state.last_ok = cached is not None
                return list(cached) if cached is not None else None
        data = _fetch_mb_bank_history_uncached()
        _bank_history_cache['at'] = time.monotonic()
        _bank_history_cache['data'] = data
        _bank_fetch_state.last_ok = data is not None
        return list(data) if data is not None else None


def bank_transaction_ref(bank_transaction):
    """Mã định danh duy nhất của một giao dịch ngân hàng (refNo/tranId/...).

    Từ chối các giá trị rỗng/sentinel ('0', 'null', '-'); nếu API không trả mã
    tham chiếu thì băm theo các trường bất biến (bỏ postingDate dễ thay đổi).
    """
    if isinstance(bank_transaction, dict):
        for key in ('refNo', 'tranId', 'transactionID', 'transactionId', 'id'):
            candidate = str(bank_transaction.get(key) or '').strip()
            if candidate and candidate.lower() not in _SENTINEL_BANK_REFS:
                return candidate[:100]
        amt = _parse_bank_amount(bank_transaction.get('creditAmount'))
        amt_norm = f'{amt:.2f}' if math.isfinite(amt) else '0.00'
        tx_date = str(
            bank_transaction.get('transactionDate')
            or bank_transaction.get('transactionTime')
            or bank_transaction.get('bookingDate')
            or ''
        ).strip()
        raw = '|'.join((
            _normalize_bank_text(bank_transaction.get('description')),
            _normalize_bank_text(bank_transaction.get('addDescription')),
            amt_norm,
            tx_date,
        ))
        return 'H:' + hashlib.sha1(raw.encode('utf-8')).hexdigest()
    return 'H:' + hashlib.sha1(str(bank_transaction).encode('utf-8')).hexdigest()


def _is_valid_incoming_bank_tx(transaction):
    """Chỉ chấp nhận giao dịch tiền VÀO (credit > 0, debit == 0, đúng chiều/tiền tệ/STK nếu có)."""
    debit_raw = transaction.get('debitAmount')
    if debit_raw is not None and str(debit_raw).strip() != '':
        debit_amount = _parse_bank_amount(debit_raw)
        if not math.isfinite(debit_amount) or debit_amount > AMOUNT_TOLERANCE:
            return False

    for type_key in ('type', 'transferType', 'creditDebitIndicator', 'cdType'):
        tval = str(transaction.get(type_key) or '').strip().lower()
        if tval and tval in _OUTGOING_TYPES:
            return False

    status_val = str(transaction.get('status') or '').strip().lower()
    if status_val and status_val in _BAD_BANK_STATUSES:
        return False

    currency = str(transaction.get('currency') or '').strip().upper()
    if currency and currency != 'VND':
        return False

    acc_no = re.sub(r'\D', '', str(transaction.get('accountNo') or ''))
    if acc_no and acc_no != MB_ACCOUNT_NO:
        return False

    return True


def check_bank_transaction(
    description,
    amount,
    bank_transactions=None,
    exclude_transaction_id=None,
    min_created_at=None,
    check_ref_unused=True,
):
    """Tìm giao dịch MB Bank tiền VÀO khớp nội dung + số tiền + khung thời gian của đơn nạp.

    Bỏ qua giao dịch ngân hàng đã được dùng để cộng tiền cho đơn nạp khác
    (kể cả đơn đã duyệt tay có transaction_ref=NULL).
    """
    normalized_description = _normalize_bank_text(description)
    if len(normalized_description) < 6:
        return None

    try:
        expected_amount = float(amount)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(expected_amount) or expected_amount <= 0:
        return None

    transactions = bank_transactions if bank_transactions is not None else _fetch_mb_bank_history()
    if transactions is None:
        return None

    now = utc_now()
    for transaction in transactions:
        if not isinstance(transaction, dict):
            continue
        if not _is_valid_incoming_bank_tx(transaction):
            continue

        credit_amount = _parse_bank_amount(transaction.get('creditAmount'))
        if not math.isfinite(credit_amount) or credit_amount <= 0:
            continue

        if abs(credit_amount - expected_amount) > AMOUNT_TOLERANCE:
            continue

        if not _bank_tx_matches_code(transaction, description):
            continue

        # Nếu API ngân hàng trả thời gian giao dịch: chặn giao dịch quá cũ hoặc trước khi tạo đơn nạp.
        bank_utc = parse_bank_transaction_utc(transaction)
        if bank_utc is not None:
            if bank_utc < now - timedelta(hours=72):
                continue
            if min_created_at is not None and bank_utc < min_created_at - timedelta(minutes=10):
                continue

        if check_ref_unused:
            ref = bank_transaction_ref(transaction)
            if _bank_ref_used_by_other(ref, exclude_transaction_id):
                continue
            if _manual_deposit_already_credited_for_bank_tx(transaction, exclude_transaction_id):
                continue

        return transaction

    return None


def reconcile_wallet_transaction(transaction, bank_transactions=None, bank_available=None):
    """
    Đối soát một giao dịch nạp tiền chưa được cộng số dư.
    Logic:
    1. Nếu đã completed/credited/cancelled -> giữ nguyên (không hồi sinh đơn đã hủy/từ chối).
    2. Nếu API bank lỗi (bank_available=False) -> giữ nguyên trạng thái pending để retry, không expire oan.
    3. Nếu bank báo có tiền -> cộng tiền nguyên tử.
    4. Nếu expired_at đã qua -> chuyển sang expired.
    5. Nếu pending và chưa expired -> giữ pending.
    """
    if not transaction:
        return transaction

    # Bước 1: Trạng thái kết thúc (đã cộng tiền hoặc đã hủy/admin từ chối) -> không xử lý lại.
    if transaction.status in ('completed', 'cancelled') or transaction.credited:
        return transaction

    now = utc_now()

    # Đơn đã hết hạn quá 48h không tự cộng lại qua single-tx poll.
    if transaction.status == 'expired' and transaction.created_at and transaction.created_at < now - timedelta(hours=48):
        return transaction

    # Bước 2: Nếu caller đã báo bank lỗi -> giữ nguyên trạng thái để thử lại, không expire oan.
    if bank_available is False:
        return transaction

    # Bước 3: Kiểm tra bank trước để tránh bỏ sót giao dịch do API ngân hàng cập nhật chậm.
    _bank_fetch_state.last_ok = True
    bank_transaction = check_bank_transaction(
        transaction.description,
        transaction.amount,
        bank_transactions=bank_transactions,
        exclude_transaction_id=transaction.id,
        min_created_at=transaction.created_at,
    )
    if bank_transaction:
        completion = complete_wallet_transaction(
            transaction,
            source='auto',
            transaction_ref=bank_transaction_ref(bank_transaction)
        )
        if not completion:
            # Bên khác đã cộng (hoặc refNo đã dùng): kết thúc transaction DB, nhả lock.
            db.session.rollback()
        if completion:
            db.session.commit()
            write_audit_log(
                action='wallet.deposit_approve',
                action_label='Nạp tiền tự động thành công',
                target_type='wallet',
                target_id=transaction.id,
                target_label=transaction.transaction_code,
                status='success',
                actor=transaction.user,
                metadata={
                    'amount': completion['amount'],
                    'bonus_pct': completion['bonus_pct'],
                    'bonus_amount': completion['bonus_amount'],
                    'total_credited': completion['total_credited'],
                    'transaction_code': completion['transaction_code'],
                    'bank_ref': completion['transaction_ref'],
                    'balance_before': completion['balance_before'],
                    'balance_after': completion['balance_after'],
                    'source': completion['source'],
                },
            )
        return transaction

    # Nếu check_bank_transaction tự gọi _fetch_mb_bank_history() và gặp lỗi -> không expire oan.
    if bank_transactions is None and not getattr(_bank_fetch_state, 'last_ok', True):
        return transaction

    if transaction.expired_at and now >= transaction.expired_at:
        if transaction.status != 'expired':
            set_uncredited_transaction_status(transaction, 'expired')
            db.session.commit()
        return transaction

    # Bước 4: Còn lại giữ pending
    return transaction


def reconcile_user_pending_transactions(user_id):
    """Đối soát cả tiền về trễ trong 48 giờ trước khi hiển thị ví/lịch sử."""
    pending_transactions = WalletTransaction.query.filter(
        WalletTransaction.user_id == user_id,
        WalletTransaction.status.in_(['pending', 'expired']),
        WalletTransaction.created_at >= utc_now() - timedelta(hours=48),
        or_(WalletTransaction.credited == False, WalletTransaction.credited.is_(None))
    ).order_by(WalletTransaction.created_at.desc()).all()

    if not pending_transactions:
        return
    bank_transactions = _fetch_mb_bank_history()
    if bank_transactions is None:
        return
    for tx_id in [t.id for t in pending_transactions]:
        try:
            tx = db.session.get(WalletTransaction, tx_id)
            if tx:
                reconcile_wallet_transaction(tx, bank_transactions=bank_transactions, bank_available=True)
        except Exception:
            db.session.rollback()
            current_app.logger.exception('Lỗi đối soát giao dịch ví #%s', tx_id)
    _auto_expire_transactions()


def reconcile_all_pending_transactions(lookback_hours=48):
    """Đối soát TẤT CẢ giao dịch chưa cộng tiền trong hệ thống.

    Dùng cho scheduler chạy nền: bắt cả trường hợp khách đã đóng trang nạp
    tiền, tiền về sau khi giao dịch hết hạn (status 'expired') hay vẫn 'pending'.
    Chỉ quét các giao dịch tạo trong `lookback_hours` giờ gần đây để tránh
    duyệt toàn bộ lịch sử. Trả về số giao dịch được cộng tiền trong lượt này.
    """
    cutoff = utc_now() - timedelta(hours=lookback_hours)
    uncredited_ids = [
        row_id for (row_id,) in db.session.query(WalletTransaction.id).filter(
            WalletTransaction.status.in_(['pending', 'expired']),
            or_(WalletTransaction.credited == False, WalletTransaction.credited.is_(None)),
            WalletTransaction.created_at >= cutoff,
        ).order_by(WalletTransaction.created_at.desc()).all()
    ]

    if not uncredited_ids:
        _auto_expire_transactions()
        return 0

    bank_transactions = _fetch_mb_bank_history()
    if bank_transactions is None:
        # API ngân hàng lỗi -> bỏ lượt này (không expire oan), thử lại ở lần sau.
        return 0

    credited_count = 0
    for tx_id in uncredited_ids:
        try:
            transaction = db.session.get(WalletTransaction, tx_id)
            if not transaction or transaction.credited or transaction.status not in ('pending', 'expired'):
                continue
            reconcile_wallet_transaction(transaction, bank_transactions=bank_transactions, bank_available=True)
            if transaction.credited:
                credited_count += 1
        except Exception:
            db.session.rollback()
            current_app.logger.exception('Lỗi đối soát nền giao dịch ví #%s', tx_id)
    _auto_expire_transactions()
    return credited_count


def has_active_deposits(grace_minutes=5):
    """Còn giao dịch nạp nào cần theo dõi không?

    Trả về True nếu tồn tại giao dịch chưa cộng tiền được tạo trong khoảng
    (EXPIRY_MINUTES + grace_minutes) phút gần đây. Khoảng grace giúp bắt tiền
    về trễ sau khi giao dịch vừa hết hạn (ngân hàng cập nhật chậm), tránh sót.
    Worker dùng hàm này để biết khi nào tiếp tục quét dày và khi nào ngủ.
    """
    window_minutes = EXPIRY_MINUTES + max(0, grace_minutes)
    cutoff = utc_now() - timedelta(minutes=window_minutes)
    return db.session.query(WalletTransaction.id).filter(
        WalletTransaction.status.in_(['pending', 'expired']),
        or_(WalletTransaction.credited == False, WalletTransaction.credited.is_(None)),
        WalletTransaction.created_at >= cutoff,
    ).first() is not None


def wait_for_deposit_event(timeout=None):
    """Chờ tín hiệu có đơn nạp mới. Trả về True nếu được đánh thức, False nếu hết giờ."""
    triggered = _deposit_event.wait(timeout)
    if triggered:
        _deposit_event.clear()
    return triggered


@wallet_bp.route('/deposit', methods=['GET', 'POST'])
@login_required
def deposit():
    """Trang nạp tiền - tạo QR VietQR"""
    if not wallet_deposits_enabled():
        flash('Chức năng nạp tiền đang tạm đóng. Vui lòng quay lại sau.', 'warning')
        return redirect(url_for('wallet.index'))

    from forms import DepositForm

    form = DepositForm()
    if form.validate_on_submit():
        amount = parse_deposit_amount(form.amount.data)
        if amount is None:
            flash(
                f'Số tiền nạp phải là số nguyên từ {MIN_DEPOSIT_AMOUNT:,} đến {MAX_DEPOSIT_AMOUNT:,} VND.'.replace(',', '.'),
                'danger',
            )
            return render_template('wallet/deposit.html', user=current_user, form=form,
                                   bonus_tiers=get_deposit_bonus_tiers())

        if count_active_pending_deposits(current_user.id) >= MAX_PENDING_DEPOSITS_PER_USER:
            flash(
                f'Bạn đang có {MAX_PENDING_DEPOSITS_PER_USER} lệnh nạp chưa hoàn tất. Vui lòng hoàn tất hoặc hủy bớt trước khi tạo mã mới.',
                'warning',
            )
            return redirect(url_for('wallet.history'))

        # Tạo nội dung chuyển khoản với NDA
        description = generate_random_description()

        # Tạo URL QR VietQR
        qr_url = create_vietqr_url(amount, description)

        # Tính thời gian hết hạn (3 phút)
        expired_at = utc_now() + timedelta(minutes=EXPIRY_MINUTES)

        # Lưu giao dịch vào database với status pending
        transaction = WalletTransaction(
            user_id=current_user.id,
            amount=amount,
            description=description,
            qr_url=qr_url,
            status='pending',
            expired_at=expired_at
        )
        db.session.add(transaction)
        db.session.commit()

        # Đánh thức worker để bắt đầu quét đối soát ngay (chỉ chạy khi có đơn nạp).
        notify_deposit_created()

        flash(f'Đã tạo mã QR nạp tiền. Mã giao dịch: {transaction.transaction_code}', 'success')
        write_audit_log(
            action='wallet.deposit_request',
            action_label='Tạo yêu cầu nạp tiền',
            target_type='wallet',
            target_id=transaction.id,
            target_label=transaction.transaction_code,
            status='success',
            metadata={'amount': amount, 'transaction_code': transaction.transaction_code},
        )
        return redirect(url_for('wallet.deposit_confirm', transaction_id=transaction.id))

    # GET request - hiển thị form nạp tiền
    return render_template('wallet/deposit.html', user=current_user, form=form,
                           bonus_tiers=get_deposit_bonus_tiers())


@wallet_bp.route('/deposit/confirm/<int:transaction_id>')
@login_required
def deposit_confirm(transaction_id):
    """Trang xác nhận nạp tiền - hiển thị QR"""
    transaction = WalletTransaction.query.filter_by(
        id=transaction_id,
        user_id=current_user.id
    ).first_or_404()

    if transaction.status not in ('completed', 'cancelled') and not transaction.credited:
        bank_transactions = _fetch_mb_bank_history()
        reconcile_wallet_transaction(
            transaction,
            bank_transactions=bank_transactions,
            bank_available=(bank_transactions is not None),
        )

    if transaction.status == 'expired':
        flash('Giao dịch đã hết hạn. Vui lòng tạo mã QR mới.', 'warning')
        return redirect(url_for('wallet.deposit'))

    return render_template('wallet/deposit_confirm.html',
                           transaction=transaction,
                           user=current_user,
                           expiry_minutes=EXPIRY_MINUTES)


@wallet_bp.route('/deposit/complete/<int:transaction_id>', methods=['POST'])
@login_required
def deposit_complete(transaction_id):
    """Không dùng nữa: hệ thống tự động xác nhận giao dịch"""
    transaction = WalletTransaction.query.filter_by(
        id=transaction_id,
        user_id=current_user.id
    ).first_or_404()

    if transaction.status == 'completed':
        flash('Giao dịch đã được xác nhận thành công.', 'success')
    elif transaction.status in ['expired', 'cancelled']:
        flash('Giao dịch này đã hết hạn hoặc đã bị hủy.', 'warning')
    else:
        flash('Hệ thống đang tự động kiểm tra thanh toán. Vui lòng chờ trong giây lát.', 'info')

    return redirect(url_for('wallet.deposit_confirm', transaction_id=transaction.id))


@wallet_bp.route('/deposit/cancel/<int:transaction_id>', methods=['POST'])
@login_required
def deposit_cancel(transaction_id):
    """Hủy giao dịch nạp tiền (kiểm tra bank trước để tránh hủy oan khi tiền vừa về)."""
    transaction = WalletTransaction.query.filter_by(
        id=transaction_id,
        user_id=current_user.id
    ).first_or_404()

    if transaction.status != 'pending':
        flash('Giao dịch này đã được xử lý.', 'warning')
        return redirect(url_for('wallet.index'))

    if get_mb_bank_history_api_url():
        bank_transactions = _fetch_mb_bank_history()
        if bank_transactions is not None:
            reconcile_wallet_transaction(
                transaction,
                bank_transactions=bank_transactions,
                bank_available=True,
            )
            if transaction.status == 'completed' or transaction.credited:
                flash(
                    f'Giao dịch {transaction.transaction_code} đã nhận được thanh toán và cộng tiền vào ví.',
                    'success',
                )
                return redirect(url_for('wallet.index'))
            if transaction.status != 'pending':
                flash('Giao dịch này đã được xử lý.', 'warning')
                return redirect(url_for('wallet.index'))

    if not set_uncredited_transaction_status(transaction, 'cancelled'):
        db.session.rollback()
        flash('Giao dịch này đã được xử lý.', 'warning')
        return redirect(url_for('wallet.index'))
    db.session.commit()
    flash('Đã hủy giao dịch.', 'info')
    write_audit_log(
        action='wallet.deposit_cancel',
        action_label='Hủy giao dịch nạp tiền',
        target_type='wallet',
        target_id=transaction.id,
        target_label=transaction.transaction_code,
        status='info',
        metadata={'amount': transaction.amount, 'transaction_code': transaction.transaction_code},
    )
    return redirect(url_for('wallet.index'))


@wallet_bp.route('/history')
@login_required
def history():
    """Lịch sử giao dịch nạp tiền"""
    reconcile_user_pending_transactions(current_user.id)

    page = request.args.get('page', 1, type=int) or 1
    page = max(1, min(page, 10000))
    per_page = request.args.get('per_page', 25, type=int)

    # Giới hạn per_page trong khoảng 25-200
    if per_page not in [25, 50, 100, 200]:
        per_page = 25

    base_query = WalletTransaction.query.filter_by(user_id=current_user.id)
    transactions = base_query.order_by(WalletTransaction.created_at.desc()).paginate(
        page=page, per_page=per_page, max_per_page=200, error_out=False
    )
    completed_count = base_query.filter_by(status='completed').count()
    pending_count = base_query.filter_by(status='pending').count()

    return render_template('wallet/history.html',
                           transactions=transactions,
                           user=current_user,
                           per_page=per_page,
                           completed_count=completed_count,
                           pending_count=pending_count)


@wallet_bp.route('/api/check-expiry/<int:transaction_id>')
@login_required
def api_check_expiry(transaction_id):
    """API kiểm tra trạng thái hết hạn (dùng cho countdown)"""
    transaction = WalletTransaction.query.filter_by(
        id=transaction_id,
        user_id=current_user.id
    ).first()

    if not transaction:
        return jsonify({"success": False, "message": "Không tìm thấy giao dịch"}), 404

    if transaction.status not in ('completed', 'cancelled') and not transaction.credited:
        bank_transactions = _fetch_mb_bank_history()
        reconcile_wallet_transaction(
            transaction,
            bank_transactions=bank_transactions,
            bank_available=(bank_transactions is not None),
        )

    if transaction.status == 'expired':
        return jsonify({
            "success": True,
            "expired": True,
            "status": "expired"
        })

    time_remaining = transaction.time_remaining

    return jsonify({
        "success": True,
        "expired": False,
        "time_remaining": time_remaining,
        "status": transaction.status
    })


@wallet_bp.route('/api/check-payment/<int:transaction_id>')
@login_required
def api_check_payment(transaction_id):
    """API tự động kiểm tra giao dịch nạp tiền"""
    transaction = WalletTransaction.query.filter_by(
        id=transaction_id,
        user_id=current_user.id
    ).first()

    if not transaction:
        return jsonify({"success": False, "message": "Không tìm thấy giao dịch"}), 404

    if transaction.status == 'completed':
        return jsonify({
            "success": True,
            "status": "completed",
            "message": "Giao dịch đã hoàn thành",
            "amount": transaction.amount,
            "balance": current_user.balance,
            "transaction_code": transaction.transaction_code
        })

    if transaction.status == 'cancelled':
        return jsonify({
            "success": False,
            "status": transaction.status,
            "message": "Giao dịch không còn hiệu lực"
        })

    bank_transactions = _fetch_mb_bank_history()
    reconcile_wallet_transaction(
        transaction,
        bank_transactions=bank_transactions,
        bank_available=(bank_transactions is not None),
    )

    if transaction.status == 'cancelled':
        return jsonify({
            "success": False,
            "status": transaction.status,
            "message": "Giao dịch không còn hiệu lực"
        })

    if transaction.status == 'completed':
        return jsonify({
            "success": True,
            "status": "completed",
            "message": "Giao dịch đã hoàn thành",
            "amount": transaction.amount,
            "balance": transaction.user.balance,
            "transaction_code": transaction.transaction_code
        })

    if transaction.status == 'expired':
        return jsonify({
            "success": False,
            "status": "expired",
            "message": "Giao dịch đã hết hạn"
        })

    return jsonify({
        "success": True,
        "status": "pending",
        "bank_available": bank_transactions is not None,
        "message": "Chưa tìm thấy giao dịch" if bank_transactions is not None else "Chưa kết nối được lịch sử ngân hàng. Hệ thống sẽ thử lại tự động.",
        "time_remaining": transaction.time_remaining
    })


@wallet_bp.route('/api/create-qr', methods=['POST'])
@login_required
def api_create_qr():
    """API tạo QR code VietQR (JSON)"""
    if not wallet_deposits_enabled():
        return jsonify({"success": False, "message": "Chức năng nạp tiền đang tạm đóng. Vui lòng quay lại sau."}), 503

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False, "message": "Dữ liệu không hợp lệ"}), 400

    amount = parse_deposit_amount(data.get('amount'))
    if amount is None:
        return jsonify({
            "success": False,
            "message": f"Số tiền nạp phải là số nguyên từ {MIN_DEPOSIT_AMOUNT:,} đến {MAX_DEPOSIT_AMOUNT:,} VND".replace(',', '.'),
        }), 400

    if count_active_pending_deposits(current_user.id) >= MAX_PENDING_DEPOSITS_PER_USER:
        return jsonify({
            "success": False,
            "message": f"Bạn đang có {MAX_PENDING_DEPOSITS_PER_USER} lệnh nạp chưa hoàn tất. Hãy hoàn tất hoặc hủy bớt.",
        }), 429

    description = generate_random_description()
    qr_url = create_vietqr_url(amount, description)
    expired_at = utc_now() + timedelta(minutes=EXPIRY_MINUTES)

    # Lưu giao dịch
    transaction = WalletTransaction(
        user_id=current_user.id,
        amount=amount,
        description=description,
        qr_url=qr_url,
        status='pending',
        expired_at=expired_at
    )
    db.session.add(transaction)
    db.session.commit()

    # Đánh thức worker để bắt đầu quét đối soát ngay (chỉ chạy khi có đơn nạp).
    notify_deposit_created()

    write_audit_log(
        action='wallet.deposit_request',
        action_label='Tạo yêu cầu nạp tiền (API)',
        target_type='wallet',
        target_id=transaction.id,
        target_label=transaction.transaction_code,
        status='success',
        metadata={'amount': amount, 'transaction_code': transaction.transaction_code},
    )

    return jsonify({
        "success": True,
        "message": "Tạo QR thành công",
        "data": {
            "transaction_id": transaction.id,
            "transaction_code": transaction.transaction_code,
            "amount": amount,
            "description": description,
            "qr_url": qr_url,
            "bank_id": MB_BANK_ID,
            "account_no": MB_ACCOUNT_NO,
            "account_name": MB_ACCOUNT_NAME,
            "expired_at": expired_at.isoformat() + 'Z',
            "expiry_seconds": EXPIRY_MINUTES * 60
        }
    }), 201


@wallet_bp.route('/api/confirm-deposit/<int:transaction_id>', methods=['POST'])
@login_required
def api_confirm_deposit(transaction_id):
    """Không dùng nữa: hệ thống tự động xác nhận qua API check-payment"""
    transaction = WalletTransaction.query.filter_by(
        id=transaction_id,
        user_id=current_user.id
    ).first()

    if not transaction:
        return jsonify({"success": False, "message": "Giao dịch không tồn tại"}), 404

    return jsonify({
        "success": False,
        "message": "Tính năng xác nhận thủ công đã tắt. Vui lòng dùng kiểm tra tự động.",
        "status": transaction.status,
        "transaction_code": transaction.transaction_code
    }), 400
