# ============================================================
# ROUTE: QUẢN TRỊ (ADMIN)
# ============================================================
# Chứa các route: dashboard, quản lý user, quản lý sản phẩm
# ============================================================

from flask import Blueprint, render_template, redirect, url_for, flash, request, jsonify, current_app, Response, abort
from flask_login import login_required, login_user, current_user
from functools import wraps
import math
import json
import threading
import time as _time
from datetime import datetime, timedelta, timezone, time, date
from app.utils.datetime_utils import sql_vn_bucket
from utils.url_safety import safe_redirect_target, safe_http_url

ORDER_STATUS_LABELS_VN = {
    'pending': 'Đang chờ',
    'confirmed': 'Đã xác nhận',
    'shipped': 'Đang giao',
    'delivered': 'Hoàn thành',
    'cancelled': 'Đã hủy',
}


def _order_status_label_vn(status):
    return ORDER_STATUS_LABELS_VN.get(status, status or '—')


def _fmt_money_vn(value):
    """Format số tiền VND hiển thị, vd: 12.345d"""
    try:
        return f'{int(round(float(value))):,}'.replace(',', '.') + 'd'
    except (TypeError, ValueError):
        return '0d'


def _parse_date_range_filter(form):
    """Parse date_from/date_to (YYYY-MM-DD) từ form. Trả về (start_utc, end_utc, date_from_str, date_to_str)."""
    date_from_str = (form.get('date_from') or '').strip()
    date_to_str = (form.get('date_to') or '').strip()
    start_utc = end_utc = None
    try:
        if date_from_str:
            start_utc, _ = vn_date_range_to_utc(datetime.strptime(date_from_str, '%Y-%m-%d').date(), None)
        if date_to_str:
            _, end_utc = vn_date_range_to_utc(None, datetime.strptime(date_to_str, '%Y-%m-%d').date())
    except ValueError:
        start_utc = end_utc = None
        date_from_str = date_to_str = ''
    return start_utc, end_utc, date_from_str, date_to_str


from app.utils.datetime_utils import vn_date_range_to_utc, utc_now

VN_TZ = None
try:
    from zoneinfo import ZoneInfo
    VN_TZ = ZoneInfo("Asia/Ho_Chi_Minh")
except Exception:
    pass
import requests
from api import (
    check_uids_live, check_accounts_live_and_classify, check_accounts_oauth2_and_classify,
    extract_uid_from_account, fulfill_preorders_for_product, refund_preorder_remaining,
    get_preorder_config, mark_die_accounts_deleted, OAUTH2_CHECK_BATCH_SIZE,
)
from models import db, User, Product, Order, OrderItem, AccountItem, PrivateAccountDelivery, Category, WalletTransaction, Setting, AuditLog, CheckCommentHistory, CommentConsoleRun, GetCookieTokenRun, SiteNotification, CreationMachineStat, UserProductPrice, UserToolVip
from forms import UserForm, ProductForm, CategoryForm
from sqlalchemy import func, or_, desc, cast, String, case
from sqlalchemy.orm import joinedload
from utils.audit import write_audit_log
from routes.wallet import _parse_bank_amount, check_bank_transaction, get_deposit_bonus_tiers


def _to_vn(dt):
    if not dt:
        return None
    if hasattr(dt, 'tzinfo') and dt.tzinfo is not None:
        if VN_TZ:
            return dt.astimezone(VN_TZ)
        return dt
    return dt + timedelta(hours=7)


def _fmt_vn(dt):
    vn = _to_vn(dt)
    if not vn:
        return "—"
    return vn.strftime("%d/%m/%Y %H:%M:%S")


def _iso_vn(dt):
    vn = _to_vn(dt)
    if not vn:
        return ""
    return vn.isoformat()

admin_bp = Blueprint('admin', __name__, url_prefix='/admin')

def _parse_account_ids(values):
    """Return deduplicated PostgreSQL integer IDs; reject the whole bad list."""
    ids = []
    for value in values:
        if (not isinstance(value, str) or not value.isascii() or not value.isdigit()
                or len(value) > 10 or not 0 < int(value) <= 2147483647):
            return None
        ids.append(int(value))
    return list(dict.fromkeys(ids))

def _trash_account(account):
    account.is_deleted = True
    account.deleted_at = datetime.utcnow()


def _restore_account(account):
    account.is_deleted = False
    account.deleted_at = None
    if account.live_status == 'die':
        account.live_status = 'pending'
        account.live_checked_at = None


def _sync_products_stock(product_ids):
    for product_id in product_ids:
        product = Product.query.get(product_id)
        if product:
            product.sync_stock()


# ==================== HELPER TÍNH TÀI CHÍNH ĐƠN HÀNG ====================

# Các status được coi là đơn thành công
SUCCESS_STATUSES = {'pending', 'confirmed', 'shipped', 'delivered', 'success', 'completed', 'paid'}


def is_successful_order(order):
    """Kiểm tra đơn hàng có thành công không"""
    status = (order.status or '').lower()
    if status in SUCCESS_STATUSES:
        return True
    # Nếu đơn có giao tài khoản thì cũng coi là thành công
    for item in order.items:
        if item.delivered_accounts and len(item.delivered_accounts) > 0:
            return True
    return False


def get_item_revenue(item):
    """Tính doanh thu của một item"""
    if hasattr(item, 'subtotal') and callable(item.subtotal):
        return item.subtotal()
    quantity = int(getattr(item, 'quantity', 0) or 0)
    price = float(getattr(item, 'price_at_purchase', 0) or 0)
    return int(quantity * price)


def get_item_cost(item):
    """Tính chi phí của một item"""
    cost = getattr(item, 'unit_cost', None)
    if cost is None:
        return None
    quantity = int(getattr(item, 'quantity', 0) or 0)
    return int(cost * quantity)


def get_item_profit(item):
    """Tính lợi nhuận của một item"""
    cost = get_item_cost(item)
    if cost is None:
        return None
    revenue = get_item_revenue(item)
    return revenue - cost


def calculate_order_financials(order):
    """
    Tính tài chính cho một đơn hàng.
    Trả về dict với revenue, cost, profit, has_cost_snapshot
    """
    revenue = 0
    cost = 0
    profit = 0
    has_cost_snapshot = False

    for item in order.items:
        item_revenue = get_item_revenue(item)
        item_cost = get_item_cost(item)
        item_profit = get_item_profit(item)

        revenue += item_revenue

        if item_cost is not None:
            cost += item_cost
            has_cost_snapshot = True

        if item_profit is not None:
            profit += item_profit

    return {
        'revenue': revenue,
        'cost': cost if has_cost_snapshot else None,
        'profit': profit if has_cost_snapshot else None,
        'has_cost_snapshot': has_cost_snapshot
    }


def calculate_orders_summary(orders, only_successful=False):
    """
    Tính tổng tài chính cho nhiều đơn hàng.

    Args:
        orders: list of Order objects
        only_successful: nếu True, chỉ tính đơn thành công

    Returns:
        dict với total_orders, success_orders, total_revenue, total_cost, total_profit, orders_with_cost
    """
    total_orders = 0
    success_orders = 0
    total_revenue = 0
    total_cost = 0
    total_profit = 0
    orders_with_cost = 0

    for order in orders:
        total_orders += 1

        is_success = is_successful_order(order)
        if only_successful and not is_success:
            continue

        if is_success:
            success_orders += 1

        # Dùng order.total_amount cho doanh thu (đã được tính khi tạo đơn)
        order_revenue = int(getattr(order, 'total_amount', 0) or 0)
        total_revenue += order_revenue

        # Tính chi phí từ items
        financials = calculate_order_financials(order)
        if financials['has_cost_snapshot']:
            total_cost += financials['cost'] or 0
            total_profit += financials['profit'] or 0
            orders_with_cost += 1

    return {
        'total_orders': total_orders,
        'success_orders': success_orders,
        'total_revenue': total_revenue,
        'total_cost': total_cost,
        'total_profit': total_profit,
        'orders_with_cost': orders_with_cost
    }


def _successful_order_filter():
    """Filter cho đơn thành công"""
    return Order.status.in_(['pending', 'confirmed', 'shipped', 'delivered', 'success', 'completed', 'paid'])


def _calculate_order_cost(order_ids):
    """Tính tổng chi phí từ danh sách order_ids - CHỈ tính các item có cost_snapshot=True"""
    if not order_ids:
        return 0

    order_items = OrderItem.query.filter(
        OrderItem.order_id.in_(order_ids),
        OrderItem.cost_snapshot == True,  # chỉ những item đã chốt snapshot
        OrderItem.cost_price.isnot(None)
    ).all()
    return sum((item.cost_price or 0) * (item.quantity or 0) for item in order_items)


def _get_mb_bank_history_api_url():
    from routes.wallet import get_mb_bank_history_api_url
    return get_mb_bank_history_api_url()


def _fetch_mb_bank_history():
    from routes.wallet import _request_mb_bank_history_json
    url = _get_mb_bank_history_api_url()
    if not url:
        return [], 'Chưa cấu hình token API lịch sử giao dịch MB Bank.'
    try:
        data = _request_mb_bank_history_json(url)
    except requests.Timeout:
        return [], 'Không thể tải lịch sử giao dịch ngân hàng (quá thời gian chờ).'
    except (requests.RequestException, ValueError):
        return [], 'Không thể tải lịch sử giao dịch ngân hàng.'

    if not isinstance(data, dict):
        return [], 'API ngân hàng trả về dữ liệu không hợp lệ.'
    if data.get('status') != 'success':
        return [], data.get('message') or data.get('msg') or 'API ngân hàng trả về dữ liệu không hợp lệ.'

    transactions = data.get('TranList')
    if not isinstance(transactions, list) or any(not isinstance(tx, dict) for tx in transactions):
        return [], 'API ngân hàng trả về danh sách giao dịch không hợp lệ.'
    return transactions, None


def _get_bank_transaction_ref(transaction):
    from routes.wallet import bank_transaction_ref
    return bank_transaction_ref(transaction)


def _parse_bank_transaction_datetime(transaction):
    """Trả về datetime giờ VN (naive) để khớp với bộ lọc ngày VN của trang Admin > Nạp tiền."""
    from routes.wallet import parse_bank_transaction_utc
    from app.utils.datetime_utils import to_vietnam_time
    utc_dt = parse_bank_transaction_utc(transaction)
    if utc_dt is None:
        return None
    vn_dt = to_vietnam_time(utc_dt)
    return vn_dt.replace(tzinfo=None) if vn_dt else None


def admin_required(f):
    """Decorator kiểm tra quyền admin"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated:
            return redirect(url_for('auth.login'))
        if not hasattr(current_user, 'is_admin') or not current_user.is_admin():
            abort(403)
        return f(*args, **kwargs)
    return decorated_function


# ==================== DASHBOARD ====================

@admin_bp.route('/')
@admin_required
@login_required
def dashboard():
    """Trang dashboard - thống kê tổng quan"""
    from sqlalchemy.orm import joinedload

    # Lọc theo ngày (user nhập theo giờ Việt Nam)
    date_from_str = request.args.get('date_from', '')
    date_to_str = request.args.get('date_to', '')
    date_filter_from, date_filter_to = vn_date_range_to_utc(
        datetime.strptime(date_from_str, '%Y-%m-%d').date() if date_from_str else None,
        datetime.strptime(date_to_str, '%Y-%m-%d').date() if date_to_str else None,
    )

    # Thống kê cơ bản
    total_users = User.query.count()
    total_products = Product.query.filter_by(is_deleted=False).count()
    total_orders = Order.query.count()
    total_revenue = db.session.query(func.sum(Order.total_amount)).scalar() or 0
    successful_orders = Order.query.filter(_successful_order_filter()).count()

    all_order_ids = [order_id for order_id, in db.session.query(Order.id).all()]
    total_cost = _calculate_order_cost(all_order_ids)

    # Dead-stock loss: cost nhập của các account DIE đã bị chuyển vào thùng rác.
    # Cộng thẳng vào chi phí (không trừ doanh thu) để lợi nhuận giảm đúng bằng chi phí đó.
    dead_stock_rows = db.session.query(
        Product.name,
        func.coalesce(func.sum(AccountItem.cost_price), 0).label('dead_cost')
    ).join(AccountItem, AccountItem.product_id == Product.id).filter(
        AccountItem.is_deleted.is_(True),
        AccountItem.live_status == 'die',
    ).group_by(Product.name).all()
    dead_stock_by_name = {name: int(dead_cost or 0) for name, dead_cost in dead_stock_rows}
    total_dead_stock_loss = sum(dead_stock_by_name.values())

    total_cost = total_cost + total_dead_stock_loss
    total_profit = total_revenue - total_cost

    # Pagination params
    products_page = request.args.get('products_page', 1, type=int)
    users_page = request.args.get('users_page', 1, type=int)
    per_page = request.args.get('per_page', 10, type=int)
    if per_page not in [10, 20, 50, 100]:
        per_page = 10

    # Dead-stock cost cho bảng top sản phẩm: LỌC theo cùng khoảng ngày như bộ lọc
    # (đối chiếu deleted_at), để khớp cách tính ở "Quản lý Đơn hàng" và biểu đồ doanh thu.
    dead_stock_table_query = db.session.query(
        Product.id,
        func.coalesce(func.sum(AccountItem.cost_price), 0).label('dead_cost')
    ).join(AccountItem, AccountItem.product_id == Product.id).filter(
        AccountItem.is_deleted.is_(True),
        AccountItem.live_status == 'die',
        AccountItem.deleted_at.isnot(None),
    )
    if date_filter_from:
        dead_stock_table_query = dead_stock_table_query.filter(AccountItem.deleted_at >= date_filter_from)
    if date_filter_to:
        dead_stock_table_query = dead_stock_table_query.filter(AccountItem.deleted_at < date_filter_to)
    dead_stock_table_query = dead_stock_table_query.group_by(Product.id)
    dead_stock_by_id_table = {pid: int(dc or 0) for pid, dc in dead_stock_table_query.all()}

    # price_at_purchase đã là giá thực thu sau giảm giá.
    line_total = OrderItem.quantity * OrderItem.price_at_purchase

    # Top products query với filter ngày. INNER JOIN Product và lọc is_deleted=False để CHỈ
    # thống kê sản phẩm còn trong danh mục hiện tại (cùng điều kiện với trang Quản lý sản phẩm).
    # Sản phẩm bị xóa mềm sẽ tự động biến mất; sản phẩm mới thêm sẽ tự xuất hiện khi có đơn.
    # Gom theo Product.id để cùng 1 sản phẩm không bị tách thành nhiều dòng khi tên snapshot
    # OrderItem.product_name thay đổi theo thời gian, và để 2 sản phẩm trùng tên không bị gộp.
    top_products_query = db.session.query(
        Product.id.label('product_id'),
        Product.name.label('product_name'),
        func.sum(OrderItem.quantity).label('total_sold'),
        func.sum(line_total).label('total_revenue'),
        func.sum(
            db.case(
                (OrderItem.cost_snapshot == True, OrderItem.quantity * OrderItem.cost_price),
                else_=0
            )
        ).label('total_cost'),
        func.count(func.distinct(OrderItem.order_id)).label('order_count')
    ).join(Order, OrderItem.order_id == Order.id).join(
        Product, OrderItem.product_id == Product.id
    ).filter(Product.is_deleted.is_(False))

    if date_filter_from:
        top_products_query = top_products_query.filter(Order.created_at >= date_filter_from)
    if date_filter_to:
        top_products_query = top_products_query.filter(Order.created_at < date_filter_to)

    top_products_query = top_products_query.group_by(Product.id, Product.name).order_by(
        func.sum(OrderItem.quantity).desc()
    )

    # Count total products
    total_top_products = top_products_query.count()
    raw_top_products = top_products_query.offset((products_page - 1) * per_page).limit(per_page).all()
    # Cộng dead-stock loss (đã lọc ngày) vào chi phí của từng sản phẩm (giữ nguyên doanh thu).
    top_products_data = []
    for row in raw_top_products:
        product_id = row[0]
        product_name = row[1]
        original_revenue = int(row[3] or 0)
        original_cost = int(row[4] or 0)
        dead_cost = dead_stock_by_id_table.get(product_id, 0)
        adjusted_cost = original_cost + dead_cost
        top_products_data.append((
            product_name,
            row[2],
            original_revenue,
            adjusted_cost,
            row[5],
        ))
    top_products_pages = (total_top_products + per_page - 1) // per_page

    # Top user mua nhiều nhất từ trước đến nay
    top_users_query = db.session.query(
        User.username,
        func.sum(Order.total_amount).label('total_spent'),
        func.count(Order.id).label('order_count'),
        User.balance,
        User.role
    ).join(Order)

    top_users_query = top_users_query.group_by(User.id).order_by(
        func.sum(Order.total_amount).desc()
    )

    # Count total users
    total_top_users = top_users_query.count()
    top_users = top_users_query.offset((users_page - 1) * per_page).limit(per_page).all()
    top_users_pages = (total_top_users + per_page - 1) // per_page

    deposit_api_token = Setting.get_value('mb_bank_history_token', '') or ''
    preorder_config = get_preorder_config()

    time_acc_config = {
        'enabled': Setting.get_value('time_acc_enabled', '1') == '1',
        'default_min': float(Setting.get_value('time_acc_default_min', '0') or 0),
        'default_max': float(Setting.get_value('time_acc_default_max', '720') or 720),
    }

    return render_template('admin/dashboard.html',
                           preorder_config=preorder_config,
                           time_acc_config=time_acc_config,
                           total_users=total_users,
                           total_products=total_products,
                           total_orders=total_orders,
                           total_revenue=total_revenue,
                           total_cost=total_cost,
                           total_profit=total_profit,
                           top_products=top_products_data,
                           top_users=top_users,
                           date_from=date_from_str,
                           date_to=date_to_str,
                           products_page=products_page,
                           users_page=users_page,
                           per_page=per_page,
                           top_products_pages=top_products_pages,
                           top_users_pages=top_users_pages,
                           total_top_products=total_top_products,
                           total_top_users=total_top_users,
                           deposit_api_token=deposit_api_token)


@admin_bp.route('/settings/deposit-token', methods=['POST'])
@login_required
@admin_required
def update_deposit_token():
    """Cập nhật token API lịch sử giao dịch MB Bank"""
    from routes.wallet import is_valid_bank_history_token, invalidate_bank_history_cache
    token = (request.form.get('deposit_api_token') or '').strip()

    if not is_valid_bank_history_token(token):
        flash('Token nạp tiền không hợp lệ (chỉ gồm chữ, số, gạch ngang/gạch dưới, dài 6-128 ký tự).', 'danger')
        return redirect(url_for('admin.dashboard'))

    Setting.set_value('mb_bank_history_token', token)

    try:
        db.session.commit()
        invalidate_bank_history_cache()
        write_audit_log(
            action='settings.deposit_token_update',
            action_label='Cập nhật token API MB Bank',
            target_type='setting',
            target_label='mb_bank_history_token',
            status='success',
            metadata={'token_length': len(token)},
        )
        flash('Đã cập nhật token nạp tiền.', 'success')
    except Exception:
        db.session.rollback()
        flash('Đã xảy ra lỗi khi lưu cài đặt.', 'danger')

    return redirect(url_for('admin.dashboard'))


@admin_bp.route('/settings/time-acc', methods=['POST'])
@login_required
@admin_required
def update_time_acc_settings():
    """Cập nhật cấu hình bộ lọc Time acc (min/max mặc định cho slider)."""
    enabled = '1' if request.form.get('time_acc_enabled') else '0'
    min_raw = (request.form.get('time_acc_default_min') or '0').strip()
    max_raw = (request.form.get('time_acc_default_max') or '720').strip()

    try:
        min_hours = float(min_raw)
        max_hours = float(max_raw)
        if min_hours < 0:
            min_hours = 0
        if max_hours < 1:
            max_hours = 720
        if max_hours > 720:
            max_hours = 720
        if min_hours > max_hours:
            min_hours, max_hours = max_hours, min_hours
    except (ValueError, TypeError):
        flash('Cấu hình Time acc không hợp lệ.', 'danger')
        return redirect(url_for('admin.dashboard'))

    Setting.set_value('time_acc_enabled', enabled)
    Setting.set_value('time_acc_default_min', str(min_hours))
    Setting.set_value('time_acc_default_max', str(max_hours))

    try:
        db.session.commit()
        flash('Đã cập nhật cấu hình Time acc.', 'success')
    except Exception:
        db.session.rollback()
        flash('Lỗi khi lưu cấu hình Time acc.', 'danger')

    return redirect(url_for('admin.dashboard'))


@admin_bp.route('/settings/preorder', methods=['POST'])
@login_required
@admin_required
def update_preorder_settings():
    """Cập nhật cấu hình đặt trước dùng chung toàn hệ thống (bật/tắt, min, max)."""
    enabled = '1' if request.form.get('preorder_enabled') else '0'
    min_raw = (request.form.get('preorder_min_qty') or '').strip()
    max_raw = (request.form.get('preorder_max_qty') or '').strip()
    per_user_raw = (request.form.get('preorder_max_per_user') or '').strip()
    # 2 chế độ giới hạn tổng toàn hệ thống, bật độc lập.
    limit_orders_enabled = '1' if request.form.get('preorder_limit_orders_enabled') else '0'
    limit_accounts_enabled = '1' if request.form.get('preorder_limit_accounts_enabled') else '0'
    max_waiting_orders_raw = (request.form.get('preorder_max_waiting_orders') or '').strip()
    max_waiting_accounts_raw = (request.form.get('preorder_max_waiting_accounts') or '').strip()

    try:
        min_qty = int(min_raw)
        max_qty = int(max_raw)
        max_per_user = int(per_user_raw)
        max_waiting_orders = int(max_waiting_orders_raw)
        max_waiting_accounts = int(max_waiting_accounts_raw)
        if min_qty < 1 or max_qty < 1 or max_per_user < 1:
            raise ValueError
        if max_waiting_orders < 1 or max_waiting_accounts < 1:
            raise ValueError
        if max_qty < min_qty:
            raise ValueError
    except ValueError:
        flash('Cấu hình đặt trước không hợp lệ: các số phải là số nguyên ≥ 1 và max ≥ min.', 'danger')
        return redirect(url_for('admin.dashboard'))

    Setting.set_value('preorder_enabled', enabled)
    Setting.set_value('preorder_min_qty', str(min_qty))
    Setting.set_value('preorder_max_qty', str(max_qty))
    Setting.set_value('preorder_max_per_user', str(max_per_user))
    Setting.set_value('preorder_limit_orders_enabled', limit_orders_enabled)
    Setting.set_value('preorder_limit_accounts_enabled', limit_accounts_enabled)
    Setting.set_value('preorder_max_waiting_orders', str(max_waiting_orders))
    Setting.set_value('preorder_max_waiting_accounts', str(max_waiting_accounts))

    try:
        db.session.commit()
        flash('Đã cập nhật cấu hình đặt trước.', 'success')
    except Exception:
        db.session.rollback()
        flash('Đã xảy ra lỗi khi lưu cấu hình đặt trước.', 'danger')

    return redirect(url_for('admin.dashboard'))


@admin_bp.route('/settings/deposit-bonus-tiers', methods=['POST'])
@login_required
@admin_required
def update_deposit_bonus_tiers():
    """Cập nhật cấu hình mức khuyến mãi nạp tiền"""
    import json

    raw = (request.form.get('bonus_tiers_json') or '').strip()
    try:
        tiers = json.loads(raw) if raw else []
        if not isinstance(tiers, list):
            raise ValueError
        sanitized = []
        for tier in tiers:
            if not isinstance(tier, dict):
                raise ValueError
            min_f = float(tier['min'])
            pct_f = float(tier['bonus_pct'])
            if not math.isfinite(min_f) or not math.isfinite(pct_f):
                raise ValueError
            min_amount = max(0, int(min_f))
            bonus_pct = max(0, min(100, int(pct_f)))
            sanitized.append({'min': min_amount, 'bonus_pct': bonus_pct})
        sanitized.sort(key=lambda t: t['min'], reverse=True)
    except (ValueError, TypeError, KeyError, OverflowError):
        flash('Dữ liệu khuyến mãi nạp tiền không hợp lệ.', 'danger')
        return redirect(url_for('admin.deposits'))

    Setting.set_value('deposit_bonus_tiers', json.dumps(sanitized))

    try:
        db.session.commit()
        write_audit_log(
            action='settings.deposit_bonus_tiers_update',
            action_label='Cập nhật mức khuyến mãi nạp tiền',
            target_type='setting',
            target_label='deposit_bonus_tiers',
            status='success',
            metadata={'tiers_count': len(sanitized)},
        )
        flash('Đã cập nhật cấu hình khuyến mãi nạp tiền.', 'success')
    except Exception:
        db.session.rollback()
        flash('Đã xảy ra lỗi khi lưu cấu hình khuyến mãi.', 'danger')

    return redirect(url_for('admin.deposits'))


# ==================== USER MANAGEMENT ====================

@admin_bp.route('/users/<int:user_id>')
@login_required
@admin_required
def user_detail(user_id):
    """Xem chi tiết hoạt động của user"""
    from sqlalchemy import func, or_
    from datetime import datetime, timedelta

    user = User.query.get_or_404(user_id)

    # Lấy tất cả đơn hàng
    orders = Order.query.filter_by(user_id=user_id).order_by(Order.created_at.desc()).all()

    # Lấy tất cả giao dịch nạp tiền
    wallet_transactions = WalletTransaction.query.filter_by(
        user_id=user_id
    ).order_by(WalletTransaction.created_at.desc()).all()

    # Thống kê tổng quan
    total_orders = len(orders)
    total_spent = sum(order.total_amount for order in orders)
    total_deposits = sum(tx.amount for tx in wallet_transactions if tx.status == 'completed')
    total_deposit_count = len([tx for tx in wallet_transactions if tx.status == 'completed'])

    # Thống kê chi tiêu theo ngày (30 ngày gần nhất) theo ngày Việt Nam UTC+7.
    order_date_vn = sql_vn_bucket(Order.created_at)
    today_vn = (datetime.now(VN_TZ) if VN_TZ else datetime.utcnow() + timedelta(hours=7)).date()
    thirty_days_start_utc, _ = vn_date_range_to_utc(today_vn - timedelta(days=29), None)
    daily_stats = db.session.query(
        order_date_vn.label('date'),
        func.count(Order.id).label('order_count'),
        func.sum(Order.total_amount).label('total_amount')
    ).filter(
        Order.user_id == user_id,
        Order.created_at >= thirty_days_start_utc
    ).group_by(order_date_vn).order_by(order_date_vn.desc()).all()

    # Thống kê doanh thu toàn hệ thống (30 ngày gần nhất) theo ngày Việt Nam UTC+7.
    system_revenue_stats = db.session.query(
        order_date_vn.label('date'),
        func.count(Order.id).label('order_count'),
        func.sum(Order.total_amount).label('total_amount')
    ).filter(
        Order.created_at >= thirty_days_start_utc
    ).group_by(order_date_vn).order_by(order_date_vn.desc()).all()

    check_cmt_sessions = db.session.query(
        CheckCommentHistory.session_id.label('session_id'),
        func.count(CheckCommentHistory.id).label('total_items'),
        func.min(CheckCommentHistory.checked_at).label('used_at')
    ).filter(
        CheckCommentHistory.user_id == user_id,
        CheckCommentHistory.session_id.isnot(None),
        CheckCommentHistory.session_id != ''
    ).group_by(CheckCommentHistory.session_id).all()

    tool_usage_rows = [
        {
            'tool_name': 'Check CMT',
            'used_at': row.used_at,
            'summary': f"{int(row.total_items or 0)} link",
        }
        for row in check_cmt_sessions
    ]

    comment_console_runs = CommentConsoleRun.query.filter_by(user_id=user_id).all()
    for run in comment_console_runs:
        tool_usage_rows.append({
            'tool_name': 'Bình luận',
            'used_at': run.started_at,
            'summary': f"{run.total_count} lượt • {run.success_count} thành công",
        })

    get_cookie_token_runs = GetCookieTokenRun.query.filter_by(user_id=user_id).all()
    for run in get_cookie_token_runs:
        mode_label = 'nhiều TK' if run.mode == 'bulk' else '1 TK'
        tool_usage_rows.append({
            'tool_name': 'Get Cookie|Token',
            'used_at': run.created_at,
            'summary': f"{mode_label} • {run.success_count}/{run.total_count} thành công",
        })

    tool_usage_rows.sort(key=lambda item: item['used_at'] or datetime.min, reverse=True)
    total_tool_usage = len(tool_usage_rows)

    # Tổng doanh thu hệ thống
    total_system_revenue = db.session.query(func.sum(Order.total_amount)).scalar() or 0
    total_system_orders = Order.query.count()

    # Tỷ lệ đóng góp của user vào doanh thu
    contribution_percentage = (total_spent / total_system_revenue * 100) if total_system_revenue > 0 else 0

    return render_template('admin/user_detail.html',
                           user=user,
                           orders=orders,
                           wallet_transactions=wallet_transactions,
                           total_orders=total_orders,
                           total_spent=total_spent,
                           total_deposits=total_deposits,
                           total_deposit_count=total_deposit_count,
                           daily_stats=daily_stats,
                           system_revenue_stats=system_revenue_stats,
                           total_system_revenue=total_system_revenue,
                           total_system_orders=total_system_orders,
                           contribution_percentage=contribution_percentage,
                           tool_usage_rows=tool_usage_rows,
                           total_tool_usage=total_tool_usage,
                           user_prices={p.product_id: p for p in UserProductPrice.query.filter_by(user_id=user_id).all()},
                           all_products=Product.query.filter_by(is_deleted=False).order_by(Product.name).all())


@admin_bp.route('/users/<int:user_id>/product-price', methods=['POST'])
@login_required
@admin_required
def set_user_product_price(user_id):
    """Set % giảm giá riêng cho user theo từng sản phẩm."""
    user = User.query.get_or_404(user_id)
    product_id = request.form.get('product_id', type=int)
    discount_pct = request.form.get('discount_percent', type=float)

    if product_id is None or discount_pct is None:
        flash('Dữ liệu không hợp lệ.', 'danger')
        return redirect(url_for('admin.user_detail', user_id=user_id))

    discount_pct = max(-100, min(100, discount_pct))

    row = UserProductPrice.query.filter_by(user_id=user_id, product_id=product_id).first()
    if discount_pct == 0:
        if row:
            db.session.delete(row)
            db.session.commit()
        flash('Đã xóa giá riêng (về mặc định).', 'info')
    else:
        if row:
            row.discount_percent = discount_pct
        else:
            db.session.add(UserProductPrice(user_id=user_id, product_id=product_id, discount_percent=discount_pct))
        db.session.commit()
        product = Product.query.get(product_id)
        final = round(product.price * (1 - discount_pct / 100)) if product else '?'
        flash(f'Đã set giá {product.name if product else product_id}: -{discount_pct}% → {int(final):,}đ'.replace(',', '.'), 'success')

    return redirect(url_for('admin.user_detail', user_id=user_id) + '#user-prices')


@admin_bp.route('/users/<int:user_id>/product-price/<int:product_id>/delete', methods=['POST'])
@login_required
@admin_required
def delete_user_product_price(user_id, product_id):
    row = UserProductPrice.query.filter_by(user_id=user_id, product_id=product_id).first()
    if row:
        db.session.delete(row)
        db.session.commit()
    flash('Đã xóa giá riêng.', 'info')
    return redirect(url_for('admin.user_detail', user_id=user_id) + '#user-prices')


@admin_bp.route('/users')
@login_required
@admin_required
def users():
    """Danh sách tất cả user, có hỗ trợ tìm kiếm theo username/email/ID."""
    search_query = (request.args.get('q') or '').strip()
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 25, type=int)
    if per_page not in [25, 50, 100, 200]:
        per_page = 25

    # Thống kê TOÀN HỆ THỐNG (độc lập với pagination và search)
    total_users = User.query.count()
    admin_users = User.query.filter(User.role == 'admin').count()
    active_users = User.query.filter(User.is_active == True).count()
    locked_users = User.query.filter(User.is_active == False).count()

    # Query danh sách user (kèm filter tìm kiếm nếu có)
    query = User.query
    status_filter = (request.args.get('status') or '').strip().lower()
    if status_filter == 'admin':
        query = query.filter(User.role == 'admin')
    elif status_filter == 'active':
        query = query.filter(User.is_active == True)
    elif status_filter == 'locked':
        query = query.filter(User.is_active == False)
    else:
        status_filter = ''

    sort_key = (request.args.get('sort') or 'newest').strip().lower()
    sort_orders = {
        'newest': (User.created_at.desc(),),
        'balance': (User.balance.desc(), User.created_at.desc()),
        'name': (User.username.asc(),),
    }
    if sort_key not in sort_orders:
        sort_key = 'newest'

    if search_query:
        like = f'%{search_query}%'
        conditions = [
            User.username.ilike(like),
            User.email.ilike(like)
        ]
        if search_query.isdigit():
            try:
                conditions.append(User.id == int(search_query))
            except ValueError:
                pass
        query = query.filter(or_(*conditions))

    pagination = query.order_by(*sort_orders[sort_key]).paginate(
        page=page, per_page=per_page, error_out=False
    )
    users_list = pagination.items
    from telegram_bot.models import TelegramLink
    tg_links = {l.user_id: l for l in TelegramLink.query.filter(
        TelegramLink.user_id.in_([u.id for u in users_list])).all()} if users_list else {}

    return render_template(
        'admin/users.html',
        users=users_list,
        tg_links=tg_links,
        pagination=pagination,
        total_users=total_users,
        admin_users=admin_users,
        active_users=active_users,
        locked_users=locked_users,
        search_query=search_query,
        status_filter=status_filter,
        sort_key=sort_key,
        per_page=per_page
    )


@admin_bp.route('/users/add', methods=['GET', 'POST'])
@login_required
@admin_required
def add_user():
    """Thêm user mới"""
    form = UserForm()

    if form.validate_on_submit():
        raw_pw = form.password.data or ''
        if len(raw_pw) < 8 or len(raw_pw) > 128:
            flash('Mật khẩu phải từ 8 đến 128 ký tự.', 'danger')
            return render_template('admin/user_form.html', form=form, action='add')

        # Kiểm tra trùng username/email
        if User.query.filter_by(username=form.username.data).first():
            flash('Tên đăng nhập đã tồn tại.', 'danger')
            return render_template('admin/user_form.html', form=form, action='add')

        if User.query.filter_by(email=form.email.data).first():
            flash('Email đã tồn tại.', 'danger')
            return render_template('admin/user_form.html', form=form, action='add')

        user = User(
            username=form.username.data,
            email=form.email.data,
            role=form.role.data,
            is_active=form.is_active.data,
            comment_token_concurrency_limit=form.comment_token_concurrency_limit.data
        )
        user.set_password(raw_pw)

        try:
            db.session.add(user)
            db.session.commit()
            flash(f'Đã thêm user "{user.username}" thành công!', 'success')
            write_audit_log(
                action='user.create',
                action_label='Tạo người dùng',
                target_type='user',
                target_id=user.id,
                target_label=user.username,
                status='success',
                message=f'Admin tạo user mới: {user.username}',
                metadata={'username': user.username, 'email': user.email, 'role': user.role, 'is_active': user.is_active},
            )
            return redirect(url_for('admin.users'))
        except Exception as e:
            db.session.rollback()
            write_audit_log(
                action='user.create',
                action_label='Tạo người dùng thất bại',
                target_type='user',
                target_label=form.username.data,
                status='failed',
                message=str(e)[:200],
            )
            flash('Đã xảy ra lỗi. Vui lòng thử lại.', 'danger')

    return render_template('admin/user_form.html', form=form, action='add')


@admin_bp.route('/users/edit/<int:user_id>', methods=['GET', 'POST'])
@login_required
@admin_required
def edit_user(user_id):
    """Sửa user"""
    user = User.query.get_or_404(user_id)
    form = UserForm(obj=user)

    if form.validate_on_submit():
        # Snapshot thông tin cũ để log
        old_role = user.role
        old_is_active = user.is_active
        old_balance = user.balance
        old_email = user.email
        old_username = user.username
        old_comment_token_concurrency_limit = user.comment_token_concurrency_limit

        # Kiểm tra trùng username (trừ user hiện tại)
        existing_username = User.query.filter(
            User.username == form.username.data,
            User.id != user_id
        ).first()
        if existing_username:
            flash('Tên đăng nhập đã tồn tại.', 'danger')
            return render_template('admin/user_form.html', form=form, action='edit', user=user)

        # Kiểm tra trùng email (trừ user hiện tại)
        existing_email = User.query.filter(
            User.email == form.email.data,
            User.id != user_id
        ).first()
        if existing_email:
            flash('Email đã tồn tại.', 'danger')
            return render_template('admin/user_form.html', form=form, action='edit', user=user)

        new_role = form.role.data
        new_is_active = bool(form.is_active.data)

        if user.id == current_user.id:
            if new_role != 'admin':
                flash('Bạn không thể tự hạ quyền admin của chính mình.', 'danger')
                return render_template('admin/user_form.html', form=form, action='edit', user=user)
            if not new_is_active:
                flash('Bạn không thể tự khóa tài khoản của chính mình.', 'danger')
                return render_template('admin/user_form.html', form=form, action='edit', user=user)

        if old_role == 'admin' and old_is_active and (new_role != 'admin' or not new_is_active):
            other_active_admins = User.query.filter(
                User.role == 'admin',
                User.is_active.is_(True),
                User.id != user.id,
            ).count()
            if other_active_admins == 0:
                flash('Không thể hạ quyền hoặc khóa admin hoạt động cuối cùng của hệ thống.', 'danger')
                return render_template('admin/user_form.html', form=form, action='edit', user=user)

        if form.password.data and (len(form.password.data) < 8 or len(form.password.data) > 128):
            flash('Mật khẩu phải từ 8 đến 128 ký tự.', 'danger')
            return render_template('admin/user_form.html', form=form, action='edit', user=user)

        user.username = form.username.data
        user.email = form.email.data
        user.role = new_role
        user.is_active = new_is_active
        user.comment_token_concurrency_limit = form.comment_token_concurrency_limit.data

        # Cập nhật số dư nếu admin thực sự sửa ô số dư.
        # Form gửi kèm balance_original (giá trị lúc mở form). Chỉ áp dụng phần
        # chênh lệch (new - original) bằng UPDATE nguyên tử, để không ghi đè
        # tiền nạp / tiền mua hàng phát sinh trong lúc admin đang mở form.
        balance_raw = request.form.get('balance', '').strip()
        balance_original_raw = request.form.get('balance_original', '').strip()
        balance_changed = False
        balance_delta = 0.0
        if balance_raw:
            try:
                new_balance = float(balance_raw)
                original_balance = float(balance_original_raw) if balance_original_raw else float(old_balance or 0)
            except (ValueError, TypeError, OverflowError):
                new_balance = original_balance = None
            if (new_balance is None or not math.isfinite(new_balance) or not math.isfinite(original_balance)
                    or new_balance < 0 or new_balance > 10_000_000_000
                    or original_balance < 0 or original_balance > 10_000_000_000):
                flash('Số dư không hợp lệ (phải là số từ 0 đến 10 tỷ).', 'danger')
                return render_template('admin/user_form.html', form=form, action='edit', user=user)
            if abs(new_balance - original_balance) > 0.0001:
                balance_changed = True
                balance_delta = new_balance - original_balance

        # Chỉ đổi password nếu có nhập mới
        password_changed = bool(form.password.data)
        if form.password.data:
            user.set_password(form.password.data)

        role_changed = (user.role != old_role)
        active_changed = (bool(user.is_active) != bool(old_is_active))
        if password_changed or role_changed or active_changed:
            user.rotate_session()

        try:
            balance_after = None
            if balance_changed:
                balance_after = db.session.execute(
                    db.text(
                        "UPDATE users SET balance = CASE "
                        "WHEN COALESCE(balance, 0) + :delta < 0 THEN 0 "
                        "WHEN COALESCE(balance, 0) + :delta > 10000000000 THEN 10000000000 "
                        "ELSE COALESCE(balance, 0) + :delta END "
                        "WHERE id = :uid RETURNING balance"
                    ),
                    {'delta': balance_delta, 'uid': user.id},
                ).scalar()
            db.session.commit()
            if user.id == current_user.id and password_changed:
                login_user(user, remember=False)
            flash(f'Đã cập nhật user "{user.username}"!', 'success')
            write_audit_log(
                action='user.update',
                action_label='Cập nhật người dùng',
                target_type='user',
                target_id=user.id,
                target_label=user.username,
                status='success',
                message=f'Admin cập nhật user {user.username}',
                metadata={
                    'old_username': old_username,
                    'new_username': user.username,
                    'old_email': old_email,
                    'new_email': user.email,
                    'old_role': old_role,
                    'new_role': user.role,
                    'old_is_active': old_is_active,
                    'new_is_active': user.is_active,
                    'old_comment_token_concurrency_limit': old_comment_token_concurrency_limit,
                    'new_comment_token_concurrency_limit': user.comment_token_concurrency_limit,
                    'password_changed': password_changed,
                    'balance_changed': balance_changed,
                    'balance_before': old_balance,
                    'balance_delta': balance_delta if balance_changed else 0,
                    'balance_after': balance_after if balance_changed else old_balance,
                },
            )
            return redirect(url_for('admin.users'))
        except Exception as e:
            db.session.rollback()
            write_audit_log(
                action='user.update',
                action_label='Cập nhật người dùng thất bại',
                target_type='user',
                target_id=user_id,
                status='failed',
                message=str(e)[:200],
            )
            flash('Đã xảy ra lỗi. Vui lòng thử lại.', 'danger')

    return render_template('admin/user_form.html', form=form, action='edit', user=user)




@admin_bp.route('/users/fix-negative-balance', methods=['POST'])
@login_required
@admin_required
def fix_negative_balance():
    """Đưa các tài khoản có số dư âm (balance < 0) về 0 một cách an toàn và idempotent.

    Không trừ lặp từ (spent - deposited) vì không idempotent và dễ trừ nhầm số dư
    admin cộng tay hoặc khuyến mãi nạp trước đó.
    """
    neg_users = User.query.filter(
        User.role != 'admin',
        User.balance.isnot(None),
        User.balance < 0,
    ).all()

    fixed = []
    try:
        for u in neg_users:
            balance_before = float(u.balance or 0)
            res = db.session.execute(
                db.text("UPDATE users SET balance = 0 WHERE id = :uid AND balance < 0 RETURNING balance"),
                {'uid': u.id},
            ).scalar()
            if res is not None:
                fixed.append({
                    'user_id': u.id,
                    'username': u.username,
                    'balance_before': balance_before,
                    'balance_after': float(res),
                })
        if fixed:
            db.session.commit()
    except Exception:
        db.session.rollback()
        flash('Đã xảy ra lỗi khi sửa số dư âm.', 'danger')
        return redirect(safe_redirect_target(request.referrer, fallback=url_for('admin.users'), same_host=request.host))

    if fixed:
        for item in fixed:
            write_audit_log(
                action='admin.fix_negative_balance',
                action_label='Fix số dư âm về 0',
                target_type='user',
                target_id=item['user_id'],
                target_label=item['username'],
                status='success',
                metadata=item,
            )
        flash(f'Đã đưa số dư âm về 0 cho {len(fixed)} user.', 'success')
    else:
        flash('Không có user nào có số dư âm.', 'info')

    return redirect(safe_redirect_target(request.referrer, fallback=url_for('admin.users'), same_host=request.host))


@admin_bp.route('/users/delete/<int:user_id>', methods=['POST'])
@login_required
@admin_required
def delete_user(user_id):
    """Xóa user"""
    user = User.query.get_or_404(user_id)

    # Không cho xóa chính mình
    if user.id == current_user.id:
        flash('Bạn không thể xóa tài khoản của chính mình.', 'danger')
        write_audit_log(
            action='user.delete',
            action_label='Từ chối xóa chính mình',
            target_type='user',
            target_id=user.id,
            target_label=user.username,
            status='warning',
            message='Admin cố gắng xóa chính mình',
        )
        return redirect(url_for('admin.users'))

    if user.role == 'admin' and user.is_active:
        other_active_admins = User.query.filter(
            User.role == 'admin',
            User.is_active.is_(True),
            User.id != user.id,
        ).count()
        if other_active_admins == 0:
            flash('Không thể xóa admin hoạt động cuối cùng của hệ thống.', 'danger')
            return redirect(url_for('admin.users'))

    snapshot = {'username': user.username, 'email': user.email, 'role': user.role}
    try:
        db.session.delete(user)
        db.session.commit()
        flash(f'Đã xóa user "{snapshot["username"]}".', 'success')
        write_audit_log(
            action='user.delete',
            action_label='Xóa người dùng',
            target_type='user',
            target_id=user_id,
            target_label=snapshot['username'],
            status='success',
            message=f'Admin đã xóa user {snapshot["username"]}',
            metadata=snapshot,
        )
    except Exception as e:
        db.session.rollback()
        write_audit_log(
            action='user.delete',
            action_label='Xóa người dùng thất bại',
            target_type='user',
            target_id=user_id,
            target_label=snapshot['username'],
            status='failed',
            message=str(e)[:200],
        )
        flash('Đã xảy ra lỗi khi xóa user.', 'danger')

    return redirect(url_for('admin.users'))


@admin_bp.route('/users/toggle-status/<int:user_id>', methods=['POST'])
@login_required
@admin_required
def toggle_user_status(user_id):
    """Khóa/mở khóa tài khoản user"""
    user = User.query.get_or_404(user_id)

    # Không cho khóa chính mình
    if user.id == current_user.id:
        flash('Bạn không thể khóa tài khoản của chính mình.', 'danger')
        write_audit_log(
            action='user.toggle_status',
            action_label='Từ chối tự khóa',
            target_type='user',
            target_id=user.id,
            target_label=user.username,
            status='warning',
        )
        return redirect(url_for('admin.users'))

    if user.role == 'admin' and user.is_active:
        other_active_admins = User.query.filter(
            User.role == 'admin',
            User.is_active.is_(True),
            User.id != user.id,
        ).count()
        if other_active_admins == 0:
            flash('Không thể khóa admin hoạt động cuối cùng của hệ thống.', 'danger')
            return redirect(url_for('admin.users'))

    old_status = user.is_active
    user.is_active = not user.is_active
    if not user.is_active:
        user.rotate_session()
    status_text = 'mở khóa' if user.is_active else 'khóa'
    action_code = 'user.enable' if user.is_active else 'user.disable'

    try:
        db.session.commit()
        flash(f'Đã {status_text} tài khoản "{user.username}".', 'success')
        write_audit_log(
            action=action_code,
            action_label=f'{"Mở khóa" if user.is_active else "Khóa"} tài khoản',
            target_type='user',
            target_id=user.id,
            target_label=user.username,
            status='success',
            message=f'Admin đã {status_text} user {user.username}',
            metadata={'old_is_active': old_status, 'new_is_active': user.is_active},
        )
    except Exception as e:
        db.session.rollback()
        write_audit_log(
            action=action_code,
            action_label=f'{"Mở khóa" if user.is_active else "Khóa"} tài khoản thất bại',
            target_type='user',
            target_id=user.id,
            target_label=user.username,
            status='failed',
            message=str(e)[:200],
        )
        flash('Đã xảy ra lỗi.', 'danger')

    return redirect(url_for('admin.users'))


# ==================== CATEGORY MANAGEMENT ====================

@admin_bp.route('/catalog')
@login_required
@admin_required
def catalog():
    """Quản lý danh mục và sản phẩm"""
    from sqlalchemy.orm import joinedload

    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 25, type=int)
    if per_page not in [25, 50, 100, 200]:
        per_page = 25

    categories = Category.catalog_order()
    category_products = Product.query.options(
        joinedload(Product.cat)
    ).filter_by(is_deleted=False).order_by(Product.created_at.desc()).all()
    category_products_map = {}
    for product in category_products:
        category_products_map.setdefault(product.category_id, []).append(product)
    # Chỉ lấy sản phẩm chưa xóa
    products = Product.query.options(
        joinedload(Product.cat)
    ).filter_by(is_deleted=False).order_by(Product.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    # Tất cả sản phẩm (kể cả đã xóa) cho dropdown filter
    all_products = Product.query.order_by(Product.name).all()

    # Load bounded accounts for global manager (with product info) - chỉ account chưa bán và sản phẩm chưa xóa
    acc_page = max(1, request.args.get('acc_page', 1, type=int) or 1)
    acc_per_page = min(200, max(25, request.args.get('acc_per_page', 100, type=int) or 100))
    all_accounts = AccountItem.query.options(
        joinedload(AccountItem.product)
    ).filter(
        AccountItem.is_sold == False,
        AccountItem.is_deleted == False,
        or_(AccountItem.product == None, AccountItem.product.has(is_deleted=False))
    ).order_by(AccountItem.id.desc()).limit(acc_per_page).offset((acc_page - 1) * acc_per_page).all()

    trash_total = AccountItem.query.filter_by(is_deleted=True).count()
    trash_per_page = min(500, max(25, request.args.get('trash_per_page', 100, type=int) or 100))
    trash_pages = max(1, (trash_total + trash_per_page - 1) // trash_per_page)
    trash_page = min(trash_pages, max(1, request.args.get('trash_page', 1, type=int) or 1))
    trash_accounts = AccountItem.query.options(
        joinedload(AccountItem.product)
    ).filter_by(is_deleted=True).order_by(AccountItem.id.desc()).limit(trash_per_page).offset((trash_page - 1) * trash_per_page).all()

    return render_template('admin/catalog.html',
                           categories=categories,
                           category_products_map=category_products_map,
                           products=products,
                           all_products=all_products,
                           all_accounts=all_accounts,
                           trash_accounts=trash_accounts,
                           trash_total=trash_total,
                           trash_page=trash_page,
                           trash_pages=trash_pages,
                           trash_per_page=trash_per_page,
                           per_page=per_page)

@admin_bp.route('/categories')
@login_required
@admin_required
def categories():
    """Redirect to catalog"""
    return redirect(url_for('admin.catalog'))


@admin_bp.route('/categories/add', methods=['GET', 'POST'])
@login_required
@admin_required
def add_category():
    """Thêm danh mục mới"""
    form = CategoryForm()

    if form.validate_on_submit():
        if Category.query.filter_by(name=form.name.data.strip()).first():
            flash('Danh mục đã tồn tại.', 'danger')
            return render_template('admin/category_form.html', form=form, action='add')

        cat = Category(
            name=form.name.data.strip(),
            icon=form.icon.data,
            description=form.description.data
        )
        try:
            db.session.add(cat)
            db.session.commit()
            flash(f'Đã thêm danh mục "{cat.name}"!', 'success')
            write_audit_log(
                action='category.create',
                action_label='Tạo danh mục',
                target_type='category',
                target_id=cat.id,
                target_label=cat.name,
                status='success',
                metadata={'name': cat.name, 'icon': cat.icon},
            )
            return redirect(url_for('admin.catalog'))
        except Exception as e:
            db.session.rollback()
            write_audit_log(
                action='category.create',
                action_label='Tạo danh mục thất bại',
                target_type='category',
                target_label=form.name.data,
                status='failed',
                message=str(e)[:200],
            )
            flash('Đã xảy ra lỗi.', 'danger')

    return render_template('admin/category_form.html', form=form, action='add')


@admin_bp.route('/categories/edit/<int:cat_id>', methods=['GET', 'POST'])
@login_required
@admin_required
def edit_category(cat_id):
    """Sửa danh mục"""
    cat = Category.query.get_or_404(cat_id)
    form = CategoryForm(obj=cat)

    if form.validate_on_submit():
        existing = Category.query.filter(
            Category.name == form.name.data.strip(),
            Category.id != cat_id
        ).first()
        if existing:
            flash('Tên danh mục đã tồn tại.', 'danger')
            return render_template('admin/category_form.html', form=form, action='edit', category=cat)

        cat.name = form.name.data.strip()
        cat.icon = form.icon.data
        cat.description = form.description.data
        try:
            db.session.commit()
            flash(f'Đã cập nhật danh mục "{cat.name}"!', 'success')
            write_audit_log(
                action='category.update',
                action_label='Cập nhật danh mục',
                target_type='category',
                target_id=cat.id,
                target_label=cat.name,
                status='success',
            )
            return redirect(url_for('admin.catalog'))
        except Exception as e:
            db.session.rollback()
            write_audit_log(
                action='category.update',
                action_label='Cập nhật danh mục thất bại',
                target_type='category',
                target_id=cat.id,
                target_label=cat.name,
                status='failed',
                message=str(e)[:200],
            )
            flash('Đã xảy ra lỗi.', 'danger')

    return render_template('admin/category_form.html', form=form, action='edit', category=cat)


@admin_bp.route('/categories/delete/<int:cat_id>', methods=['POST'])
@login_required
@admin_required
def delete_category(cat_id):
    """Xóa danh mục"""
    cat = Category.query.get_or_404(cat_id)

    snapshot = {'name': cat.name}
    if Product.query.filter_by(category_id=cat.id, is_deleted=False).first():
        flash(f'Không thể xóa danh mục "{cat.name}" vì còn sản phẩm bên trong.', 'danger')
        write_audit_log(
            action='category.delete',
            action_label='Từ chối xóa danh mục',
            target_type='category',
            target_id=cat.id,
            target_label=cat.name,
            status='warning',
            message='Danh mục còn sản phẩm',
        )
        return redirect(url_for('admin.catalog'))

    try:
        db.session.delete(cat)
        db.session.commit()
        flash(f'Đã xóa danh mục "{snapshot["name"]}".', 'success')
        write_audit_log(
            action='category.delete',
            action_label='Xóa danh mục',
            target_type='category',
            target_id=cat_id,
            target_label=snapshot['name'],
            status='success',
        )
    except Exception as e:
        db.session.rollback()
        write_audit_log(
            action='category.delete',
            action_label='Xóa danh mục thất bại',
            target_type='category',
            target_id=cat_id,
            target_label=snapshot['name'],
            status='failed',
            message=str(e)[:200],
        )
        flash('Đã xảy ra lỗi.', 'danger')

    return redirect(url_for('admin.catalog'))


@admin_bp.route('/categories/<int:cat_id>/display', methods=['POST'])
@login_required
@admin_required
def update_category_display(cat_id):
    """Ẩn/hiện danh mục hoặc chuyển danh mục đến STT được chọn."""
    cat = Category.query.get_or_404(cat_id)
    action = request.form.get('action')
    if action == 'position':
        categories = Category.catalog_order()
        position = request.form.get('position', type=int)
        if position is None or not 1 <= position <= len(categories):
            flash(f'STT phải từ 1 đến {len(categories)}.', 'danger')
            return redirect(url_for('admin.catalog'))
        ordered_ids = [category.id for category in categories if category.id != cat.id]
        ordered_ids.insert(position - 1, cat.id)
        Setting.set_value('catalog_category_order', json.dumps(ordered_ids))
        metadata = {'position': position}
    elif action == 'visibility':
        visible = request.form.get('is_visible') == '1'
        cat.is_visible = visible
        metadata = {'is_visible': visible}
    else:
        return jsonify({'success': False, 'message': 'Thao tác không hợp lệ.'}), 400

    try:
        db.session.commit()
    except Exception:
        db.session.rollback()
        current_app.logger.exception('Không thể cập nhật hiển thị danh mục %s', cat_id)
        flash('Không thể lưu cài đặt danh mục.', 'danger')
        return redirect(url_for('admin.catalog'))
    write_audit_log(
        action='category.display_update', action_label='Cập nhật hiển thị danh mục',
        target_type='category', target_id=cat.id, target_label=cat.name,
        status='success', metadata=metadata,
    )
    flash(f'Đã cập nhật hiển thị danh mục "{cat.name}".', 'success')
    return redirect(url_for('admin.catalog'))


@admin_bp.route('/categories/<int:cat_id>/toggle-live-check', methods=['POST'])
@login_required
@admin_required
def toggle_category_live_check(cat_id):
    """Bật/tắt check live cho toàn bộ sản phẩm trong danh mục"""
    cat = Category.query.get_or_404(cat_id)
    enabled = bool(request.form.get('check_live_enabled'))

    try:
        cat.check_live_enabled = enabled
        if enabled:
            cat.check_oauth2_enabled = False
        db.session.commit()
        status_text = 'bật' if enabled else 'tắt'
        flash(f'Đã {status_text} check live cho danh mục "{cat.name}".', 'success')
        write_audit_log(
            action='category.live_check_toggle',
            action_label='Bật tắt check live danh mục',
            target_type='category',
            target_id=cat.id,
            target_label=cat.name,
            status='success',
            metadata={'category_id': cat.id, 'category_name': cat.name, 'check_live_enabled': enabled},
        )
    except Exception as e:
        db.session.rollback()
        write_audit_log(
            action='category.live_check_toggle',
            action_label='Bật tắt check live danh mục thất bại',
            target_type='category',
            target_id=cat.id,
            target_label=cat.name,
            status='failed',
            message=str(e)[:200],
        )
        flash('Đã xảy ra lỗi khi cập nhật check live cho danh mục.', 'danger')

    return redirect(url_for('admin.catalog'))


@admin_bp.route('/categories/<int:cat_id>/toggle-oauth2-check', methods=['POST'])
@login_required
@admin_required
def toggle_category_oauth2_check(cat_id):
    """Bật/tắt check OAuth2 Hotmail/Outlook trước khi bán cho danh mục"""
    cat = Category.query.get_or_404(cat_id)
    enabled = bool(request.form.get('check_oauth2_enabled'))

    try:
        cat.check_oauth2_enabled = enabled
        if enabled:
            cat.check_live_enabled = False
        db.session.commit()
        status_text = 'bật' if enabled else 'tắt'
        flash(f'Đã {status_text} check OAuth2 cho danh mục "{cat.name}".', 'success')
        write_audit_log(
            action='category.oauth2_check_toggle',
            action_label='Bật tắt check OAuth2 danh mục',
            target_type='category',
            target_id=cat.id,
            target_label=cat.name,
            status='success',
            metadata={'category_id': cat.id, 'category_name': cat.name, 'check_oauth2_enabled': enabled},
        )
    except Exception as e:
        db.session.rollback()
        write_audit_log(
            action='category.oauth2_check_toggle',
            action_label='Bật tắt check OAuth2 danh mục thất bại',
            target_type='category',
            target_id=cat.id,
            target_label=cat.name,
            status='failed',
            message=str(e)[:200],
        )
        flash('Đã xảy ra lỗi khi cập nhật check OAuth2 cho danh mục.', 'danger')

    return redirect(url_for('admin.catalog'))


@admin_bp.route('/categories/<int:cat_id>/toggle-oauth2-daily-check', methods=['POST'])
@login_required
@admin_required
def toggle_category_oauth2_daily_check(cat_id):
    """Schedule the nightly inventory scan independently from per-order OAuth checks."""
    from services.email_inventory_checks import next_vietnam_midnight
    cat = Category.query.get_or_404(cat_id)
    enabled = request.form.get('check_oauth2_daily_enabled') == '1'
    if enabled and (not cat.check_oauth2_daily_enabled or cat.check_oauth2_daily_next_at is None):
        cat.check_oauth2_daily_next_at = next_vietnam_midnight()
    elif not enabled:
        cat.check_oauth2_daily_next_at = None
    cat.check_oauth2_daily_enabled = enabled
    try:
        db.session.commit()
    except Exception:
        db.session.rollback()
        flash('Không thể lưu lịch kiểm tra OAuth2 hằng ngày.', 'danger')
        return redirect(url_for('admin.catalog'))
    write_audit_log(action='category.oauth2_daily_check_toggle',
        action_label='Bật tắt kiểm tra OAuth2 hằng ngày', target_type='category',
        target_id=cat.id, target_label=cat.name, status='success',
        metadata={'enabled': enabled, 'schedule': '00:00 Asia/Ho_Chi_Minh (UTC+7)'})
    flash(f'Đã {"bật" if enabled else "tắt"} kiểm tra OAuth2 lúc 00:00 hằng ngày (giờ Việt Nam) cho "{cat.name}".', 'success')
    return redirect(url_for('admin.catalog'))


@admin_bp.route('/categories/<int:cat_id>/toggle-private-user', methods=['POST'])
@login_required
@admin_required
def toggle_category_private_user(cat_id):
    """Bật/tắt bán riêng user cho toàn bộ sản phẩm trong danh mục"""
    cat = Category.query.get_or_404(cat_id)
    enabled = bool(request.form.get('private_user_enabled'))

    try:
        cat.private_user_enabled = enabled
        for product in cat.products:
            product.sync_stock()
        db.session.commit()
        status_text = 'bật' if enabled else 'tắt'
        flash(f'Đã {status_text} bán riêng user cho danh mục "{cat.name}".', 'success')
        write_audit_log(
            action='category.private_user_toggle',
            action_label='Bật tắt bán riêng user danh mục',
            target_type='category',
            target_id=cat.id,
            target_label=cat.name,
            status='success',
            metadata={'category_id': cat.id, 'category_name': cat.name, 'private_user_enabled': enabled},
        )
    except Exception as e:
        db.session.rollback()
        write_audit_log(
            action='category.private_user_toggle',
            action_label='Bật tắt bán riêng user danh mục thất bại',
            target_type='category',
            target_id=cat.id,
            target_label=cat.name,
            status='failed',
            message=str(e)[:200],
        )
        flash('Đã xảy ra lỗi khi cập nhật bán riêng user cho danh mục.', 'danger')

    return redirect(url_for('admin.catalog'))


# ==================== PRODUCT MANAGEMENT ====================

@admin_bp.route('/products')
@login_required
@admin_required
def products():
    """Redirect to catalog"""
    return redirect(url_for('admin.catalog', _anchor='products'))


def _extract_account_uid(account_data):
    raw = str(account_data or '').strip()
    if not raw:
        return ''
    # Chuẩn hoá để so trùng: bỏ khoảng trắng, không phân biệt hoa/thường
    return raw.split('|', 1)[0].strip().lower()


def _account_uid_sql_expression():
    dialect = db.session.get_bind().dialect.name
    if dialect == 'postgresql':
        return func.lower(func.btrim(func.split_part(AccountItem.account_data, '|', 1)))
    return func.lower(func.trim(func.substr(AccountItem.account_data, 1, func.coalesce(func.nullif(func.instr(AccountItem.account_data, '|'), 0), func.length(AccountItem.account_data) + 1) - 1)))


def _chunks(values, size):
    values = list(values)
    for offset in range(0, len(values), size):
        yield values[offset:offset + size]

def _filter_new_accounts_by_uid(accounts_text, current_product_id=None):
    input_lines = [line.strip() for line in (accounts_text or '').splitlines() if line.strip()]
    if not input_lines:
        return [], [], []

    # Match incoming identities in SQL without transferring unrelated credentials.
    input_uids = {_extract_account_uid(line) for line in input_lines}
    uid_expr = _account_uid_sql_expression()
    existing_rows = []
    for uid_batch in _chunks(input_uids, 500):
        existing_rows.extend(db.session.query(
            AccountItem.id, AccountItem.account_data, AccountItem.product_id,
            AccountItem.has_delivery_evidence(), AccountItem.is_deleted,
        ).filter(uid_expr.in_(uid_batch)).order_by(AccountItem.id).all())
    existing_map = {}
    for aid, account_data, pid, delivered, is_deleted in existing_rows:
        uid = _extract_account_uid(account_data)
        if not uid or uid not in input_uids:
            continue
        previous = existing_map.get(uid)
        # Ưu tiên bản ghi đã giao; nếu chưa giao, ưu tiên sản phẩm hiện tại.
        rank = (bool(delivered), pid == current_product_id)
        if previous is None or rank > (previous[2], previous[1] == current_product_id):
            existing_map[uid] = (aid, pid, bool(delivered), is_deleted)

    delivered_pids = {pid for _, pid, delivered, _ in existing_map.values() if delivered}
    product_names = dict(db.session.query(Product.id, Product.name).filter(
        Product.id.in_(delivered_pids),
    ).all()) if delivered_pids else {}

    accepted_lines = []
    duplicate_infos = []
    restore_items = []
    seen_input_uids = set()

    for line in input_lines:
        uid = _extract_account_uid(line)
        if not uid:
            continue
        orig = line.split('|', 1)[0].strip()
        if uid in seen_input_uids:
            duplicate_infos.append({'uid': orig, 'where': 'trùng trong danh sách vừa nhập'})
            continue
        seen_input_uids.add(uid)
        holder = existing_map.get(uid)
        if holder is None:
            accepted_lines.append(line)
            continue
        aid, pid, delivered, is_deleted = holder
        if delivered:
            pname = product_names.get(pid, f'#{pid}')
            if is_deleted:
                where = f"đã bán/giao ở sản phẩm '{pname}' (trong thùng rác)"
            elif pid == current_product_id:
                where = 'đã bán/giao trong sản phẩm này'
            else:
                where = f"đã bán/giao ở sản phẩm '{pname}'"
            duplicate_infos.append({'uid': orig, 'where': where})
            continue
        restore_items.append({'id': aid, 'uid': orig, 'line': line, 'from_pid': pid})

    return accepted_lines, duplicate_infos, restore_items


def _format_duplicate_flash(duplicate_infos):
    shown = [f"{d['uid']} ({d['where']})" for d in duplicate_infos[:10]]
    suffix = '...' if len(duplicate_infos) > 10 else ''
    return f"Đã bỏ qua {len(duplicate_infos)} dòng trùng hoặc không còn khả dụng: {'; '.join(shown)}{suffix}"


def _import_product_accounts(product, accounts_text, cost_price):
    accepted_lines, duplicate_infos, reuse_items = _filter_new_accounts_by_uid(
        accounts_text, current_product_id=product.id,
    )
    accounts = [AccountItem(product_id=product.id, account_data=line, cost_price=cost_price)
                for line in accepted_lines]
    db.session.add_all(accounts)
    moved_pids = set()
    moved = 0
    reused = 0
    added_to_product = len(accepted_lines)
    from_trash = []
    if reuse_items:
        by_id = {}
        for id_batch in _chunks((item['id'] for item in reuse_items), 500):
            reusable = AccountItem.query.filter(
                AccountItem.id.in_(id_batch),
                AccountItem.is_sold.is_(False),
                ~AccountItem.has_delivery_evidence(),
            ).with_for_update().all()
            by_id.update({acc.id: acc for acc in reusable})
        for item in reuse_items:
            acc = by_id.get(item['id'])
            if acc is None:
                duplicate_infos.append({'uid': item['uid'], 'where': 'bản ghi không còn khả dụng'})
                continue
            was_outside = (acc.product_id != product.id) or bool(acc.is_deleted)
            if acc.product_id != product.id:
                moved_pids.add(acc.product_id)
                acc.product = product
                moved += 1
            if acc.is_deleted:
                from_trash.append(acc)
                _restore_account(acc)
            acc.live_status = 'pending'
            acc.live_checked_at = None
            acc.account_data = item['line']
            acc.cost_price = cost_price
            accounts.append(acc)
            reused += 1
            if was_outside:
                added_to_product += 1

    db.session.flush()
    restored = sum(not acc.is_deleted for acc in from_trash)
    _sync_products_stock(moved_pids)

    submitted = sum(bool(line.strip()) for line in accounts_text.splitlines())
    return {
        'submitted': submitted,
        'inserted': len(accepted_lines),
        'reused': reused,
        'added': added_to_product,
        'skipped': submitted - len(accounts),
        'missing_uid': submitted - len(accounts) - len(duplicate_infos),
        'restored': restored,
        'moved': moved,
    }, duplicate_infos


def _flash_account_import(stats, duplicate_infos):
    if not stats['submitted']:
        return
    message = (
        'Đã nhập {submitted} dòng: tạo mới {inserted}, dùng lại {reused}, bỏ qua {skipped}. '
    ).format(**stats)
    message += (
        'khôi phục: {restored}; chuyển sản phẩm: {moved}.'
    ).format(**stats)
    flash(message, 'info')
    if stats['missing_uid']:
        flash(f"Bỏ qua {stats['missing_uid']} dòng thiếu email/UID.", 'warning')
    if duplicate_infos:
        flash(_format_duplicate_flash(duplicate_infos), 'warning')


def _vip_tool_choices(include_key=None):
    """Các lựa chọn cho dropdown 'bán quyền VIP tool' ở form sản phẩm."""
    from routes.tools import TOOL_CATALOG, get_vip_managed_tool_keys
    from models import VIP_TOOL_ALL_KEY
    vip_keys = set(get_vip_managed_tool_keys())
    if include_key:
        vip_keys.add(include_key)
    choices = [(t['key'], t['title']) for t in TOOL_CATALOG if t['key'] in vip_keys]
    choices.append((VIP_TOOL_ALL_KEY, 'Tất cả tools'))
    return choices


def _parse_vip_tool_fields():
    """Đọc vip_tool_key / vip_duration_days từ form admin (giống cost_price).

    Trả về (None, None) cho sản phẩm thường; key không hợp lệ cũng coi là thường.
    """
    from routes.tools import TOOL_CATALOG
    from models import VIP_TOOL_ALL_KEY, VIP_TOOL_DEFAULT_DAYS
    tool_key = (request.form.get('vip_tool_key') or '').strip()
    valid_keys = {t['key'] for t in TOOL_CATALOG} | {VIP_TOOL_ALL_KEY}
    if tool_key not in valid_keys:
        return None, None

    try:
        days = int(request.form.get('vip_duration_days') or VIP_TOOL_DEFAULT_DAYS)
    except (TypeError, ValueError):
        days = VIP_TOOL_DEFAULT_DAYS
    if days < 1 or days > 3650:
        days = VIP_TOOL_DEFAULT_DAYS
    return tool_key, days


def _apply_vip_stock_fields(product):
    """Lưu chế độ kho của sản phẩm tool: Vô hạn hoặc giới hạn tổng số lượng.

    Gọi sau khi product đã có id (flush). Ô giới hạn để trống / không hợp lệ
    khi tắt Vô hạn thì giữ Vô hạn để không vô tình ngừng bán.
    """
    if not product.is_vip_tool_product:
        return
    limit = None
    if not request.form.get('vip_stock_unlimited'):
        raw = (request.form.get('vip_stock_limit') or '').strip()
        if raw.isdigit():
            limit = min(int(raw), 1_000_000)
    product.set_vip_stock_limit(limit)
    product.sync_stock()


_IMPORT_BATCH_NOTIFY_LOCK = threading.Lock()
_IMPORT_BATCH_NOTIFY_PENDING = {}
_IMPORT_BATCH_NOTIFY_MAX_SESSIONS = 256
_IMPORT_BATCH_NOTIFY_TTL_SECONDS = 900.0


def _notify_product_added_telegram(product, import_stats=None, admin_only=False):
    """Gửi thông báo nền 'Vừa thêm x sản phẩm y' sang Telegram (lỗi Telegram không ảnh hưởng lưu)."""
    added_count = int((import_stats or {}).get('added') or 0)
    if added_count <= 0:
        return
    try:
        from telegram_bot.services import notify_product_restocked
        if admin_only:
            notify_product_restocked(product, added_count, admin_only=True)
        else:
            notify_product_restocked(product, added_count)
    except Exception as exc:
        current_app.logger.warning('Không gửi được thông báo Telegram khi thêm sản phẩm #%s: %s', product.id, exc)


def _prune_stale_batch_notify_sessions_locked(now_mono):
    stale_keys = [
        key for key, item in _IMPORT_BATCH_NOTIFY_PENDING.items()
        if (now_mono - float(item.get('updated_at') or 0.0)) > _IMPORT_BATCH_NOTIFY_TTL_SECONDS
    ]
    for key in stale_keys:
        item = _IMPORT_BATCH_NOTIFY_PENDING.pop(key, None)
        if item and item.get('timer'):
            item['timer'].cancel()
    while len(_IMPORT_BATCH_NOTIFY_PENDING) > _IMPORT_BATCH_NOTIFY_MAX_SESSIONS:
        oldest_key = min(
            _IMPORT_BATCH_NOTIFY_PENDING,
            key=lambda k: float(_IMPORT_BATCH_NOTIFY_PENDING[k].get('updated_at') or 0.0),
        )
        item = _IMPORT_BATCH_NOTIFY_PENDING.pop(oldest_key, None)
        if item and item.get('timer'):
            item['timer'].cancel()


def _flush_batch_notify_session(app_obj, key):
    """Fallback khi trình duyệt ngắt kết nối giữa chừng: gom các nhóm đã commit và báo 1 lần."""
    with _IMPORT_BATCH_NOTIFY_LOCK:
        entry = _IMPORT_BATCH_NOTIFY_PENDING.pop(key, None)
    if not entry:
        return
    total_added = int(entry.get('added') or 0)
    if total_added <= 0:
        return
    with app_obj.app_context():
        product = db.session.get(Product, key[0])
        if product is not None:
            _notify_product_added_telegram(
                product, import_stats={'added': total_added},
                admin_only=bool(entry.get('admin_only')),
            )


def _record_batch_import_notification(product, added_count, batch_session_id=None, is_final=True, admin_only=False, skip_notify=False):
    """Gom tổng số lượng thêm thành công theo phiên nhập lô, chỉ báo Telegram 1 lần khi hoàn tất."""
    added = max(0, int(added_count or 0))
    sid = str(batch_session_id or '').strip()[:64]
    if not sid:
        if skip_notify:
            return added, False
        if added > 0:
            _notify_product_added_telegram(product, import_stats={'added': added}, admin_only=bool(admin_only))
        return added, added > 0

    key = (int(product.id), sid)
    fallback_sec = float(current_app.config.get('IMPORT_BATCH_NOTIFY_FALLBACK_SECONDS', 30.0) or 0.0)
    app_obj = current_app._get_current_object()

    with _IMPORT_BATCH_NOTIFY_LOCK:
        now_mono = _time.monotonic()
        _prune_stale_batch_notify_sessions_locked(now_mono)
        entry = _IMPORT_BATCH_NOTIFY_PENDING.get(key)
        if entry and entry.get('timer'):
            entry['timer'].cancel()
        prev_added = int(entry.get('added') or 0) if entry else 0
        eff_admin_only = bool(admin_only) or bool(entry.get('admin_only') if entry else False)
        eff_skip_notify = bool(skip_notify) or bool(entry.get('skip_notify') if entry else False)
        total_added = prev_added + added
        if is_final:
            _IMPORT_BATCH_NOTIFY_PENDING.pop(key, None)
        else:
            timer = None
            if not eff_skip_notify and total_added > 0 and fallback_sec > 0:
                timer = threading.Timer(fallback_sec, _flush_batch_notify_session, args=(app_obj, key))
                timer.daemon = True
                timer.start()
            _IMPORT_BATCH_NOTIFY_PENDING[key] = {
                'added': total_added,
                'admin_only': eff_admin_only,
                'skip_notify': eff_skip_notify,
                'timer': timer,
                'updated_at': now_mono,
            }
            return total_added, False

    if eff_skip_notify:
        return total_added, False
    if total_added > 0:
        _notify_product_added_telegram(product, import_stats={'added': total_added}, admin_only=eff_admin_only)
    return total_added, total_added > 0


@admin_bp.route('/products/add', methods=['GET', 'POST'])
@login_required
@admin_required
def add_product():
    """Thêm sản phẩm mới"""
    form = ProductForm()
    form.category_id.choices = [(c.id, c.name) for c in Category.query.order_by(Category.name).all()]

    if form.validate_on_submit():
        cat = Category.query.get(form.category_id.data)

        # Xử lý chi phí (cost_price)
        cost_raw = request.form.get('cost_price', '0').strip()
        try:
            cost_val = float(cost_raw.replace(',', '.'))
            if cost_val < 0:
                cost_val = 0
        except (ValueError, TypeError):
            cost_val = 0

        vip_tool_key, vip_duration_days = _parse_vip_tool_fields()

        product = Product(
            name=form.name.data,
            description=form.description.data,
            price=form.price.data,
            cost_price=cost_val,
            stock=0,
            category_id=form.category_id.data,
            category=cat.name if cat else None,
            image=form.image.data,
            vip_tool_key=vip_tool_key,
            vip_duration_days=vip_duration_days,
            contact_admin=bool(request.form.get('contact_admin')),
        )

        try:
            form.apply_sale(product)
            db.session.add(product)
            db.session.flush()
            _apply_vip_stock_fields(product)

            import_stats, duplicate_infos = _import_product_accounts(
                product, request.form.get('accounts_text', ''), cost_val,
            )
            product.sync_stock()
            db.session.commit()
            flash(f'Đã thêm sản phẩm "{product.name}"!', 'success')
            _flash_account_import(import_stats, duplicate_infos)
            write_audit_log(
                action='product.create',
                action_label='Tạo sản phẩm',
                target_type='product',
                target_id=product.id,
                target_label=product.name,
                status='success',
                metadata={
                    'product_id': product.id,
                    'product_name': product.name,
                    'price': product.price,
                    'cost_price': product.cost_price,
                    'category_id': product.category_id,
                    **import_stats,
                },
            )
            if request.form.get('skip_telegram_notify') != '1':
                _notify_product_added_telegram(
                    product, import_stats=import_stats,
                    admin_only=request.form.get('notify_telegram_admin_only') == '1',
                )
            return redirect(url_for('admin.catalog', _anchor='products'))
        except Exception:
            db.session.rollback()
            write_audit_log(
                action='product.create',
                action_label='Tạo sản phẩm thất bại',
                target_type='product',
                target_label=form.name.data,
                status='failed',
                message='Không lưu được sản phẩm hoặc lô nhập.',
            )
            flash('Đã xảy ra lỗi. Vui lòng thử lại.', 'danger')

    return render_template('admin/product_form.html', form=form, action='add', categories=Category.query.order_by(Category.name).all(), vip_tool_choices=_vip_tool_choices())


@admin_bp.route('/products/edit/<int:product_id>', methods=['GET', 'POST'])
@login_required
@admin_required
def edit_product(product_id):
    """Sửa sản phẩm"""
    product = Product.query.get_or_404(product_id)
    form = ProductForm(obj=product)
    form.category_id.choices = [(c.id, c.name) for c in Category.query.order_by(Category.name).all()]

    if form.validate_on_submit():
        cat = Category.query.get(form.category_id.data)
        # Snapshot cũ
        old_name = product.name
        old_price = product.price
        old_cost = product.cost_price
        old_category_id = product.category_id

        product.name = form.name.data
        product.description = form.description.data
        product.price = form.price.data
        form.apply_sale(product)

        # Xử lý chi phí (cost_price)
        cost_raw = request.form.get('cost_price', '0').strip()
        try:
            cost_val = float(cost_raw.replace(',', '.'))
            if cost_val < 0:
                flash('Chi phí không được âm. Đã đặt về 0.', 'warning')
                cost_val = 0
        except (ValueError, TypeError):
            cost_val = 0
        product.cost_price = cost_val

        product.category_id = form.category_id.data
        product.category = cat.name if cat else None
        product.image = form.image.data
        product.vip_tool_key, product.vip_duration_days = _parse_vip_tool_fields()
        product.contact_admin = bool(request.form.get('contact_admin'))
        _apply_vip_stock_fields(product)

        try:
            import_stats, duplicate_infos = _import_product_accounts(
                product, request.form.get('accounts_text', ''), cost_val,
            )
            product.sync_stock()
            # Hàng vừa về -> tự giao dần cho các đơn đặt trước còn chờ (FIFO).
            preorder_delivered = 0
            db.session.commit()
            flash(f'Đã cập nhật sản phẩm "{product.name}"!', 'success')
            _flash_account_import(import_stats, duplicate_infos)
            if preorder_delivered:
                flash(f'Đã tự giao {preorder_delivered} tài khoản cho đơn đặt trước.', 'info')

            price_changed = old_price != product.price
            cost_changed = old_cost != product.cost_price
            # Gom metadata an toàn (KHÔNG log accounts_text)
            meta = {
                'old_name': old_name,
                'new_name': product.name,
                'old_price': old_price,
                'new_price': product.price,
                'old_cost': old_cost,
                'new_cost': product.cost_price,
                'price_changed': price_changed,
                'cost_changed': cost_changed,
                'old_category_id': old_category_id,
                'new_category_id': product.category_id,
                'preorder_delivered': preorder_delivered,
                **import_stats,
            }
            if price_changed and not cost_changed:
                write_audit_log(
                    action='product.price_update',
                    action_label='Cập nhật giá sản phẩm',
                    target_type='product',
                    target_id=product.id,
                    target_label=product.name,
                    status='success',
                    metadata={'old_price': old_price, 'new_price': product.price},
                )
            if cost_changed and not price_changed:
                write_audit_log(
                    action='product.cost_update',
                    action_label='Cập nhật chi phí sản phẩm',
                    target_type='product',
                    target_id=product.id,
                    target_label=product.name,
                    status='success',
                    metadata={'old_cost': old_cost, 'new_cost': product.cost_price},
                )
            write_audit_log(
                action='product.update',
                action_label='Cập nhật sản phẩm',
                target_type='product',
                target_id=product.id,
                target_label=product.name,
                status='success',
                metadata=meta,
            )
            if import_stats['submitted']:
                write_audit_log(
                    action='account.create',
                    action_label='Nhập tài khoản vào sản phẩm',
                    target_type='account',
                    target_id=product.id,
                    target_label=product.name,
                    status='success',
                    metadata={'product_id': product.id, **import_stats},
                )
            if request.form.get('skip_telegram_notify') != '1':
                _notify_product_added_telegram(
                    product, import_stats=import_stats,
                    admin_only=request.form.get('notify_telegram_admin_only') == '1',
                )
            if request.accept_mimetypes.best == 'application/json':
                return jsonify(success=True, redirect=url_for('admin.catalog', _anchor='products'))
            return redirect(url_for('admin.catalog', _anchor='products'))
        except Exception:
            db.session.rollback()
            write_audit_log(
                action='product.update',
                action_label='Cập nhật sản phẩm thất bại',
                target_type='product',
                target_id=product.id,
                target_label=product.name,
                status='failed',
                message='Không lưu được sản phẩm hoặc lô nhập.',
            )
            flash('Đã xảy ra lỗi. Vui lòng thử lại.', 'danger')

    if request.method == 'POST' and request.accept_mimetypes.best == 'application/json':
        return jsonify(success=False, message='Không lưu được sản phẩm. Kiểm tra các trường bắt buộc.', errors=form.errors), 400

    # Trang cập nhật sản phẩm chỉ hiển thị account đang hoạt động.
    accounts_query = AccountItem.query.filter(
        AccountItem.product_id == product.id,
        AccountItem.is_sold == False,
        AccountItem.is_deleted == False,
    ).order_by(AccountItem.created_at.desc(), AccountItem.id.desc())
    account_pagination = None
    if product.is_outlook_hotmail_inventory:
        page = max(1, request.args.get('accounts_page', 1, type=int) or 1)
        per_page = request.args.get('accounts_per_page', 50, type=int)
        per_page = per_page if per_page in (50, 100, 200) else 50
        account_pagination = accounts_query.paginate(page=page, per_page=per_page, error_out=False)
        if page > max(1, account_pagination.pages):
            account_pagination = accounts_query.paginate(
                page=max(1, account_pagination.pages), per_page=per_page, error_out=False)
        accounts = account_pagination.items
    else:
        accounts = accounts_query.all()
    move_products = Product.query.filter(
        Product.id != product.id,
        Product.is_deleted.is_(False),
        db.or_(Product.vip_tool_key.is_(None), Product.vip_tool_key == ''),
    ).order_by(Product.name).all()
    return render_template('admin/product_form.html', form=form, action='edit', product=product, accounts=accounts,
        account_pagination=account_pagination, move_products=move_products,
        categories=Category.query.order_by(Category.name).all(), vip_tool_choices=_vip_tool_choices(include_key=product.vip_tool_key))


@admin_bp.route('/products/<int:product_id>/accounts/import-batch', methods=['POST'])
@login_required
@admin_required
def import_product_account_batch(product_id):
    """Small, duplicate-safe inventory chunks for slow browser uploads."""
    product = Product.query.get_or_404(product_id)
    if product.is_deleted or product.is_vip_tool_product:
        return jsonify(success=False, message='Sản phẩm không nhận tài khoản kho.'), 400
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(success=False, message='Danh sách tài khoản không hợp lệ.'), 400
    batch_session_id = data.get('batch_session_id')
    if batch_session_id is not None and not isinstance(batch_session_id, str):
        batch_session_id = str(batch_session_id)
    admin_only = bool(data.get('admin_only'))
    skip_notify = bool(data.get('skip_notify'))
    finalize_only = bool(data.get('finalize_only'))
    if finalize_only:
        if not (batch_session_id or '').strip():
            return jsonify(success=False, message='Thiếu mã phiên nhập kho.'), 400
        total_added, notified = _record_batch_import_notification(
            product, 0, batch_session_id=batch_session_id, is_final=True,
            admin_only=admin_only, skip_notify=skip_notify,
        )
        return jsonify(
            success=True,
            stats={'submitted': 0, 'added': 0, 'inserted': 0, 'reused': 0, 'skipped': 0},
            stock=product.stock,
            session_added=total_added,
            notified=notified,
        )

    raw = data.get('accounts_text')
    if not isinstance(raw, str) or not raw.strip():
        return jsonify(success=False, message='Danh sách tài khoản không hợp lệ.'), 400
    if len(raw.encode('utf-8')) > 512 * 1024 or sum(bool(line.strip()) for line in raw.splitlines()) > 1000:
        return jsonify(success=False, message='Mỗi nhóm tối đa 1.000 dòng và 512 KB.'), 413
    try:
        stats, duplicates = _import_product_accounts(product, raw, product.cost_price or 0)
        product.sync_stock()
        db.session.commit()
    except Exception:
        db.session.rollback()
        return jsonify(success=False, message='Không lưu được nhóm tài khoản này.'), 500
    write_audit_log(action='account.create', action_label='Nhập tài khoản theo nhóm',
        target_type='account', target_id=product.id, target_label=product.name,
        status='success', metadata={'product_id': product.id, **stats})
    is_final = bool(data.get('is_final', True))
    total_added, notified = _record_batch_import_notification(
        product, stats.get('added', 0), batch_session_id=batch_session_id,
        is_final=is_final, admin_only=admin_only, skip_notify=skip_notify,
    )
    return jsonify(success=True, stats=stats, stock=product.stock, session_added=total_added, notified=notified)


@admin_bp.route('/products/<int:product_id>/accounts/ids')
@login_required
@admin_required
def product_inventory_ids(product_id):
    """Bounded IDs for whole-inventory checks without downloading account credentials."""
    Product.query.get_or_404(product_id)
    after_id = max(0, request.args.get('after_id', 0, type=int) or 0)
    query = AccountItem.query.filter(AccountItem.product_id == product_id,
        AccountItem.is_sold.is_(False), AccountItem.is_deleted.is_(False), AccountItem.id > after_id)
    status = request.args.get('status', 'all')
    if status in ('live', 'die', 'unknown', 'pending'):
        query = query.filter(AccountItem.live_status == status)
    elif status != 'all':
        return jsonify(error='Trạng thái không hợp lệ.'), 400
    ids = [aid for aid, in query.with_entities(AccountItem.id).order_by(AccountItem.id).limit(5000).all()]
    response = jsonify(ids=ids, next_cursor=ids[-1] if len(ids) == 5000 else None)
    response.headers['Cache-Control'] = 'no-store'
    return response


@admin_bp.route('/products/delete/<int:product_id>', methods=['POST'])
@login_required
@admin_required
def delete_product(product_id):
    """Chuyển sản phẩm vào thùng rác (soft delete)"""
    product = Product.query.get(product_id)
    if not product:
        flash('Sản phẩm không tồn tại.', 'danger')
        return redirect(url_for('admin.catalog', _anchor='products'))

    if product.is_deleted:
        flash('Sản phẩm này đã ở trong thùng rác.', 'warning')
        return redirect(url_for('admin.catalog', _anchor='products'))

    try:
        # Soft delete - không xóa FK trong order_items để giữ lịch sử
        product.is_deleted = True
        product.deleted_at = datetime.utcnow()
        db.session.commit()
        flash(f'Đã chuyển sản phẩm "{product.name}" vào thùng rác.', 'success')
        write_audit_log(
            action='product.delete',
            action_label='Chuyển sản phẩm vào thùng rác',
            target_type='product',
            target_id=product.id,
            target_label=product.name,
            status='success',
            metadata={'product_id': product.id, 'product_name': product.name},
        )
    except Exception as e:
        db.session.rollback()
        write_audit_log(
            action='product.delete',
            action_label='Xóa sản phẩm thất bại',
            target_type='product',
            target_id=product.id,
            target_label=product.name,
            status='failed',
            message=str(e)[:200],
        )
        flash('Đã xảy ra lỗi khi xóa sản phẩm.', 'danger')

    return redirect(url_for('admin.catalog', _anchor='products'))


@admin_bp.route('/products/<int:product_id>/toggle-live-check', methods=['POST'])
@login_required
@admin_required
def toggle_product_live_check(product_id):
    """Bật/tắt check live khi bán cho sản phẩm"""
    product = Product.query.get(product_id)
    if not product:
        flash('Sản phẩm không tồn tại.', 'danger')
        return redirect(url_for('admin.catalog', _anchor='products'))

    if product.category_check_live_enabled or product.category_check_oauth2_enabled:
        flash('Danh mục của sản phẩm đang bật kiểm tra tự động nên không thao tác riêng trong sản phẩm.', 'warning')
        return redirect(url_for('admin.catalog', _anchor='products'))

    enabled = bool(request.form.get('check_live_when_selling'))

    try:
        product.check_live_when_selling = enabled
        db.session.commit()
        status_text = 'bật' if enabled else 'tắt'
        flash(f'Đã {status_text} check live khi bán cho "{product.name}".', 'success')
        write_audit_log(
            action='product.live_check_toggle',
            action_label='Bật tắt check live khi bán',
            target_type='product',
            target_id=product.id,
            target_label=product.name,
            status='success',
            metadata={
                'product_id': product.id,
                'product_name': product.name,
                'check_live_when_selling': enabled,
            },
        )
    except Exception as e:
        db.session.rollback()
        write_audit_log(
            action='product.live_check_toggle',
            action_label='Bật tắt check live khi bán thất bại',
            target_type='product',
            target_id=product.id,
            target_label=product.name,
            status='failed',
            message=str(e)[:200],
        )
        flash('Đã xảy ra lỗi khi cập nhật check live khi bán.', 'danger')

    return redirect(url_for('admin.catalog', _anchor='products'))


@admin_bp.route('/products/restore/<int:product_id>', methods=['POST'])
@login_required
@admin_required
def restore_product(product_id):
    """Khôi phục sản phẩm từ thùng rác"""
    product = Product.query.get(product_id)
    if not product:
        flash('Sản phẩm không tồn tại.', 'danger')
        return redirect(url_for('admin.catalog', _anchor='trash'))

    if not product.is_deleted:
        flash('Sản phẩm này không nằm trong thùng rác.', 'warning')
        return redirect(url_for('admin.catalog', _anchor='products'))

    try:
        product.is_deleted = False
        product.deleted_at = None
        db.session.commit()
        flash(f'Đã khôi phục sản phẩm "{product.name}".', 'success')
        write_audit_log(
            action='product.restore',
            action_label='Khôi phục sản phẩm',
            target_type='product',
            target_id=product.id,
            target_label=product.name,
            status='success',
        )
    except Exception as e:
        db.session.rollback()
        write_audit_log(
            action='product.restore',
            action_label='Khôi phục sản phẩm thất bại',
            target_type='product',
            target_id=product.id,
            target_label=product.name,
            status='failed',
            message=str(e)[:200],
        )
        flash('Đã xảy ra lỗi khi khôi phục sản phẩm.', 'danger')

    return redirect(url_for('admin.catalog', _anchor='products'))


@admin_bp.route('/products/<int:product_id>/accounts/delete/<int:account_id>', methods=['POST'])
@login_required
@admin_required
def delete_account(product_id, account_id):
    """Chuyển một tài khoản vào thùng rác"""
    account = AccountItem.query.get_or_404(account_id)
    product = Product.query.get(product_id)

    if account.product_id != product_id:
        flash('Tài khoản không thuộc sản phẩm này.', 'danger')
        return redirect(url_for('admin.edit_product', product_id=product_id))

    if account.is_deleted:
        flash('Tài khoản này đã ở trong thùng rác.', 'warning')
        return redirect(url_for('admin.edit_product', product_id=product_id))

    try:
        _trash_account(account)
        _sync_products_stock({product_id})
        db.session.commit()
        flash('Đã chuyển tài khoản vào thùng rác.', 'success')
        write_audit_log(
            action='account.delete',
            action_label='Chuyển tài khoản vào thùng rác',
            target_type='account',
            target_id=account_id,
            target_label=f'account #{account_id}',
            status='success',
            metadata={'product_id': product_id, 'product_name': product.name if product else None},
        )
    except Exception as e:
        db.session.rollback()
        write_audit_log(
            action='account.delete',
            action_label='Xóa tài khoản thất bại',
            target_type='account',
            target_id=account_id,
            status='failed',
            message=str(e)[:200],
        )
        flash('Đã xảy ra lỗi.', 'danger')

    return redirect(url_for('admin.edit_product', product_id=product_id))


@admin_bp.route('/products/<int:product_id>/accounts/bulk-delete', methods=['POST'])
@login_required
@admin_required
def bulk_delete_accounts(product_id):
    """Chuyển nhiều tài khoản vào thùng rác"""
    product = Product.query.get_or_404(product_id)
    account_ids = _parse_account_ids(request.form.getlist('account_ids'))
    if account_ids is None:
        flash('ID t?i kho?n kh?ng h?p l?.', 'danger')
        return redirect(url_for('admin.edit_product', product_id=product_id))

    if not account_ids:
        flash('Chưa chọn tài khoản nào.', 'warning')
        return redirect(url_for('admin.edit_product', product_id=product_id))

    accounts = AccountItem.query.filter(AccountItem.id.in_(account_ids)).all()

    if len(accounts) != len(account_ids):
        flash('Có tài khoản không hợp lệ.', 'danger')
        return redirect(url_for('admin.edit_product', product_id=product_id))

    for account in accounts:
        if account.product_id != product_id:
            flash('Có tài khoản không thuộc sản phẩm này.', 'danger')
            return redirect(url_for('admin.edit_product', product_id=product_id))
        if account.is_deleted:
            flash('Có tài khoản đã ở trong thùng rác.', 'danger')
            return redirect(url_for('admin.edit_product', product_id=product_id))

    try:
        for account in accounts:
            _trash_account(account)
        _sync_products_stock({product_id})
        db.session.commit()
        flash(f'Đã chuyển {len(accounts)} tài khoản vào thùng rác.', 'success')
        write_audit_log(
            action='account.bulk_delete',
            action_label='Xóa hàng loạt tài khoản',
            target_type='account',
            target_id=product_id,
            target_label=product.name,
            status='success',
            metadata={'product_id': product_id, 'product_name': product.name, 'count': len(accounts)},
        )
    except Exception as e:
        db.session.rollback()
        write_audit_log(
            action='account.bulk_delete',
            action_label='Xóa hàng loạt tài khoản thất bại',
            target_type='account',
            target_id=product_id,
            target_label=product.name,
            status='failed',
            message=str(e)[:200],
        )
        flash('Đã xảy ra lỗi khi chuyển tài khoản vào thùng rác.', 'danger')

    return redirect(url_for('admin.edit_product', product_id=product_id))


@admin_bp.route('/products/<int:product_id>/accounts/export-telegram-purge', methods=['POST'])
@login_required
@admin_required
def export_telegram_and_purge_accounts(product_id):
    """Đẩy toàn bộ tài khoản chưa bán của sản phẩm về Telegram Admin (.txt) rồi xóa vĩnh viễn khỏi web (xóa cả check trùng)."""
    product = Product.query.get_or_404(product_id)
    if product.is_deleted or product.is_vip_tool_product:
        flash('Sản phẩm này không hỗ trợ xuất kho tài khoản.', 'warning')
        return redirect(url_for('admin.edit_product', product_id=product_id))

    accounts = (
        AccountItem.query.filter(
            AccountItem.product_id == product_id,
            AccountItem.is_sold.is_(False),
            AccountItem.is_deleted.is_(False),
            ~AccountItem.has_delivery_evidence(),
        )
        .order_by(AccountItem.id.asc())
        .all()
    )
    if not accounts:
        flash('Không có tài khoản chưa bán nào để đẩy về Telegram Admin.', 'warning')
        return redirect(url_for('admin.edit_product', product_id=product_id))

    exported_ids = [a.id for a in accounts]
    exported_lines = [a.account_data for a in accounts]

    try:
        from telegram_bot.services import send_accounts_export_to_admins
        ok, sent_admins, total_admins, err_msg = send_accounts_export_to_admins(product, exported_lines)
    except Exception as exc:
        ok, sent_admins, total_admins, err_msg = False, 0, 0, f'Lỗi khi gửi Telegram Admin: {exc}'

    if not ok:
        flash(err_msg or 'Gửi file về Telegram Admin thất bại. Chưa xóa dữ liệu trên web.', 'danger')
        return redirect(url_for('admin.edit_product', product_id=product_id))

    try:
        deleted_count = 0
        for id_batch in _chunks(exported_ids, 500):
            deleted_count += AccountItem.query.filter(
                AccountItem.id.in_(id_batch),
                AccountItem.product_id == product_id,
                AccountItem.is_sold.is_(False),
                ~AccountItem.has_delivery_evidence(),
            ).delete(synchronize_session=False)
        _sync_products_stock({product_id})
        db.session.commit()
        flash(
            f'Đã đẩy {len(exported_ids)} tài khoản về Telegram Admin ({sent_admins}/{total_admins} admin) '
            f'và xóa vĩnh viễn {deleted_count} tài khoản khỏi web (đã xóa check trùng để up lại).',
            'success',
        )
        write_audit_log(
            action='account.export_telegram_purge',
            action_label='Đẩy kho về Telegram Admin & xóa vĩnh viễn',
            target_type='account',
            target_id=product_id,
            target_label=product.name,
            status='success',
            metadata={
                'product_id': product_id,
                'product_name': product.name,
                'exported_count': len(exported_ids),
                'deleted_count': deleted_count,
                'sent_admins': sent_admins,
                'total_admins': total_admins,
            },
        )
    except Exception as e:
        db.session.rollback()
        write_audit_log(
            action='account.export_telegram_purge',
            action_label='Đẩy kho về Telegram Admin & xóa thất bại',
            target_type='account',
            target_id=product_id,
            target_label=product.name,
            status='failed',
            message=str(e)[:200],
        )
        flash('Đã gửi file về Telegram Admin nhưng lỗi khi xóa trên web. Vui lòng kiểm tra lại kho.', 'danger')

    return redirect(url_for('admin.edit_product', product_id=product_id))


@admin_bp.route('/products/<int:product_id>/accounts/restore/<int:account_id>', methods=['POST'])
@login_required
@admin_required
def restore_account(product_id, account_id):
    """Khôi phục một tài khoản từ thùng rác"""
    account = AccountItem.query.get_or_404(account_id)

    if account.product_id != product_id:
        flash('Tài khoản không thuộc sản phẩm này.', 'danger')
        return redirect(url_for('admin.edit_product', product_id=product_id))

    if not account.is_deleted:
        flash('Tài khoản này không nằm trong thùng rác.', 'warning')
        return redirect(url_for('admin.edit_product', product_id=product_id))

    try:
        _restore_account(account)
        _sync_products_stock({product_id})
        db.session.commit()
        flash('Đã khôi phục tài khoản.', 'success')
    except Exception:
        db.session.rollback()
        flash('Đã xảy ra lỗi khi khôi phục tài khoản.', 'danger')

    return redirect(url_for('admin.edit_product', product_id=product_id))


@admin_bp.route('/products/<int:product_id>/accounts/permanent-delete/<int:account_id>', methods=['POST'])
@login_required
@admin_required
def permanent_delete_account(product_id, account_id):
    """Xóa vĩnh viễn một tài khoản trong thùng rác"""
    account = AccountItem.query.get_or_404(account_id)

    if account.product_id != product_id:
        flash('Tài khoản không thuộc sản phẩm này.', 'danger')
        return redirect(url_for('admin.edit_product', product_id=product_id))

    if not account.is_deleted:
        flash('Chỉ có thể xóa vĩnh viễn tài khoản trong thùng rác.', 'danger')
        return redirect(url_for('admin.edit_product', product_id=product_id))

    try:
        deleted = AccountItem.deletable_trash_query().filter_by(
            id=account_id, product_id=product_id,
        ).delete(synchronize_session=False)
        db.session.commit()
        if deleted:
            flash('Đã xóa vĩnh viễn tài khoản.', 'success')
        else:
            flash('Không thể xóa tài khoản đã bán/giao hoặc không còn trong thùng rác.', 'warning')
    except Exception:
        db.session.rollback()
        flash('Đã xảy ra lỗi khi xóa vĩnh viễn tài khoản.', 'danger')

    return redirect(url_for('admin.edit_product', product_id=product_id))


@admin_bp.route('/products/<int:product_id>/accounts/bulk-restore', methods=['POST'])
@login_required
@admin_required
def bulk_restore_accounts(product_id):
    """Khôi phục nhiều tài khoản từ thùng rác"""
    Product.query.get_or_404(product_id)
    account_ids = _parse_account_ids(request.form.getlist('account_ids'))
    if account_ids is None:
        flash('ID t?i kho?n kh?ng h?p l?.', 'danger')
        return redirect(url_for('admin.edit_product', product_id=product_id))

    if not account_ids:
        flash('Chưa chọn tài khoản nào.', 'warning')
        return redirect(url_for('admin.edit_product', product_id=product_id))

    accounts = AccountItem.query.filter(AccountItem.id.in_(account_ids)).all()

    if len(accounts) != len(account_ids):
        flash('Có tài khoản không hợp lệ.', 'danger')
        return redirect(url_for('admin.edit_product', product_id=product_id))

    for account in accounts:
        if account.product_id != product_id:
            flash('Có tài khoản không thuộc sản phẩm này.', 'danger')
            return redirect(url_for('admin.edit_product', product_id=product_id))
        if not account.is_deleted:
            flash('Có tài khoản không nằm trong thùng rác.', 'danger')
            return redirect(url_for('admin.edit_product', product_id=product_id))

    try:
        for account in accounts:
            _restore_account(account)
        _sync_products_stock({product_id})
        db.session.commit()
        flash(f'Đã khôi phục {len(accounts)} tài khoản.', 'success')
    except Exception:
        db.session.rollback()
        flash('Đã xảy ra lỗi khi khôi phục tài khoản.', 'danger')

    return redirect(url_for('admin.edit_product', product_id=product_id))


@admin_bp.route('/products/<int:product_id>/accounts/bulk-permanent-delete', methods=['POST'])
@login_required
@admin_required
def bulk_permanent_delete_accounts(product_id):
    """Xóa vĩnh viễn nhiều tài khoản trong thùng rác"""
    Product.query.get_or_404(product_id)
    account_ids = _parse_account_ids(request.form.getlist('account_ids'))
    if account_ids is None:
        flash('ID t?i kho?n kh?ng h?p l?.', 'danger')
        return redirect(url_for('admin.edit_product', product_id=product_id))

    if not account_ids:
        flash('Chưa chọn tài khoản nào.', 'warning')
        return redirect(url_for('admin.edit_product', product_id=product_id))

    try:
        deleted = AccountItem.deletable_trash_query().filter(
            AccountItem.product_id == product_id, AccountItem.id.in_(account_ids),
        ).delete(synchronize_session=False)
        if deleted != len(account_ids):
            db.session.rollback()
            flash('Có tài khoản không hợp lệ, đã bán/giao hoặc không còn trong thùng rác. Không xóa tài khoản nào.', 'warning')
            return redirect(url_for('admin.edit_product', product_id=product_id))
        db.session.commit()
        flash(f'Đã xóa vĩnh viễn {deleted} tài khoản.', 'success')
    except Exception:
        db.session.rollback()
        flash('Đã xảy ra lỗi khi xóa vĩnh viễn tài khoản.', 'danger')

    return redirect(url_for('admin.edit_product', product_id=product_id))


@admin_bp.route('/products/<int:product_id>/accounts/bulk-move', methods=['POST'])
@login_required
@admin_required
def bulk_move_accounts(product_id):
    """Chuyển nhiều tài khoản sang sản phẩm khác"""
    source_product = Product.query.get_or_404(product_id)
    account_ids = _parse_account_ids(request.form.getlist('account_ids'))
    if account_ids is None:
        flash('ID t?i kho?n kh?ng h?p l?.', 'danger')
        return redirect(url_for('admin.edit_product', product_id=product_id))
    target_product_id = request.form.get('target_product_id', type=int)

    if not account_ids:
        flash('Chưa chọn tài khoản nào.', 'warning')
        return redirect(url_for('admin.edit_product', product_id=product_id))

    if not target_product_id or target_product_id == product_id:
        flash('Vui lòng chọn sản phẩm đích hợp lệ.', 'danger')
        return redirect(url_for('admin.edit_product', product_id=product_id))

    target_product = Product.query.get(target_product_id)
    if not target_product or target_product.is_deleted or target_product.is_vip_tool_product:
        flash('Sản phẩm đích không tồn tại hoặc không nhận tài khoản kho.', 'danger')
        return redirect(url_for('admin.edit_product', product_id=product_id))

    accounts = AccountItem.query.filter(AccountItem.id.in_(account_ids)).all()

    if len(accounts) != len(account_ids):
        flash('Có tài khoản không hợp lệ.', 'danger')
        return redirect(url_for('admin.edit_product', product_id=product_id))

    for account in accounts:
        if account.product_id != product_id:
            flash('Có tài khoản không thuộc sản phẩm này.', 'danger')
            return redirect(url_for('admin.edit_product', product_id=product_id))
        if account.is_deleted:
            flash('Không thể chuyển tài khoản đang ở trong thùng rác.', 'danger')
            return redirect(url_for('admin.edit_product', product_id=product_id))
        if account.is_sold:
            flash('Không thể chuyển tài khoản đã bán.', 'danger')
            return redirect(url_for('admin.edit_product', product_id=product_id))

    try:
        for account in accounts:
            account.product_id = target_product.id
        source_product.sync_stock()
        target_product.sync_stock()
        # Hàng về sản phẩm đích -> tự giao cho các đơn đặt trước đang chờ.
        try:
            fulfill_preorders_for_product(target_product, commit=False)
        except Exception:
            pass
        db.session.commit()
        flash(f'Đã chuyển {len(accounts)} tài khoản sang "{target_product.name}".', 'success')
        write_audit_log(
            action='account.bulk_move',
            action_label='Chuyển hàng loạt tài khoản',
            target_type='account',
            target_id=product_id,
            target_label=source_product.name,
            status='success',
            metadata={
                'source_product_id': product_id,
                'source_product_name': source_product.name,
                'target_product_id': target_product.id,
                'target_product_name': target_product.name,
                'count': len(accounts),
            },
        )
    except Exception as e:
        db.session.rollback()
        write_audit_log(
            action='account.bulk_move',
            action_label='Chuyển tài khoản thất bại',
            target_type='account',
            target_id=product_id,
            target_label=source_product.name,
            status='failed',
            message=str(e)[:200],
        )
        flash('Đã xảy ra lỗi khi chuyển tài khoản.', 'danger')

    return redirect(url_for('admin.edit_product', product_id=product_id))


# ==================== ORDER MANAGEMENT ====================

ORDER_CHART_RANGE_OPTIONS = [
    {'value': '24h', 'label': '24 giờ qua'},
    {'value': '7d', 'label': '7 ngày'},
    {'value': '10d', 'label': '10 ngày'},
    {'value': '30d', 'label': '30 ngày'},
    {'value': 'all', 'label': 'Toàn bộ'},
]
ORDER_CHART_RANGE_LABELS = {option['value']: option['label'] for option in ORDER_CHART_RANGE_OPTIONS}


def _chart_range_to_utc(chart_range):
    """Trả về (start_utc, end_utc) cho một chart_range string.
    Dùng để đồng bộ summary stats với dropdown chartRangeSelect."""
    from datetime import datetime, timedelta, time, timezone

    order_date_vn = sql_vn_bucket(Order.created_at)
    now_vn = datetime.now(VN_TZ) if VN_TZ else datetime.utcnow() + timedelta(hours=7)

    def local_midnight(day):
        local_dt = datetime.combine(day, time.min)
        return local_dt.replace(tzinfo=VN_TZ) if VN_TZ else local_dt

    def to_utc_naive(local_dt):
        if getattr(local_dt, 'tzinfo', None) is not None:
            return local_dt.astimezone(timezone.utc).replace(tzinfo=None)
        return local_dt - timedelta(hours=7)

    if chart_range == '24h':
        end_bucket_vn = now_vn.replace(minute=0, second=0, microsecond=0)
        start_bucket_vn = end_bucket_vn - timedelta(hours=23)
        return to_utc_naive(start_bucket_vn), to_utc_naive(now_vn)
    elif chart_range == 'all':
        first_date, last_date = db.session.query(
            func.min(order_date_vn),
            func.max(order_date_vn)
        ).first()
        if not first_date or not last_date:
            return None, None
        start_date = datetime.strptime(str(first_date), '%Y-%m-%d').date()
        end_date = datetime.strptime(str(last_date), '%Y-%m-%d').date()
        return to_utc_naive(local_midnight(start_date)), to_utc_naive(local_midnight(end_date + timedelta(days=1)))
    else:
        days = {'7d': 7, '10d': 10, '30d': 30}.get(chart_range, 10)
        end_date = now_vn.date()
        start_date = end_date - timedelta(days=days - 1)
        return to_utc_naive(local_midnight(start_date)), to_utc_naive(local_midnight(end_date + timedelta(days=1)))


def _daily_revenue_stats_with_cost(chart_range='10d', date_from=None, date_to=None, order_code_like=None, user_like=None):
    order_date_vn = sql_vn_bucket(Order.created_at)
    now_vn = datetime.now(VN_TZ) if VN_TZ else datetime.utcnow() + timedelta(hours=7)
    # Khi có filter ngày -> biểu đồ bám đúng khoảng đó (bỏ qua chart_range).
    use_date_filter = bool(date_from and date_to)

    def local_midnight(day):
        local_dt = datetime.combine(day, time.min)
        return local_dt.replace(tzinfo=VN_TZ) if VN_TZ else local_dt

    def to_utc_naive(local_dt):
        if getattr(local_dt, 'tzinfo', None) is not None:
            return local_dt.astimezone(timezone.utc).replace(tzinfo=None)
        return local_dt - timedelta(hours=7)

    buckets = []
    start_utc = None
    end_utc = None

    if chart_range == '24h' and not use_date_filter:
        bucket_expr = sql_vn_bucket(Order.created_at, hourly=True)
        end_bucket_vn = now_vn.replace(minute=0, second=0, microsecond=0)
        start_bucket_vn = end_bucket_vn - timedelta(hours=23)
        start_utc = to_utc_naive(start_bucket_vn)
        end_utc = to_utc_naive(now_vn)

        cursor = start_bucket_vn
        while cursor <= end_bucket_vn:
            buckets.append({
                'key': cursor.strftime('%Y-%m-%d %H:00'),
                'label': cursor.strftime('%H:00'),
                'filter_date': '',
            })
            cursor += timedelta(hours=1)
    else:
        bucket_expr = order_date_vn
        if use_date_filter:
            start_date = date_from
            end_date = date_to
        elif chart_range == 'all':
            first_date, last_date = db.session.query(
                func.min(order_date_vn),
                func.max(order_date_vn)
            ).first()
            if not first_date or not last_date:
                return []
            start_date = datetime.strptime(str(first_date), '%Y-%m-%d').date()
            end_date = datetime.strptime(str(last_date), '%Y-%m-%d').date()
        else:
            days = {'7d': 7, '10d': 10, '30d': 30}.get(chart_range, 10)
            end_date = now_vn.date()
            start_date = end_date - timedelta(days=days - 1)

        start_utc = to_utc_naive(local_midnight(start_date))
        end_utc = to_utc_naive(local_midnight(end_date + timedelta(days=1)))

        cursor = start_date
        while cursor <= end_date:
            key = cursor.strftime('%Y-%m-%d')
            buckets.append({
                'key': key,
                'label': key,
                'filter_date': key,
            })
            cursor += timedelta(days=1)

    base_revenue = db.session.query(
        bucket_expr.label('bucket'),
        func.count(Order.id).label('order_count'),
        func.sum(Order.total_amount).label('total_amount')
    )
    base_cost = db.session.query(
        bucket_expr.label('bucket'),
        func.coalesce(
            func.sum(OrderItem.cost_price * OrderItem.quantity), 0
        ).label('total_cost')
    ).join(OrderItem, OrderItem.order_id == Order.id, isouter=True).filter(
        OrderItem.cost_snapshot == True,
        OrderItem.cost_price.isnot(None)
    )

    if order_code_like:
        base_revenue = base_revenue.filter(cast(Order.id, String).ilike(order_code_like))
        base_cost = base_cost.filter(cast(Order.id, String).ilike(order_code_like))
    if user_like:
        base_revenue = base_revenue.join(Order.user).filter(or_(
            User.username.ilike(user_like),
            User.email.ilike(user_like),
            cast(User.id, String).ilike(user_like),
        ))
        base_cost = base_cost.join(Order.user).filter(or_(
            User.username.ilike(user_like),
            User.email.ilike(user_like),
            cast(User.id, String).ilike(user_like),
        ))

    if start_utc:
        base_revenue = base_revenue.filter(Order.created_at >= start_utc)
        base_cost = base_cost.filter(Order.created_at >= start_utc)
    if end_utc:
        base_revenue = base_revenue.filter(Order.created_at < end_utc)
        base_cost = base_cost.filter(Order.created_at < end_utc)

    # Loại đơn đặt trước ĐANG CHỜ khỏi tổng doanh thu/chi phí thô: các đơn này
    # chưa chốt snapshot chi phí nên sẽ hiện nguyên giá trị đơn với cost=0 ->
    # lợi nhuận ảo. Phần đã giao thực tế được cộng lại bên dưới theo số acc.
    preorder_exclude = or_(
        Order.is_preorder.is_(False),
        Order.is_preorder.is_(None),
        Order.preorder_status != 'waiting',
    )
    base_revenue = base_revenue.filter(preorder_exclude)
    base_cost = base_cost.filter(preorder_exclude)

    rev_rows = base_revenue.group_by(bucket_expr).all()
    cost_rows = base_cost.group_by(bucket_expr).all()

    rev_map = {
        str(r.bucket): {
            'order_count': int(r.order_count or 0),
            'total_amount': int(r.total_amount or 0),
        }
        for r in rev_rows
    }
    cost_map = {str(r.bucket): int(r.total_cost or 0) for r in cost_rows}

    # --- Cộng lại phần ĐÃ GIAO của đơn đặt trước đang chờ ---
    # Doanh thu = số acc đã giao x giá bán; chi phí = tổng cost các acc đã giao.
    def _bucket_key_for(dt_utc):
        """Đổi thời điểm UTC (naive) sang key bucket theo giờ VN."""
        vn_dt = dt_utc + timedelta(hours=7)
        if chart_range == '24h' and not use_date_filter:
            return vn_dt.strftime('%Y-%m-%d %H:00')
        return vn_dt.strftime('%Y-%m-%d')

    waiting_preorders = Order.query.options(
        joinedload(Order.items)
    ).filter(
        Order.is_preorder.is_(True),
        Order.preorder_status == 'waiting',
    )
    if start_utc:
        waiting_preorders = waiting_preorders.filter(Order.created_at >= start_utc)
    if end_utc:
        waiting_preorders = waiting_preorders.filter(Order.created_at < end_utc)
    if order_code_like:
        waiting_preorders = waiting_preorders.filter(cast(Order.id, String).ilike(order_code_like))
    if user_like:
        waiting_preorders = waiting_preorders.join(Order.user).filter(or_(
            User.username.ilike(user_like),
            User.email.ilike(user_like),
            cast(User.id, String).ilike(user_like),
        ))

    preorder_rev_map = {}
    preorder_cost_map = {}
    preorder_count_map = {}
    for po in waiting_preorders.all():
        if not po.created_at:
            continue
        key = _bucket_key_for(po.created_at)
        po_delivered_rev = 0
        po_delivered_cost = 0
        for item in po.items:
            delivered = item.delivered_accounts
            if not delivered:
                continue
            price = float(item.price_at_purchase or 0)
            po_delivered_rev += int(len(delivered) * price)
            for acc in delivered:
                # PrivateAccountDelivery không lưu cost -> tra qua AccountItem.
                cost = getattr(acc, 'cost_price', None)
                if cost is None:
                    acc_id = getattr(acc, 'account_item_id', None)
                    if acc_id is not None:
                        src = AccountItem.query.get(acc_id)
                        cost = getattr(src, 'cost_price', 0) if src else 0
                po_delivered_cost += int(cost or 0)
        if po_delivered_rev <= 0 and po_delivered_cost <= 0:
            continue
        preorder_rev_map[key] = preorder_rev_map.get(key, 0) + po_delivered_rev
        preorder_cost_map[key] = preorder_cost_map.get(key, 0) + po_delivered_cost
        if po_delivered_rev > 0:
            preorder_count_map[key] = preorder_count_map.get(key, 0) + 1

    dead_bucket_expr = sql_vn_bucket(
        AccountItem.deleted_at, hourly=chart_range == '24h' and not use_date_filter
    )
    dead_cost_rows = db.session.query(
        dead_bucket_expr.label('bucket'),
        func.coalesce(func.sum(AccountItem.cost_price), 0).label('dead_cost')
    ).filter(
        AccountItem.is_deleted.is_(True),
        AccountItem.live_status == 'die',
        AccountItem.deleted_at.isnot(None),
    )
    if start_utc:
        dead_cost_rows = dead_cost_rows.filter(AccountItem.deleted_at >= start_utc)
    if end_utc:
        dead_cost_rows = dead_cost_rows.filter(AccountItem.deleted_at < end_utc)
    dead_cost_map = {
        str(r.bucket): int(r.dead_cost or 0)
        for r in dead_cost_rows.group_by(dead_bucket_expr).all()
    }

    result = []
    for bucket in buckets:
        revenue = rev_map.get(bucket['key'], {})
        k = bucket['key']
        result.append({
            'date': bucket['key'],
            'label': bucket['label'],
            'filter_date': bucket['filter_date'],
            'order_count': revenue.get('order_count', 0) + preorder_count_map.get(k, 0),
            'total_amount': revenue.get('total_amount', 0) + preorder_rev_map.get(k, 0),
            'total_cost': cost_map.get(k, 0) + dead_cost_map.get(k, 0) + preorder_cost_map.get(k, 0),
        })
    return result


@admin_bp.route('/orders')
@login_required
@admin_required
def orders():
    """Danh sách tất cả đơn hàng"""
    from datetime import datetime, timedelta
    from sqlalchemy.orm import joinedload

    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 10, type=int)

    order_code_query = (request.args.get('order_code') or '').strip()
    user_query = (request.args.get('user') or '').strip()
    chart_range = (request.args.get('chart_range') or '10d').strip()
    if chart_range not in ORDER_CHART_RANGE_LABELS:
        chart_range = '10d'

    # Lọc theo ngày
    date_from_str = (request.args.get('date_from') or '').strip()
    date_to_str = (request.args.get('date_to') or '').strip()
    date_from = None
    date_to = None

    if date_from_str:
        try:
            date_from = datetime.strptime(date_from_str, '%Y-%m-%d').date()
        except ValueError:
            date_from_str = ''

    if date_to_str:
        try:
            date_to = datetime.strptime(date_to_str, '%Y-%m-%d').date()
        except ValueError:
            date_to_str = ''

    single_day_filter_active = bool(date_from and date_to and date_from == date_to)

    # Query cơ bản - chỉ loại đơn đặt trước ĐANG CHỜ (waiting) khỏi tab "Danh sách
    # đơn hàng". Đơn đặt trước đã giao đủ (fulfilled) / đã hoàn (refunded) coi như
    # hoàn tất -> hiện ở tab thường. Tab "Đặt trước" chỉ giữ đơn đang chờ.
    preorder_exclude = or_(
        Order.is_preorder.is_(False),
        Order.is_preorder.is_(None),
        Order.preorder_status != 'waiting',
    )
    query = Order.query.options(joinedload(Order.items)).filter(preorder_exclude)

    if order_code_query:
        normalized_order_code = order_code_query.upper().replace('ORD-', '').lstrip('0')
        order_code_like = f'%{normalized_order_code or order_code_query}%'
        query = query.filter(cast(Order.id, String).ilike(order_code_like))

    if user_query:
        user_like = f'%{user_query}%'
        query = query.join(Order.user).filter(or_(
            User.username.ilike(user_like),
            User.email.ilike(user_like),
            cast(User.id, String).ilike(user_like),
        ))

    # Áp dụng filter theo ngày (user nhập theo giờ Việt Nam) cho danh sách đơn hàng
    start_utc, end_utc = vn_date_range_to_utc(date_from, date_to)
    if start_utc:
        query = query.filter(Order.created_at >= start_utc)
    if end_utc:
        query = query.filter(Order.created_at < end_utc)

    orders = query.order_by(Order.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    # Thống kê tổng quan: nếu không nhập date_from/date_to, dùng chart_range để đồng bộ với biểu đồ.
    # Nếu đã nhập date, danh sách đơn và summary đều dùng khoảng date đó.
    summary_start_utc, summary_end_utc = (start_utc, end_utc) if (date_from and date_to) else _chart_range_to_utc(chart_range)

    summary_query = Order.query.filter(preorder_exclude)
    if order_code_query:
        summary_query = summary_query.filter(cast(Order.id, String).ilike(order_code_like))
    if user_query:
        summary_query = summary_query.join(Order.user).filter(or_(
            User.username.ilike(user_like),
            User.email.ilike(user_like),
            cast(User.id, String).ilike(user_like),
        ))
    if summary_start_utc:
        summary_query = summary_query.filter(Order.created_at >= summary_start_utc)
    if summary_end_utc:
        summary_query = summary_query.filter(Order.created_at < summary_end_utc)

    total_orders, total_revenue = summary_query.with_entities(
        func.count(Order.id),
        func.coalesce(func.sum(Order.total_amount), 0)
    ).one()
    total_orders = int(total_orders or 0)
    total_revenue = int(total_revenue or 0)
    completed_orders = summary_query.filter(_successful_order_filter()).count()
    summary_id_subq = summary_query.with_entities(Order.id).subquery()
    total_cost = int(db.session.query(
        func.coalesce(func.sum(OrderItem.cost_price * OrderItem.quantity), 0)
    ).filter(
        OrderItem.order_id.in_(db.session.query(summary_id_subq.c.id)),
        OrderItem.cost_snapshot == True,
        OrderItem.cost_price.isnot(None)
    ).scalar() or 0)

    # Dead-stock: acc DIE đã xóa -> gộp theo ngày + sản phẩm, cộng chi phí vào tổng.
    dead_date_vn = sql_vn_bucket(AccountItem.deleted_at)
    dead_query = db.session.query(
        dead_date_vn.label('vn_date'),
        Product.id.label('product_id'),
        Product.name.label('product_name'),
        func.count(AccountItem.id).label('qty'),
        func.coalesce(func.sum(AccountItem.cost_price), 0).label('dead_cost'),
    ).join(Product, AccountItem.product_id == Product.id).filter(
        AccountItem.is_deleted.is_(True),
        AccountItem.live_status == 'die',
        AccountItem.deleted_at.isnot(None),
    )
    if summary_start_utc:
        dead_query = dead_query.filter(AccountItem.deleted_at >= summary_start_utc)
    if summary_end_utc:
        dead_query = dead_query.filter(AccountItem.deleted_at < summary_end_utc)
    dead_query = dead_query.group_by(dead_date_vn, Product.id, Product.name).order_by(dead_date_vn.desc())

    dead_rows = []
    total_dead_cost = 0
    for vn_date, product_id, product_name, qty, dead_cost in dead_query.all():
        dead_cost = int(dead_cost or 0)
        total_dead_cost += dead_cost
        detail_query = AccountItem.query.filter(
            AccountItem.product_id == product_id,
            AccountItem.is_deleted.is_(True),
            AccountItem.live_status == 'die',
            AccountItem.deleted_at.isnot(None),
            dead_date_vn == str(vn_date),
        ).order_by(AccountItem.deleted_at.desc(), AccountItem.id.desc())
        accounts = []
        for acc in detail_query.all():
            accounts.append({
                'id': acc.id,
                'account_data': acc.account_data,
                'cost_price': int(acc.cost_price or 0),
                'deleted_at': _fmt_vn(acc.deleted_at),
                'live_checked_at': _fmt_vn(acc.live_checked_at),
            })
        dead_rows.append({
            'vn_date': str(vn_date),
            'product_id': product_id,
            'product_name': product_name,
            'qty': int(qty or 0),
            'cost': dead_cost,
            'accounts': accounts,
        })

    total_cost = total_cost + total_dead_cost
    total_profit = total_revenue - total_cost

    # Tính tài chính cho từng order để hiển thị trong bảng
    order_rows = []
    for order in orders.items:
        f = calculate_order_financials(order)
        # Đếm số item còn thiếu cost_snapshot (chưa fill) để hiển thị badge
        items_missing_cost = sum(
            1 for it in order.items if not getattr(it, 'cost_snapshot', False)
        )
        row = {
            'order': order,
            'revenue': int(order.total_amount or 0),
            'cost': f['cost'],
            'profit': f['profit'],
            'has_cost_snapshot': f['has_cost_snapshot'],
            'is_success': is_successful_order(order),
            'items_missing_cost': items_missing_cost,
            'needs_backfill': items_missing_cost > 0,
        }
        order_rows.append(row)

    daily_revenue_stats = _daily_revenue_stats_with_cost(
        chart_range=chart_range,
        date_from=date_from,
        date_to=date_to,
        order_code_like=order_code_like if order_code_query else None,
        user_like=user_like if user_query else None,
    )

    # Label biểu đồ: nếu đang lọc theo ngày thì hiển thị số ngày đã lọc.
    if date_from and date_to:
        num_days = max(1, (date_to - date_from).days + 1)
        chart_title_label = f'{num_days} ngày'
    else:
        chart_title_label = ORDER_CHART_RANGE_LABELS[chart_range]

    manual_order_products = Product.query.filter_by(is_deleted=False).order_by(Product.name.asc()).all()

    # --- Tab đơn đặt trước --- chỉ đơn ĐANG CHỜ (chưa giao đủ). Đơn đã giao đủ
    # (fulfilled) hoặc đã hoàn tiền (refunded) coi như xong -> hiện ở tab
    # "Danh sách đơn hàng".
    preorder_query = Order.query.options(
        joinedload(Order.items).joinedload(OrderItem.product)
    ).filter(
        Order.is_preorder.is_(True),
        Order.preorder_status == 'waiting',
    ).order_by(Order.created_at.desc())
    preorders = preorder_query.all()

    preorder_rows = []
    preorder_total_qty = 0
    preorder_delivered_qty = 0
    preorder_remaining_qty = 0
    preorder_waiting_count = 0
    preorder_order_item_ids = []
    for po in preorders:
        total_qty = po.preorder_total_qty
        delivered_qty = po.preorder_delivered_qty
        remaining_qty = po.preorder_remaining_qty
        preorder_total_qty += total_qty
        preorder_delivered_qty += delivered_qty
        preorder_remaining_qty += remaining_qty
        preorder_order_item_ids.extend(item.id for item in po.items)
        if po.preorder_status == 'waiting' and remaining_qty > 0:
            preorder_waiting_count += 1
        preorder_rows.append({
            'order': po,
            'product_name': po.items[0].product_name if po.items else '—',
            'total_qty': total_qty,
            'delivered_qty': delivered_qty,
            'remaining_qty': remaining_qty,
            'status': po.preorder_status or 'waiting',
            'amount': int(po.total_amount or 0),
        })

    preorder_avg_per_minute = 0
    preorder_eta_text = '—'
    if preorder_delivered_qty > 0 and preorder_order_item_ids:
        shared_first_sold_at = db.session.query(func.min(AccountItem.sold_at)).filter(
            AccountItem.order_item_id.in_(preorder_order_item_ids),
            AccountItem.sold_at.isnot(None),
        ).scalar()
        private_first_sold_at = db.session.query(func.min(PrivateAccountDelivery.created_at)).filter(
            PrivateAccountDelivery.order_item_id.in_(preorder_order_item_ids),
        ).scalar()
        first_delivery_at = min(
            [dt for dt in (shared_first_sold_at, private_first_sold_at) if dt],
            default=None,
        )
        if first_delivery_at:
            elapsed_minutes = max((utc_now() - first_delivery_at).total_seconds() / 60, 1)
            preorder_avg_per_minute = preorder_delivered_qty / elapsed_minutes
            if preorder_remaining_qty > 0 and preorder_avg_per_minute > 0:
                eta_minutes = preorder_remaining_qty / preorder_avg_per_minute
                if eta_minutes < 60:
                    preorder_eta_text = f'{max(1, int(round(eta_minutes)))} phút'
                elif eta_minutes < 1440:
                    preorder_eta_text = f'{eta_minutes / 60:.1f} giờ'
                else:
                    preorder_eta_text = f'{eta_minutes / 1440:.1f} ngày'
            elif preorder_remaining_qty <= 0:
                preorder_eta_text = 'Đã hoàn thành'

    return render_template('admin/orders.html',
                           orders=orders,
                           order_rows=order_rows,
                           manual_order_products=manual_order_products,
                           preorder_rows=preorder_rows,
                           preorder_count=len(preorder_rows),
                           preorder_total_qty=preorder_total_qty,
                           preorder_delivered_qty=preorder_delivered_qty,
                           preorder_waiting_count=preorder_waiting_count,
                           preorder_avg_per_minute=preorder_avg_per_minute,
                           preorder_eta_text=preorder_eta_text,
                           order_code_query=order_code_query,
                           user_query=user_query,
                           date_from=date_from_str,
                           date_to=date_to_str,
                           per_page=per_page,
                           total_orders=total_orders,
                           completed_orders=completed_orders,
                           total_revenue=total_revenue,
                           total_cost=total_cost,
                           total_profit=total_profit,
                           orders_without_cost=total_orders - len([r for r in order_rows if r['has_cost_snapshot']]),
                           dead_rows=(dead_rows if page == 1 else []),
                           total_dead_cost=total_dead_cost,
                           daily_revenue_stats=daily_revenue_stats,
                           chart_range=chart_range,
                           chart_range_options=ORDER_CHART_RANGE_OPTIONS,
                           chart_range_label=chart_title_label,
                           chart_date_filter_active=bool(date_from and date_to),
                           single_day_filter_active=single_day_filter_active)


@admin_bp.route('/orders/create', methods=['POST'])
@login_required
@admin_required
def create_manual_order():
    """Tạo đơn hàng thủ công (admin): CHỈ để hạch toán chi phí / doanh thu /
    lợi nhuận / top bán chạy. KHÔNG lấy tài khoản khỏi kho, KHÔNG giao hàng,
    KHÔNG trừ số dư (hàng được giao ngoài hệ thống). Người đặt là admin."""
    product_id = request.form.get('product_id', type=int)
    quantity = request.form.get('quantity', type=int)
    cost_str = (request.form.get('cost_price') or '').strip()
    price_str = (request.form.get('selling_price') or '').strip()
    total_str = (request.form.get('total_price') or '').strip()
    price_mode = (request.form.get('price_mode') or 'unit').strip()

    if not product_id:
        flash('Vui lòng chọn sản phẩm.', 'warning')
        return redirect(url_for('admin.orders'))

    if not quantity or quantity < 1:
        flash('Số lượng phải ít nhất là 1.', 'warning')
        return redirect(url_for('admin.orders'))

    # Chi phí nhập theo VND nguyên, chấp nhận cả '.' và ',' làm dấu phân cách nghìn
    unit_cost = 0.0
    if cost_str:
        try:
            unit_cost = float(cost_str.replace('.', '').replace(',', '').replace(' ', ''))
        except ValueError:
            unit_cost = 0.0
    if unit_cost < 0:
        unit_cost = 0.0

    product = Product.query.filter_by(id=product_id, is_deleted=False).first()
    if not product:
        flash('Sản phẩm không tồn tại hoặc đã bị xóa.', 'danger')
        return redirect(url_for('admin.orders'))

    unit_price = float(product.price or 0)
    total = unit_price * quantity
    if price_mode == 'total' and total_str:
        try:
            total = float(total_str.replace('.', '').replace(',', '').replace(' ', ''))
            unit_price = total / quantity
        except ValueError:
            total = unit_price * quantity
    elif price_str:
        try:
            unit_price = float(price_str.replace('.', '').replace(',', '').replace(' ', ''))
        except ValueError:
            unit_price = float(product.price or 0)
        total = unit_price * quantity

    if unit_price < 0 or total < 0:
        unit_price = 0.0
        total = 0.0

    order = Order(
        user_id=current_user.id,
        total_amount=total,
        status='pending'
    )
    db.session.add(order)
    db.session.flush()

    # Chỉ tạo bản ghi hạch toán, không đụng tới kho/tài khoản.
    order_item = OrderItem(
        order_id=order.id,
        product_id=product.id,
        product_name=product.name,
        quantity=quantity,
        price_at_purchase=unit_price,
        cost_price=unit_cost,
        cost_snapshot=True
    )
    db.session.add(order_item)
    db.session.flush()

    try:
        db.session.commit()
        flash(f'Đã tạo đơn thủ công {order.order_code} ({quantity} x {product.name}).', 'success')
        write_audit_log(
            action='order.manual_create',
            action_label='Tạo đơn thủ công',
            target_type='order',
            target_id=order.id,
            target_label=order.order_code,
            status='success',
            metadata={
                'order_id': order.id,
                'order_code': order.order_code,
                'product_id': product.id,
                'product_name': product.name,
                'quantity': quantity,
                'unit_price': unit_price,
                'list_price': product.price,
                'unit_cost': unit_cost,
                'total_amount': total,
                'price_mode': price_mode,
                'accounting_only': True,
            },
        )
    except Exception as e:
        db.session.rollback()
        write_audit_log(
            action='order.manual_create',
            action_label='Tạo đơn thủ công thất bại',
            target_type='product',
            target_id=product.id,
            target_label=product.name,
            status='failed',
            message=str(e)[:200],
            metadata={'quantity': quantity, 'total': total},
        )
        flash('Đã xảy ra lỗi khi tạo đơn. Vui lòng thử lại.', 'danger')

    return redirect(url_for('admin.orders'))


@admin_bp.route('/deposits')
@login_required
@admin_required
def deposits():
    """Trang quản lý toàn bộ lịch sử nạp tiền"""
    # Tự động expire các giao dịch pending chưa cộng tiền đã quá hạn (UTC)
    now = utc_now()
    expired_updated = WalletTransaction.query.filter(
        WalletTransaction.status == 'pending',
        or_(WalletTransaction.credited.is_(False), WalletTransaction.credited.is_(None)),
        WalletTransaction.expired_at <= now
    ).update(
        {'status': 'expired', 'updated_at': now},
        synchronize_session=False
    )
    if expired_updated:
        db.session.commit()
    else:
        db.session.rollback()

    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 20, type=int)
    date_from = (request.args.get('date_from') or '').strip()
    date_to = (request.args.get('date_to') or '').strip()
    user_query = (request.args.get('user') or '').strip()
    description = (request.args.get('description') or '').strip()
    amount_raw = (request.args.get('amount') or '').strip()
    check_bank = request.args.get('check_bank') == '1'

    if per_page not in [10, 20, 50, 100]:
        per_page = 20

    query = WalletTransaction.query.join(User, WalletTransaction.user_id == User.id)

    if date_from:
        try:
            date_from_obj = datetime.strptime(date_from, '%Y-%m-%d').date()
            start_utc, _ = vn_date_range_to_utc(date_from_obj, None)
            if start_utc:
                query = query.filter(WalletTransaction.created_at >= start_utc)
        except ValueError:
            pass

    if date_to:
        try:
            date_to_obj = datetime.strptime(date_to, '%Y-%m-%d').date()
            _, end_utc = vn_date_range_to_utc(None, date_to_obj)
            if end_utc:
                query = query.filter(WalletTransaction.created_at < end_utc)
        except ValueError:
            pass

    if user_query:
        like = f'%{user_query}%'
        user_filters = [User.username.ilike(like), User.email.ilike(like)]
        if user_query.isdigit():
            user_filters.append(WalletTransaction.user_id == int(user_query))
        query = query.filter(or_(*user_filters))

    if description:
        query = query.filter(WalletTransaction.description.ilike(f'%{description}%'))

    amount_value = None
    if amount_raw:
        try:
            parsed_amt = float(amount_raw.replace(',', '').strip())
            if math.isfinite(parsed_amt):
                amount_value = parsed_amt
                query = query.filter(WalletTransaction.amount == amount_value)
        except (ValueError, OverflowError):
            amount_value = None

    total_transactions = query.count()
    total_completed = query.filter(WalletTransaction.status == 'completed').count()
    total_completed_amount = query.with_entities(func.sum(WalletTransaction.amount)).filter(
        WalletTransaction.status == 'completed'
    ).scalar() or 0
    total_pending = query.filter(WalletTransaction.status == 'pending').count()

    transactions = query.order_by(
        WalletTransaction.created_at.desc()
    ).paginate(page=page, per_page=per_page, error_out=False)

    filtered_bank_transactions = []
    bank_error = None
    normalized_description = description.upper() if description else ''

    if check_bank:
        matching_transactions = query.with_entities(
            WalletTransaction.description,
            WalletTransaction.amount
        ).all()
        matching_pairs = [
            ((tx_description or '').strip().upper(), float(tx_amount or 0))
            for tx_description, tx_amount in matching_transactions
            if tx_description
        ]

        bank_transactions, bank_error = _fetch_mb_bank_history()

        # Bổ sung mã tham chiếu cho các giao dịch đã completed nhưng chưa có mã
        # (vd: admin duyệt tay trước khi bank cập nhật, hoặc duyệt tay không kèm mã).
        if bank_transactions:
            from routes.wallet import _bank_ref_used_by_other
            missing_ref_transactions = query.filter(
                WalletTransaction.status == 'completed',
                or_(
                    WalletTransaction.transaction_ref.is_(None),
                    WalletTransaction.transaction_ref == ''
                )
            ).all()
            backfilled = 0
            for local_tx in missing_ref_transactions:
                matched = check_bank_transaction(
                    local_tx.description,
                    local_tx.amount,
                    bank_transactions=bank_transactions,
                    exclude_transaction_id=local_tx.id,
                    min_created_at=local_tx.created_at,
                )
                if matched:
                    ref = _get_bank_transaction_ref(matched)
                    if ref and not _bank_ref_used_by_other(ref, local_tx.id):
                        local_tx.transaction_ref = str(ref)[:100]
                        backfilled += 1
            if backfilled:
                try:
                    db.session.commit()
                except Exception:
                    db.session.rollback()

        for bank_transaction in bank_transactions:
            add_description = (bank_transaction.get('addDescription') or '').strip().upper()

            credit_amount = _parse_bank_amount(bank_transaction.get('creditAmount'))

            if normalized_description and normalized_description not in add_description:
                continue

            if amount_value is not None and credit_amount != amount_value:
                continue

            if matching_pairs:
                matched_local_transaction = any(
                    local_description in add_description and credit_amount == local_amount
                    for local_description, local_amount in matching_pairs
                )
                if not matched_local_transaction:
                    continue

            bank_transaction_dt = _parse_bank_transaction_datetime(bank_transaction)
            if date_from and bank_transaction_dt:
                try:
                    date_from_obj = datetime.strptime(date_from, '%Y-%m-%d')
                    if bank_transaction_dt < date_from_obj:
                        continue
                except ValueError:
                    pass

            if date_to and bank_transaction_dt:
                try:
                    date_to_obj = datetime.strptime(date_to, '%Y-%m-%d') + timedelta(days=1)
                    if bank_transaction_dt >= date_to_obj:
                        continue
                except ValueError:
                    pass

            filtered_bank_transactions.append(bank_transaction)

    return render_template('admin/deposits.html',
                           transactions=transactions,
                           per_page=per_page,
                           total_transactions=total_transactions,
                           total_completed=total_completed,
                           total_completed_amount=total_completed_amount,
                           total_pending=total_pending,
                           date_from=date_from,
                           date_to=date_to,
                           user_query=user_query,
                           description=description,
                           amount=amount_raw,
                           bonus_tiers=get_deposit_bonus_tiers(),
                           bank_transactions=filtered_bank_transactions,
                           bank_error=bank_error)


@admin_bp.route('/deposits/<int:transaction_id>/mark-received', methods=['POST'])
@login_required
@admin_required
def mark_deposit_received(transaction_id):
    """Admin cập nhật thủ công trạng thái giao dịch nạp tiền"""
    from routes.wallet import (
        complete_wallet_transaction,
        set_uncredited_transaction_status,
        find_matching_bank_ref_for_manual_approval,
    )

    redirect_url = safe_redirect_target(request.referrer, fallback=url_for('admin.deposits'), same_host=request.host)
    manual_action = request.form.get('manual_action')
    if manual_action not in ['received', 'rejected']:
        flash('Thao tác cập nhật không hợp lệ.', 'warning')
        return redirect(redirect_url)

    transaction = WalletTransaction.query.get_or_404(transaction_id)

    if not transaction.user:
        flash('Không tìm thấy người dùng của giao dịch này.', 'danger')
        return redirect(redirect_url)

    if transaction.credited or transaction.status == 'completed':
        flash('Giao dịch này đã được cộng tiền trước đó.', 'warning')
        return redirect(redirect_url)

    if transaction.status not in ['pending', 'expired']:
        flash('Chỉ có thể cập nhật tay giao dịch đang chờ hoặc đã hết hạn.', 'warning')
        return redirect(redirect_url)

    target_username = transaction.user.username
    target_user_id = transaction.user_id
    tx_id = transaction.id
    tx_code = transaction.transaction_code
    tx_amount = transaction.amount

    if manual_action == 'rejected':
        try:
            if not set_uncredited_transaction_status(transaction, 'cancelled'):
                db.session.rollback()
                flash('Giao dịch này đã được xử lý.', 'warning')
                return redirect(redirect_url)
            db.session.commit()
        except Exception:
            db.session.rollback()
            flash('Đã xảy ra lỗi khi cập nhật giao dịch nạp tiền.', 'danger')
            return redirect(redirect_url)

        write_audit_log(
            action='wallet.deposit_reject_manual',
            action_label='Admin từ chối nạp tiền thủ công',
            target_type='wallet',
            target_id=tx_id,
            target_label=tx_code,
            status='info',
            metadata={
                'amount': tx_amount,
                'transaction_code': tx_code,
                'user_id': target_user_id,
                'username': target_username,
            },
        )
        flash(f'Đã từ chối giao dịch nạp của {target_username}.', 'info')
        return redirect(redirect_url)

    matched_ref, ref_conflict = find_matching_bank_ref_for_manual_approval(transaction)
    if ref_conflict:
        flash(
            f'Giao dịch ngân hàng tương ứng ({matched_ref}) đã được dùng để cộng tiền cho một đơn nạp khác. Không thể duyệt trùng.',
            'danger',
        )
        return redirect(redirect_url)

    try:
        completion = complete_wallet_transaction(
            transaction,
            source='manual',
            transaction_ref=matched_ref,
        )
        if not completion:
            db.session.rollback()
            flash('Không thể cập nhật giao dịch này (có thể đã được xử lý hoặc trùng mã tham chiếu).', 'warning')
            return redirect(redirect_url)
        db.session.commit()
    except Exception:
        db.session.rollback()
        flash('Đã xảy ra lỗi khi cập nhật giao dịch nạp tiền.', 'danger')
        return redirect(redirect_url)

    write_audit_log(
        action='wallet.deposit_approve_manual',
        action_label='Admin xác nhận nạp tiền thủ công',
        target_type='wallet',
        target_id=tx_id,
        target_label=tx_code,
        status='success',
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
            'user_id': target_user_id,
            'username': target_username,
        },
    )
    if completion['bonus_amount']:
        flash(
            f"Đã cộng {int(completion['total_credited']):,}đ (gồm khuyến mãi {int(completion['bonus_amount']):,}đ) cho {target_username}.".replace(',', '.'),
            'success'
        )
    else:
        flash(f'Đã cộng {int(tx_amount):,}đ cho {target_username}.'.replace(',', '.'), 'success')

    return redirect(redirect_url)


@admin_bp.route('/orders/<int:order_id>/update-cost', methods=['POST'])
@login_required
@admin_required
def update_order_item_cost(order_id):
    """Cập nhật chi phí cho từng order item (admin sửa thủ công)"""
    from sqlalchemy.orm import joinedload

    order = Order.query.get_or_404(order_id)
    items = OrderItem.query.filter_by(order_id=order_id).all()

    updated_count = 0
    try:
        for item in items:
            new_cost_key = f'item_cost_{item.id}'
            new_cost_str = request.form.get(new_cost_key, '').strip()
            if new_cost_str:
                try:
                    new_cost = float(new_cost_str)
                    if new_cost < 0:
                        new_cost = 0
                    item.cost_price = new_cost
                    # Admin sửa thủ công -> đánh dấu đã snapshot để báo cáo nhận diện
                    item.cost_snapshot = True
                    updated_count += 1
                except ValueError:
                    continue

        db.session.commit()
        flash(f'Đã cập nhật chi phí cho {updated_count} sản phẩm trong đơn {order.order_code}.', 'success')
    except Exception as e:
        db.session.rollback()
        flash(f'Lỗi khi cập nhật: {str(e)}', 'danger')

    return redirect(url_for('admin.order_detail', order_id=order_id))


@admin_bp.route('/orders/bulk-update-cost-by-day', methods=['POST'])
@login_required
@admin_required
def bulk_update_cost_by_day():
    """Cập nhật đồng loạt chi phí theo loại + 1 ngày cho đơn bán và acc die."""
    date_from_str = (request.form.get('date_from') or '').strip()
    date_to_str = (request.form.get('date_to') or '').strip()
    product_id = request.form.get('product_id', type=int)
    new_cost_raw = (request.form.get('cost_price') or '').strip()
    order_code_query = (request.form.get('order_code') or '').strip()
    user_query = (request.form.get('user') or '').strip()
    chart_range = (request.form.get('chart_range') or '10d').strip()
    per_page = request.form.get('per_page', 10, type=int)

    redirect_kwargs = {
        'date_from': date_from_str,
        'date_to': date_to_str,
        'order_code': order_code_query,
        'user': user_query,
        'chart_range': chart_range,
        'per_page': per_page,
    }

    if not date_from_str or not date_to_str or date_from_str != date_to_str:
        flash('Chỉ được sửa đồng loạt khi đang lọc đúng 1 ngày.', 'warning')
        return redirect(url_for('admin.orders', **redirect_kwargs))

    try:
        selected_day = datetime.strptime(date_from_str, '%Y-%m-%d').date()
    except ValueError:
        flash('Ngày lọc không hợp lệ.', 'warning')
        return redirect(url_for('admin.orders', **redirect_kwargs))

    if not product_id:
        flash('Vui lòng chọn loại tài khoản.', 'warning')
        return redirect(url_for('admin.orders', **redirect_kwargs))

    product = Product.query.filter_by(id=product_id, is_deleted=False).first()
    if product is None:
        flash('Loại tài khoản không tồn tại hoặc đã bị xóa.', 'warning')
        return redirect(url_for('admin.orders', **redirect_kwargs))

    if not new_cost_raw:
        flash('Vui lòng nhập chi phí mới / 1 acc.', 'warning')
        return redirect(url_for('admin.orders', **redirect_kwargs))

    normalized_cost = new_cost_raw.replace('.', '').replace(',', '').strip()
    try:
        new_cost = float(normalized_cost)
    except ValueError:
        flash('Chi phí mới không hợp lệ.', 'warning')
        return redirect(url_for('admin.orders', **redirect_kwargs))

    if new_cost < 0:
        new_cost = 0

    start_utc, end_utc = vn_date_range_to_utc(selected_day, selected_day)
    preorder_exclude = or_(
        Order.is_preorder.is_(False),
        Order.is_preorder.is_(None),
        Order.preorder_status != 'waiting',
    )

    order_items = OrderItem.query.join(Order).filter(
        preorder_exclude,
        OrderItem.product_id == product_id,
        Order.created_at >= start_utc,
        Order.created_at < end_utc,
    ).all()

    dead_items = AccountItem.query.filter(
        AccountItem.product_id == product_id,
        AccountItem.is_deleted.is_(True),
        AccountItem.live_status == 'die',
        AccountItem.deleted_at.isnot(None),
        AccountItem.deleted_at >= start_utc,
        AccountItem.deleted_at < end_utc,
    ).all()

    if not order_items and not dead_items:
        flash('Không có dữ liệu khớp loại tài khoản và ngày đã chọn để cập nhật.', 'warning')
        return redirect(url_for('admin.orders', **redirect_kwargs))

    order_updates = 0
    dead_updates = 0
    old_order_costs = []
    old_dead_costs = []

    try:
        for item in order_items:
            old_order_costs.append(float(item.cost_price or 0))
            item.cost_price = new_cost
            item.cost_snapshot = True
            order_updates += 1

        for item in dead_items:
            old_dead_costs.append(float(item.cost_price or 0))
            item.cost_price = new_cost
            dead_updates += 1

        db.session.commit()

        write_audit_log(
            action='order.bulk_cost_update_by_day',
            action_label='Sửa chi phí đồng loạt theo ngày',
            target_type='product',
            target_id=str(product.id),
            target_label=product.name,
            status='success',
            metadata={
                'selected_day': date_from_str,
                'product_id': product.id,
                'product_name': product.name,
                'new_cost': int(new_cost),
                'old_order_costs': sorted({int(v) for v in old_order_costs}),
                'old_dead_costs': sorted({int(v) for v in old_dead_costs}),
                'order_items_updated': order_updates,
                'dead_items_updated': dead_updates,
            },
            message=(
                f'Cập nhật cost {product.name} ngày {date_from_str}: '
                f'{order_updates} dòng đơn bán, {dead_updates} acc die.'
            ),
        )

        flash(
            f'Đã cập nhật chi phí {int(new_cost):,}đ/acc cho {product.name} ngày {date_from_str}: '
            f'{order_updates} dòng đơn bán, {dead_updates} acc die.'.replace(',', '.'),
            'success'
        )
    except Exception as e:
        db.session.rollback()
        flash(f'Lỗi khi cập nhật chi phí đồng loạt: {str(e)}', 'danger')

    return redirect(url_for('admin.orders', **redirect_kwargs))


@admin_bp.route('/orders/export-txt')
@login_required
@admin_required
def export_orders_txt():
    """Tải toàn bộ đơn hàng (kèm đơn đặt trước) gộp vào 1 file .txt."""
    from sqlalchemy.orm import joinedload

    date_args = request.args
    start_utc, end_utc, date_from_str, date_to_str = _parse_date_range_filter(date_args)

    query = Order.query.options(joinedload(Order.items), joinedload(Order.user))
    if start_utc:
        query = query.filter(Order.created_at >= start_utc)
    if end_utc:
        query = query.filter(Order.created_at < end_utc)

    orders_list = query.order_by(Order.created_at.asc()).all()

    lines = [
        '=' * 78,
        'NGUYENMMO SHOP - TOAN BO DON HANG',
        f'So luong don: {len(orders_list)}',
    ]
    if date_from_str or date_to_str:
        lines.append(f'Khoang loc (gio VN): {date_from_str or "..."} -> {date_to_str or "..."}')
    lines.append(f'Thoi diem xuat: {_fmt_vn(utc_now())}')
    lines.append('=' * 78)
    lines.append('')

    total_revenue = 0
    total_cost = 0
    for order in orders_list:
        financials = calculate_order_financials(order)
        total_revenue += int(order.total_amount or 0)
        total_cost += int(financials['cost'])

        username = getattr(order.user, 'username', None) or f'User#{order.user_id}'
        status_label = _order_status_label_vn(order.status)
        if order.is_preorder:
            status_label = f'{status_label} [DAT TRUOC: {order.preorder_status or "waiting"}]'

        lines.append('-' * 78)
        lines.append(
            f'{order.order_code} | {order.id} | {_fmt_vn(order.created_at)} | {status_label} | {username}'
        )
        lines.append(
            f'  Thanh tien: {_fmt_money_vn(order.total_amount)} | '
            f'Chi phi: {_fmt_money_vn(financials["cost"])} | '
            f'Loi nhuan: {_fmt_money_vn(financials["profit"])}'
        )
        if order.discount_code:
            lines.append(
                f'  Ma giam gia: {order.discount_code} '
                f'(-{_fmt_money_vn(order.discount_amount)} | truoc giam: {_fmt_money_vn(order.total_before_discount)})'
            )
        if getattr(order, 'note', None):
            lines.append(f'  Ghi chu: {order.note}')
        for item in order.items:
            unit_price = int(item.price_at_purchase or 0)
            lines.append(
                f'  - {item.product_name} x{item.quantity} | don gia {_fmt_money_vn(unit_price)}'
                f' | thanh {_fmt_money_vn(unit_price * (item.quantity or 0))}'
            )
            accounts = [acc.account_data for acc in item.accounts if getattr(acc, 'account_data', None)]
            for account_data in accounts:
                lines.append(f'      + {account_data}')
        lines.append('')

    lines.append('=' * 78)
    lines.append(f'TONG KET: {_fmt_money_vn(total_revenue)} doanh thu | {_fmt_money_vn(total_cost)} chi phi | '
                 f'{_fmt_money_vn(total_revenue - total_cost)} loi nhuan')
    lines.append('=' * 78)

    content = '\n'.join(lines)
    filename = f"don-hang_{datetime.now(VN_TZ).strftime('%Y%m%d_%H%M') if VN_TZ else datetime.now().strftime('%Y%m%d_%H%M')}.txt"
    return Response(
        content.encode('utf-8'),
        mimetype='text/plain; charset=utf-8',
        headers={'Content-Disposition': f'attachment; filename="{filename}"'},
    )


@admin_bp.route('/catalog/sold-accounts/export-txt')
@login_required
@admin_required
def export_sold_accounts_txt():
    """Tải toàn bộ tài khoản đã bán trong tab Thùng rác."""
    sold_accounts = AccountItem.query.options(
        joinedload(AccountItem.product)
    ).filter_by(is_sold=True).order_by(AccountItem.id.desc()).all()

    lines = [
        account.account_data
        for account in sold_accounts
        if account.account_data
    ]

    content = '\n'.join(lines)
    timestamp = datetime.now(VN_TZ).strftime('%Y%m%d_%H%M') if VN_TZ else datetime.now().strftime('%Y%m%d_%H%M')
    filename = f'tai-khoan-da-ban_{timestamp}.txt'
    return Response(
        content.encode('utf-8'),
        mimetype='text/plain; charset=utf-8',
        headers={'Content-Disposition': f'attachment; filename="{filename}"'},
    )


@admin_bp.route('/orders/delete-history', methods=['POST'])
@login_required
@admin_required
def delete_orders_history():
    """Xóa toàn bộ lịch sử đơn hàng theo khoảng ngày (giờ VN) hoặc xóa tất cả."""
    confirm_text = (request.form.get('confirm_text') or '').strip()
    delete_all = request.form.get('delete_all') == '1'
    start_utc, end_utc, date_from_str, date_to_str = _parse_date_range_filter(request.form)

    if delete_all:
        if confirm_text != 'XOA TAT CA':
            flash('Gõ đúng "XOA TAT CA" để xác nhận xóa toàn bộ lịch sử đơn hàng.', 'warning')
            return redirect(url_for('admin.orders'))
        target_query = Order.query
        scope_label = 'toàn bộ'
    else:
        if not start_utc and not end_utc:
            flash('Vui lòng chọn ít nhất 1 mốc ngày, hoặc tích chọn "Xóa tất cả".', 'warning')
            return redirect(url_for('admin.orders'))
        target_query = Order.query
        if start_utc:
            target_query = target_query.filter(Order.created_at >= start_utc)
        if end_utc:
            target_query = target_query.filter(Order.created_at < end_utc)
        scope_label = f'{date_from_str or "..."} -> {date_to_str or "..."} (giờ VN)'

    orders_to_delete = target_query.all()
    if not orders_to_delete:
        flash(f'Không có đơn hàng nào trong khoảng đã chọn ({scope_label}).', 'warning')
        return redirect(url_for('admin.orders'))

    order_ids = [o.id for o in orders_to_delete]
    item_ids = [item.id for order in orders_to_delete for item in order.items]

    try:
        if item_ids:
            # Giữ lại bản ghi kho: tách liên kết khỏi đơn bị xóa thay vì xóa acc.
            AccountItem.query.filter(
                AccountItem.order_item_id.in_(item_ids)
            ).update({'order_item_id': None}, synchronize_session=False)
            # Xóa snapshot giao hàng theo kho riêng (FK trỏ tới order_items).
            db.session.query(PrivateAccountDelivery).filter(
                PrivateAccountDelivery.order_item_id.in_(item_ids)
            ).delete(synchronize_session=False)

        db.session.query(OrderItem).filter(
            OrderItem.order_id.in_(order_ids)
        ).delete(synchronize_session=False)
        deleted_orders = db.session.query(Order).filter(
            Order.id.in_(order_ids)
        ).delete(synchronize_session=False)
        db.session.commit()
    except Exception as e:
        db.session.rollback()
        flash(f'Lỗi khi xóa lịch sử đơn hàng: {str(e)}', 'danger')
        return redirect(url_for('admin.orders'))

    write_audit_log(
        action='order.history_delete',
        action_label='Xóa lịch sử đơn hàng',
        target_type='order',
        target_label=scope_label,
        message=f'Xóa {deleted_orders} đơn hàng ({scope_label}). {len(item_ids)} dòng sản phẩm đã tách khỏi kho.',
        metadata={'scope': scope_label, 'delete_all': delete_all, 'orders': deleted_orders},
    )
    flash(f'Đã xóa {deleted_orders} đơn hàng ({scope_label}).', 'success')
    return redirect(url_for('admin.orders'))


@admin_bp.route('/deposits/delete-history', methods=['POST'])
@login_required
@admin_required
def delete_deposits_history():
    """Xóa lịch sử nạp tiền theo khoảng ngày (giờ VN) hoặc xóa tất cả."""
    confirm_text = (request.form.get('confirm_text') or '').strip()
    delete_all = request.form.get('delete_all') == '1'
    start_utc, end_utc, date_from_str, date_to_str = _parse_date_range_filter(request.form)

    if delete_all:
        if confirm_text != 'XOA TAT CA':
            flash('Gõ đúng "XOA TAT CA" để xác nhận xóa toàn bộ lịch sử nạp.', 'warning')
            return redirect(url_for('admin.deposits'))
        target_query = WalletTransaction.query
        scope_label = 'toàn bộ'
    else:
        if not start_utc and not end_utc:
            flash('Vui lòng chọn ít nhất 1 mốc ngày, hoặc tích chọn "Xóa tất cả".', 'warning')
            return redirect(url_for('admin.deposits'))
        target_query = WalletTransaction.query
        if start_utc:
            target_query = target_query.filter(WalletTransaction.created_at >= start_utc)
        if end_utc:
            target_query = target_query.filter(WalletTransaction.created_at < end_utc)
        scope_label = f'{date_from_str or "..."} -> {date_to_str or "..."} (giờ VN)'

    # Giữ lại giao dịch đã cộng tiền trong 72h gần nhất để không xóa mất transaction_ref chống cộng trùng.
    protect_cutoff = utc_now() - timedelta(hours=72)
    safe_target_query = target_query.filter(
        or_(
            WalletTransaction.credited.is_(False),
            WalletTransaction.credited.is_(None),
            WalletTransaction.created_at < protect_cutoff,
        )
    )
    target_ids = [row_id for (row_id,) in safe_target_query.with_entities(WalletTransaction.id).all()]
    if not target_ids:
        flash(
            f'Không có giao dịch nạp nào được phép xóa trong khoảng đã chọn ({scope_label}); giao dịch đã cộng trong 72 giờ gần nhất luôn được giữ để chống cộng trùng.',
            'warning',
        )
        return redirect(url_for('admin.deposits'))

    try:
        from telegram_bot.models import TelegramTopup
        TelegramTopup.query.filter(TelegramTopup.wallet_tx_id.in_(target_ids)).delete(synchronize_session=False)
    except Exception:
        pass

    try:
        deleted = WalletTransaction.query.filter(WalletTransaction.id.in_(target_ids)).delete(synchronize_session=False)
        db.session.commit()
    except Exception as e:
        db.session.rollback()
        flash(f'Lỗi khi xóa lịch sử nạp: {str(e)}', 'danger')
        return redirect(url_for('admin.deposits'))

    write_audit_log(
        action='deposit.history_delete',
        action_label='Xóa lịch sử nạp tiền',
        target_type='wallet_transaction',
        target_label=scope_label,
        message=f'Xóa {deleted} giao dịch nạp ({scope_label}). Số dư ví đã ghi có trước đó không bị trừ lại.',
        metadata={'scope': scope_label, 'delete_all': delete_all, 'transactions': deleted},
    )
    flash(
        f'Đã xóa {deleted} giao dịch nạp ({scope_label}). Lưu ý: số dư ví đã cộng trước đó không bị trừ lại.',
        'success',
    )
    return redirect(url_for('admin.deposits'))


@admin_bp.route('/orders/<int:order_id>/backfill-cost', methods=['POST'])
@login_required
@admin_required
def backfill_order_item_cost(order_id):
    """
    Backfill chi phí cho các OrderItem trong đơn đang thiếu cost_snapshot.
    - Mỗi item lấy chi phí từ đúng Product của item đó (theo product_id, fallback theo product_name).
    - KHÔNG ghi đè item đã có cost_snapshot=True.
    - Item không match được Product sẽ giữ cost_snapshot=False và được log.
    """
    from sqlalchemy.orm import joinedload

    order = Order.query.get_or_404(order_id)
    items = OrderItem.query.filter_by(order_id=order_id).all()

    filled_count = 0
    skipped_existing = 0
    unmatched = []

    try:
        for item in items:
            # Không ghi đè item đã snapshot
            if item.cost_snapshot:
                skipped_existing += 1
                continue

            product = None
            # 1. Ưu tiên tìm theo product_id
            if item.product_id is not None:
                product = Product.query.get(item.product_id)

            # 2. Fallback: match chính xác theo product_name (chỉ product chưa xóa)
            if product is None and item.product_name:
                product = Product.query.filter_by(
                    name=item.product_name, is_deleted=False
                ).first()

            if product is None:
                unmatched.append({
                    'item_id': item.id,
                    'product_id': item.product_id,
                    'product_name': item.product_name,
                })
                continue

            # Lấy đúng cost của Product đó - KHÔNG nhân, chỉ gán unit cost
            unit_cost = float(product.cost_price or 0)
            item.cost_price = unit_cost
            item.cost_snapshot = True
            filled_count += 1

        db.session.commit()

        # Ghi audit log cho thao tác backfill
        write_audit_log(
            action='order.cost_backfill',
            action_label='Backfill chi phí đơn hàng',
            target_type='order',
            target_id=order.id,
            target_label=order.order_code,
            status='success',
            metadata={
                'order_id': order.id,
                'order_code': order.order_code,
                'filled_count': filled_count,
                'skipped_existing': skipped_existing,
                'unmatched_count': len(unmatched),
                'unmatched_items': unmatched,
            },
        )

        if filled_count == 0 and skipped_existing > 0:
            flash(f'Đơn {order.order_code}: tất cả {skipped_existing} sản phẩm đã có chi phí, không cần backfill.', 'info')
        else:
            msg = f'Đã backfill chi phí cho {filled_count} sản phẩm trong đơn {order.order_code}.'
            if skipped_existing:
                msg += f' Bỏ qua {skipped_existing} sản phẩm đã có chi phí.'
            if unmatched:
                msg += f' {len(unmatched)} sản phẩm không tìm được Product -> giữ cost "—".'
                # Log chi tiết các item không match được
                for u in unmatched:
                    print(f'[BACKFILL WARN] order_id={order.id} item_id={u["item_id"]} '
                          f'product_id={u["product_id"]} product_name={u["product_name"]!r}')
            flash(msg, 'success' if filled_count else 'warning')
    except Exception as e:
        db.session.rollback()
        flash(f'Lỗi khi backfill: {str(e)}', 'danger')

    return redirect(url_for('admin.order_detail', order_id=order_id))


@admin_bp.route('/orders/<int:order_id>')
@login_required
@admin_required
def order_detail(order_id):
    """Chi tiết đơn hàng"""
    from sqlalchemy.orm import joinedload
    order = Order.query.options(
        joinedload(Order.items).joinedload(OrderItem.product)
    ).get_or_404(order_id)
    # Tính số item còn thiếu cost_snapshot để hiển thị nút Backfill
    items_missing_cost = sum(
        1 for it in order.items if not getattr(it, 'cost_snapshot', False)
    )
    needs_backfill = items_missing_cost > 0
    write_audit_log(
        action='order.view',
        action_label='Xem chi tiết đơn hàng',
        target_type='order',
        target_id=order.id,
        target_label=order.order_code,
        status='info',
        metadata={'order_id': order.id, 'order_code': order.order_code},
    )
    return render_template('admin/order_detail.html',
                           order=order,
                           items_missing_cost=items_missing_cost,
                           needs_backfill=needs_backfill)


@admin_bp.route('/orders/update-status/<int:order_id>', methods=['POST'])
@login_required
@admin_required
def update_order_status(order_id):
    """Cập nhật trạng thái đơn hàng"""
    from forms import OrderStatusForm
    order = Order.query.get_or_404(order_id)
    form = OrderStatusForm()

    if form.validate_on_submit():
        old_status = order.status
        new_status = form.status.data
        if old_status == 'cancelled' and new_status != 'cancelled':
            flash('Không thể mở lại đơn hàng đã hủy/đã hoàn tiền.', 'warning')
            return redirect(url_for('admin.order_detail', order_id=order_id))
        order.status = new_status
        try:
            db.session.commit()
            flash(f'Đã cập nhật trạng thái đơn hàng "{order.order_code}".', 'success')
            write_audit_log(
                action='order.update_status',
                action_label='Cập nhật trạng thái đơn hàng',
                target_type='order',
                target_id=order.id,
                target_label=order.order_code,
                status='success',
                metadata={
                    'order_id': order.id,
                    'order_code': order.order_code,
                    'old_status': old_status,
                    'new_status': order.status,
                },
            )
        except Exception as e:
            db.session.rollback()
            write_audit_log(
                action='order.update_status',
                action_label='Cập nhật trạng thái đơn hàng thất bại',
                target_type='order',
                target_id=order.id,
                target_label=order.order_code,
                status='failed',
                message=str(e)[:200],
            )
            flash('Đã xảy ra lỗi.', 'danger')

    return redirect(url_for('admin.order_detail', order_id=order_id))


@admin_bp.route('/orders/<int:order_id>/preorder-refund', methods=['POST'])
@login_required
@admin_required
def preorder_refund(order_id):
    """Huỷ & hoàn tiền phần CHƯA giao của đơn đặt trước, cộng lại số dư khách."""
    from api import refund_preorder_remaining
    order = Order.query.get_or_404(order_id)

    if not order.is_preorder:
        flash('Đơn này không phải đơn đặt trước.', 'warning')
        return redirect(url_for('admin.order_detail', order_id=order_id))

    if order.status == 'cancelled' or order.preorder_status != 'waiting':
        flash('Chỉ có thể hoàn tiền đơn đặt trước đang chờ giao.', 'warning')
        return redirect(url_for('admin.order_detail', order_id=order_id))

    remaining_qty = order.preorder_remaining_qty
    if remaining_qty <= 0:
        flash('Đơn đã giao đủ, không còn phần nào để hoàn.', 'warning')
        return redirect(url_for('admin.order_detail', order_id=order_id))

    try:
        refund_amount = refund_preorder_remaining(order)
        if refund_amount <= 0:
            db.session.rollback()
            flash('Đơn đặt trước đã được xử lý trước đó hoặc không còn phần để hoàn.', 'warning')
            return redirect(url_for('admin.order_detail', order_id=order_id))
        db.session.commit()
        flash(
            f'Đã hoàn {int(refund_amount):,}đ ({remaining_qty} sản phẩm chưa giao) cho đơn {order.order_code}.'.replace(',', '.'),
            'success'
        )
        write_audit_log(
            action='order.preorder_refund',
            action_label='Hoàn tiền đơn đặt trước',
            target_type='order',
            target_id=order.id,
            target_label=order.order_code,
            status='success',
            metadata={
                'order_id': order.id,
                'order_code': order.order_code,
                'user_id': order.user_id,
                'refund_amount': refund_amount,
                'remaining_qty': remaining_qty,
            },
        )
    except Exception as e:
        db.session.rollback()
        write_audit_log(
            action='order.preorder_refund',
            action_label='Hoàn tiền đơn đặt trước thất bại',
            target_type='order',
            target_id=order.id,
            target_label=order.order_code,
            status='failed',
            message=str(e)[:200],
        )
        flash('Đã xảy ra lỗi khi hoàn tiền.', 'danger')

    return redirect(url_for('admin.order_detail', order_id=order_id))


@admin_bp.route('/orders/<int:order_id>/preorder-complete', methods=['POST'])
@login_required
@admin_required
def preorder_complete(order_id):
    """Hoàn thành đơn đặt trước: giao nốt từ kho nếu còn hàng, phần nào không đủ
    thì hoàn tiền phần đó cho khách. Nếu giao đủ -> tự động fulfilled."""
    order = Order.query.get_or_404(order_id)

    fallback_orders_url = url_for('admin.orders')
    if not order.is_preorder:
        flash('Đơn này không phải đơn đặt trước.', 'warning')
        return redirect(safe_redirect_target(request.referrer, fallback=fallback_orders_url, same_host=request.host))

    if order.status == 'cancelled' or order.preorder_status in ('fulfilled', 'refunded'):
        flash('Đơn đặt trước này đã được xử lý xong hoặc đã hủy.', 'warning')
        return redirect(safe_redirect_target(request.referrer, fallback=fallback_orders_url, same_host=request.host))

    from api import _lock_order_row
    _lock_order_row(order)
    if order.status == 'cancelled' or order.preorder_status != 'waiting':
        db.session.rollback()
        flash('Đơn đặt trước này đã được xử lý xong hoặc đã hủy.', 'warning')
        return redirect(safe_redirect_target(request.referrer, fallback=fallback_orders_url, same_host=request.host))

    if order.preorder_remaining_qty <= 0:
        order.preorder_status = 'fulfilled'
        try:
            db.session.commit()
            flash(f'Đơn {order.order_code} đã giao đủ, đánh dấu hoàn thành.', 'success')
        except Exception:
            db.session.rollback()
            flash('Đã xảy ra lỗi.', 'danger')
        return redirect(safe_redirect_target(request.referrer, fallback=fallback_orders_url, same_host=request.host))

    delivered_now = 0
    refunded_amount = 0
    remaining_after = order.preorder_remaining_qty
    try:
        # Giao nốt từ kho cho từng sản phẩm trong đơn (giao dần từng phần).
        product_ids = {it.product_id for it in order.items if it.product_id}
        for pid in product_ids:
            product = db.session.get(Product, pid)
            if product is not None:
                delivered_now += fulfill_preorders_for_product(product, commit=False)
        db.session.flush()

        # Sau khi giao nốt, phần nào vẫn thiếu -> hoàn tiền phần đó.
        # Riêng đơn "Liên hệ admin nhận đơn hàng": admin đã giao tay qua Telegram -> hoàn thành, KHÔNG hoàn tiền.
        remaining_after = order.preorder_remaining_qty
        manual_items = [it for it in order.items if it.product and it.product.contact_admin]
        manual_done = remaining_after > 0 and bool(manual_items) and len(manual_items) == len(order.items)
        if manual_done:
            for it in manual_items:
                it.cost_price = it.product.cost_price or 0
                it.cost_snapshot = True
            order.preorder_status = 'fulfilled'
            remaining_after = 0
        elif remaining_after > 0:
            refunded_amount = refund_preorder_remaining(order)
        else:
            order.preorder_status = 'fulfilled'

        db.session.commit()

        parts = []
        if delivered_now:
            parts.append(f'giao thêm {delivered_now} tài khoản')
        if refunded_amount > 0:
            parts.append(
                f'hoàn {int(refunded_amount):,}đ ({remaining_after} chưa đủ)'.replace(',', '.')
            )
        if manual_done:
            parts.append('đã giao tay (liên hệ admin)')
        detail = ', '.join(parts) if parts else 'không có thay đổi'
        flash(f'Hoàn thành đơn {order.order_code}: {detail}.', 'success')
        write_audit_log(
            action='order.preorder_complete',
            action_label='Hoàn thành đơn đặt trước',
            target_type='order',
            target_id=order.id,
            target_label=order.order_code,
            status='success',
            metadata={
                'order_id': order.id,
                'order_code': order.order_code,
                'delivered_now': delivered_now,
                'refunded_amount': refunded_amount,
                'remaining_after': remaining_after,
                'preorder_status': order.preorder_status,
            },
        )
    except Exception as e:
        db.session.rollback()
        write_audit_log(
            action='order.preorder_complete',
            action_label='Hoàn thành đơn đặt trước thất bại',
            target_type='order',
            target_id=order.id,
            target_label=order.order_code,
            status='failed',
            message=str(e)[:200],
        )
        flash('Đã xảy ra lỗi khi hoàn thành đơn.', 'danger')

    return redirect(safe_redirect_target(request.referrer, fallback=url_for('admin.orders'), same_host=request.host))


@admin_bp.route('/products/<int:product_id>/accounts/check-live', methods=['POST'])
@login_required
@admin_required
def check_accounts_live(product_id):
    """Check live UID và tự động chuyển tài khoản DIE vào thùng rác."""
    product = Product.query.get(product_id)
    if product and (product.category_check_live_enabled or product.category_check_oauth2_enabled):
        return jsonify({'error': 'Danh mục của sản phẩm đang bật kiểm tra tự động nên không thao tác check live riêng trong sản phẩm.'}), 400

    data = request.get_json() or {}
    uids = data.get('uids', [])

    if not uids:
        return jsonify({'error': 'Không có UID nào được gửi.'}), 400

    # Tra account từ UID trong phạm vi sản phẩm; những account đang hoạt động
    # trên trang chỉnh sửa mới cần được classify và trash.
    accounts = AccountItem.query.filter(
        AccountItem.product_id == product_id,
        AccountItem.is_deleted.is_(False),
        AccountItem.is_sold.is_(False),
    ).all()

    uid_set = {str(u).strip() for u in uids if str(u).strip()}
    matched = [acc for acc in accounts if extract_uid_from_account(acc.account_data) in uid_set]

    if not matched:
        return jsonify({'results': check_uids_live(uids), 'trashed_ids': [], 'available_stock': 0})

    classified = check_accounts_live_and_classify(matched)
    die_accounts = classified['die']
    live_accounts = classified['live']

    results = {}
    trashed_ids = []
    for acc in live_accounts:
        uid = extract_uid_from_account(acc.account_data)
        if uid:
            results[uid] = 'live'
    for acc in die_accounts:
        uid = extract_uid_from_account(acc.account_data)
        if uid:
            results[uid] = 'die'
        _trash_account(acc)
        trashed_ids.append(acc.id)

    product = Product.query.get(product_id)
    if product and trashed_ids:
        product.sync_stock()

    try:
        db.session.commit()
    except Exception:
        db.session.rollback()
        return jsonify({'error': 'Lỗi khi lưu kết quả check live.'}), 500

    if trashed_ids:
        write_audit_log(
            action='account.check_live_trash',
            action_label='Tự động chuyển DIE vào thùng rác',
            target_type='account',
            target_id=product_id,
            target_label=product.name if product else None,
            status='success',
            metadata={
                'product_id': product_id,
                'live': len(live_accounts),
                'die': len(die_accounts),
                'trashed': len(trashed_ids),
            },
        )

    return jsonify({
        'results': results,
        'trashed_ids': trashed_ids,
        'available_stock': product.available_stock if product else 0,
    })


@admin_bp.route('/products/<int:product_id>/accounts/check-oauth2', methods=['POST'])
@login_required
@admin_required
def check_accounts_oauth2(product_id):
    """Check OAuth2 Hotmail/Outlook theo danh sách account và chuyển DIE vào thùng rác."""
    product = Product.query.get(product_id)
    if not product or not product.category_check_oauth2_enabled:
        return jsonify({'error': 'Sản phẩm không thuộc danh mục bật Check OAuth2.'}), 400

    data = request.get_json(silent=True)
    raw_ids = data.get('account_ids') if isinstance(data, dict) else None
    if not isinstance(raw_ids, list) or not raw_ids or len(raw_ids) > OAUTH2_CHECK_BATCH_SIZE:
        return jsonify({'error': f'Mỗi lượt cần từ 1 đến {OAUTH2_CHECK_BATCH_SIZE} ID tài khoản.'}), 400
    if any(isinstance(value, bool) or not str(value).isascii() or not str(value).isdigit()
           or not 0 < int(value) <= 2147483647 for value in raw_ids):
        return jsonify({'error': 'ID tài khoản không hợp lệ.'}), 400
    account_ids = list(dict.fromkeys(int(value) for value in raw_ids))

    matched = AccountItem.query.filter(
        AccountItem.product_id == product_id,
        AccountItem.id.in_(account_ids),
        AccountItem.is_deleted.is_(False),
        AccountItem.is_sold.is_(False),
    ).all()

    if not matched:
        return jsonify({'results': {}, 'trashed_ids': [], 'available_stock': product.available_stock,
                        'counts': {'ok': 0, 'die': 0, 'error': 0, 'skipped': len(account_ids)}})

    classified = check_accounts_oauth2_and_classify(matched, force=True)
    live_accounts = classified['live']
    die_accounts = classified['die']
    live_ids = {acc.id for acc in live_accounts}
    die_ids = {acc.id for acc in die_accounts}

    results = {}
    trashed_ids = []
    for acc in matched:
        if acc.id in live_ids:
            results[str(acc.id)] = 'live'
        elif acc.id in die_ids:
            results[str(acc.id)] = 'die'
            _trash_account(acc)
            trashed_ids.append(acc.id)
        else:
            results[str(acc.id)] = 'unknown'

    if trashed_ids:
        product.sync_stock()

    try:
        db.session.commit()
    except Exception:
        db.session.rollback()
        return jsonify({'error': 'Lỗi khi lưu kết quả check Auth.'}), 500

    if trashed_ids:
        write_audit_log(
            action='account.check_oauth2_trash',
            action_label='Chuyển DIE OAuth2 vào thùng rác',
            target_type='account',
            target_id=product_id,
            target_label=product.name,
            status='success',
            metadata={
                'product_id': product_id,
                'live': len(live_accounts),
                'die': len(die_accounts),
                'trashed': len(trashed_ids),
            },
        )

    return jsonify({
        'results': results,
        'trashed_ids': trashed_ids,
        'available_stock': product.available_stock,
        'counts': {'ok': len(live_accounts), 'die': len(die_accounts),
                   'error': len(matched) - len(live_accounts) - len(die_accounts),
                   'skipped': len(account_ids) - len(matched)},
    })


# ==================== GLOBAL ACCOUNT MANAGEMENT ====================

@admin_bp.route('/accounts/bulk-delete', methods=['POST'])
@login_required
@admin_required
def admin_accounts_bulk_delete():
    """Chuyển hàng loạt tài khoản vào thùng rác"""
    account_ids_raw = request.form.getlist('account_ids')
    if not account_ids_raw:
        flash('Vui lòng chọn ít nhất một tài khoản để xóa.', 'warning')
        return redirect(url_for('admin.catalog', _anchor='products'))

    try:
        account_ids = [int(aid) for aid in account_ids_raw if str(aid).isdigit()]
    except (ValueError, TypeError):
        flash('Dữ liệu không hợp lệ.', 'danger')
        return redirect(url_for('admin.catalog', _anchor='products'))

    if not account_ids:
        flash('Vui lòng chọn ít nhất một tài khoản để xóa.', 'warning')
        return redirect(url_for('admin.catalog', _anchor='products'))

    accounts = AccountItem.query.filter(AccountItem.id.in_(account_ids)).all()

    if not accounts:
        flash('Không có tài khoản nào được chọn để xóa.', 'warning')
        return redirect(url_for('admin.catalog', _anchor='products'))

    active_accounts = [acc for acc in accounts if not acc.is_deleted]
    if not active_accounts:
        flash('Các tài khoản đã chọn đã ở trong thùng rác.', 'warning')
        return redirect(url_for('admin.catalog', _anchor='products'))

    product_ids = {acc.product_id for acc in active_accounts}

    try:
        for acc in active_accounts:
            _trash_account(acc)
        _sync_products_stock(product_ids)
        db.session.commit()
        flash(f'Đã chuyển {len(active_accounts)} tài khoản vào thùng rác.', 'success')
    except Exception:
        db.session.rollback()
        flash('Đã xảy ra lỗi khi chuyển tài khoản vào thùng rác.', 'danger')

    return redirect(url_for('admin.catalog', _anchor='products'))


@admin_bp.route('/accounts/bulk-restore', methods=['POST'])
@login_required
@admin_required
def admin_accounts_bulk_restore():
    """Khôi phục hàng loạt tài khoản từ thùng rác"""
    account_ids_raw = request.form.getlist('account_ids')
    if not account_ids_raw:
        flash('Vui lòng chọn ít nhất một tài khoản để khôi phục.', 'warning')
        return redirect(url_for('admin.catalog', _anchor='products'))

    try:
        account_ids = [int(aid) for aid in account_ids_raw if str(aid).isdigit()]
    except (ValueError, TypeError):
        flash('Dữ liệu không hợp lệ.', 'danger')
        return redirect(url_for('admin.catalog', _anchor='products'))

    if not account_ids:
        flash('Vui lòng chọn ít nhất một tài khoản để khôi phục.', 'warning')
        return redirect(url_for('admin.catalog', _anchor='products'))

    accounts = AccountItem.query.filter(AccountItem.id.in_(account_ids)).all()
    trash_accounts = [acc for acc in accounts if acc.is_deleted]

    if not trash_accounts:
        flash('Không có tài khoản nào trong thùng rác để khôi phục.', 'warning')
        return redirect(url_for('admin.catalog', _anchor='products'))

    product_ids = {acc.product_id for acc in trash_accounts}

    try:
        for acc in trash_accounts:
            _restore_account(acc)
        _sync_products_stock(product_ids)
        db.session.commit()
        flash(f'Đã khôi phục {len(trash_accounts)} tài khoản.', 'success')
    except Exception:
        db.session.rollback()
        flash('Đã xảy ra lỗi khi khôi phục tài khoản.', 'danger')

    return redirect(url_for('admin.catalog', _anchor='products'))


@admin_bp.route('/accounts/bulk-permanent-delete', methods=['POST'])
@login_required
@admin_required
def admin_accounts_bulk_permanent_delete():
    """Xóa vĩnh viễn hàng loạt tài khoản trong thùng rác"""
    account_ids = _parse_account_ids(request.form.getlist('account_ids'))
    if account_ids is None:
        flash('Dữ liệu không hợp lệ.', 'danger')
        return redirect(url_for('admin.catalog', _anchor='trash'))
    if not account_ids:
        flash('Vui lòng chọn ít nhất một tài khoản để xóa vĩnh viễn.', 'warning')
        return redirect(url_for('admin.catalog', _anchor='trash'))

    try:
        deleted = AccountItem.deletable_trash_query().filter(
            AccountItem.id.in_(account_ids),
        ).delete(synchronize_session=False)
        db.session.commit()
        flash(f'Đã xóa vĩnh viễn {deleted}/{len(account_ids)} tài khoản đã chọn. Tài khoản đã bán/giao được giữ lại.', 'success')
    except Exception:
        db.session.rollback()
        flash('Đã xảy ra lỗi khi xóa vĩnh viễn tài khoản.', 'danger')

    return redirect(url_for('admin.catalog', _anchor='trash'))


@admin_bp.route('/accounts/trash/delete-all', methods=['POST'])
@login_required
@admin_required
def admin_accounts_empty_trash():
    if request.form.get('confirm_delete_all') != '1':
        flash('Cần xác nhận trước khi xóa toàn bộ thùng rác.', 'warning')
        return redirect(url_for('admin.catalog', _anchor='trash'))

    try:
        deleted = AccountItem.deletable_trash_query().delete(synchronize_session=False)
        db.session.commit()
        flash(f'Đã xóa vĩnh viễn {deleted} tài khoản trong thùng rác. Tài khoản đã bán/giao được giữ lại.', 'success')
    except Exception:
        db.session.rollback()
        flash('Đã xảy ra lỗi khi dọn thùng rác.', 'danger')

    return redirect(url_for('admin.catalog', _anchor='trash'))


@admin_bp.route('/accounts/bulk-move', methods=['POST'])
@login_required
@admin_required
def admin_accounts_bulk_move():
    """Chuyển hàng loạt tài khoản sang sản phẩm khác"""
    account_ids_raw = request.form.getlist('account_ids')
    target_product_id = request.form.get('target_product_id', type=int)

    if not account_ids_raw:
        flash('Vui lòng chọn ít nhất một tài khoản để chuyển.', 'warning')
        return redirect(url_for('admin.catalog', _anchor='products'))

    if not target_product_id:
        flash('Vui lòng chọn sản phẩm đích.', 'warning')
        return redirect(url_for('admin.catalog', _anchor='products'))

    target_product = Product.query.get(target_product_id)
    if not target_product:
        flash('Sản phẩm đích không tồn tại.', 'danger')
        return redirect(url_for('admin.catalog', _anchor='products'))

    try:
        account_ids = [int(aid) for aid in account_ids_raw if str(aid).isdigit()]
    except (ValueError, TypeError):
        flash('Dữ liệu không hợp lệ.', 'danger')
        return redirect(url_for('admin.catalog', _anchor='products'))

    if not account_ids:
        flash('Vui lòng chọn ít nhất một tài khoản để chuyển.', 'warning')
        return redirect(url_for('admin.catalog', _anchor='products'))

    accounts = AccountItem.query.filter(AccountItem.id.in_(account_ids)).all()
    if not accounts:
        flash('Không tìm thấy tài khoản nào được chọn.', 'warning')
        return redirect(url_for('admin.catalog', _anchor='products'))

    sold_accounts = [acc for acc in accounts if acc.is_sold]
    if sold_accounts:
        flash('Không thể chuyển tài khoản đã bán trong Thùng rác.', 'danger')
        return redirect(url_for('admin.catalog', _anchor='products'))

    movable_accounts = [acc for acc in accounts if not acc.is_sold and not acc.is_deleted]
    if not movable_accounts:
        flash('Không có tài khoản nào có thể chuyển (tài khoản đã bán hoặc đang ở thùng rác sẽ được bỏ qua).', 'warning')
        return redirect(url_for('admin.catalog', _anchor='products'))

    count = 0
    old_product_ids = set()
    for acc in movable_accounts:
        if acc.product_id != target_product_id:
            old_product_ids.add(acc.product_id)
            acc.product_id = target_product_id
            count += 1

    # Cập nhật tồn kho sản phẩm nguồn
    for old_pid in old_product_ids:
        product = Product.query.get(old_pid)
        if product:
            product.sync_stock()
    target_product.sync_stock()

    try:
        db.session.commit()
        skipped = len(accounts) - len(movable_accounts)
        message = f'Đã chuyển {count} tài khoản sang sản phẩm "{target_product.name}".'
        if skipped > 0:
            message += f' Bỏ qua {skipped} tài khoản đã bán.'
        flash(message, 'success')
    except Exception:
        db.session.rollback()
        flash('Đã xảy ra lỗi khi chuyển tài khoản.', 'danger')

    return redirect(url_for('admin.catalog', _anchor='products'))


@admin_bp.route('/accounts/check-live', methods=['POST'])
@login_required
@admin_required
def admin_accounts_check_live():
    """Check live toàn bộ tài khoản từ nhiều sản phẩm"""
    data = request.get_json() or {}
    account_ids = data.get('account_ids', [])

    if not account_ids:
        return jsonify({'error': 'Không có tài khoản nào được gửi.'}), 400

    accounts = AccountItem.query.filter(AccountItem.id.in_(account_ids)).all()
    if not accounts:
        return jsonify({'error': 'Không tìm thấy tài khoản.'}), 404

    classified = check_accounts_live_and_classify(accounts)
    live_accounts = classified['live']
    die_accounts = classified['die']
    results = {}

    for acc in live_accounts:
        results[str(acc.id)] = 'live'

    affected_product_ids = set()
    for acc in die_accounts:
        results[str(acc.id)] = 'die'
        # Acc DIE chưa bán -> tự chuyển vào thùng rác để chi phí được cộng vào chi phí.
        if not acc.is_sold and not acc.is_deleted:
            _trash_account(acc)
            affected_product_ids.add(acc.product_id)

    _sync_products_stock(affected_product_ids)

    try:
        db.session.commit()
    except Exception:
        db.session.rollback()
        return jsonify({'error': 'Lỗi khi lưu kết quả.'}), 500

    # Ghi log tổng kết - KHÔNG log từng account/cookie
    try:
        # Gom theo product_id
        by_product = {}
        for acc in accounts:
            by_product.setdefault(acc.product_id, 0)
            by_product[acc.product_id] += 1
        write_audit_log(
            action='account.check_live',
            action_label='Check live tài khoản',
            target_type='account',
            status='success',
            metadata={
                'total': len(accounts),
                'live': len(live_accounts),
                'die': len(die_accounts),
                'product_ids': list(by_product.keys()),
                'count_per_product': by_product,
            },
        )
    except Exception:
        pass

    return jsonify({
        'success': True,
        'results': results,
        'live': len(live_accounts),
        'die': len(die_accounts),
        'checked': len(accounts)
    })


# ============================================================
# THỐNG KÊ TẠO ACC
# ============================================================

def _compute_ip_quality_stats(trial_samples, good_rate_percent):
    """Đọc checkip.txt, gom theo từng IP, phân loại GOOD/BAD/TRIAL.

    - GOOD: total >= trial_samples và live_rate > good_rate_percent
    - BAD:  total >= trial_samples và live_rate <= good_rate_percent
    - TRIAL: total < trial_samples (chưa đủ mẫu)
    Ngưỡng % lấy từ cấu hình admin nên đổi % là số liệu đổi theo.
    """
    from utils.ip_quality import compute_ip_quality_stats
    return compute_ip_quality_stats(trial_samples, good_rate_percent)


@admin_bp.route('/creation-stats')
@login_required
@admin_required
def creation_stats():
    rows = CreationMachineStat.query.order_by(
        CreationMachineStat.machine_name.asc(),
        CreationMachineStat.slot_name.asc(),
    ).all()

    def _fmt_secs(secs):
        if secs is None:
            return '—'
        try:
            s = max(0, int(float(secs)))
        except (TypeError, ValueError):
            return '—'
        h, rem = divmod(s, 3600)
        m, sec = divmod(rem, 60)
        if h:
            return f'{h}:{m:02d}:{sec:02d}'
        return f'{m}:{sec:02d}'

    def _fmt_rate(live, die):
        denom = int(live or 0) + int(die or 0)
        if denom <= 0:
            return '—'
        return f'{int(live or 0)}/{denom} ({(int(live or 0) * 100.0 / denom):.1f}%)'

    machines = {}
    for row in rows:
        machine = machines.setdefault(row.machine_name, {
            'name': row.machine_name,
            'slots': [],
            'total': 0,
            'live': 0,
            'die': 0,
            'fail': 0,
            'elapsed_seconds': 0,
            'last_seen_at': None,
        })
        machine['slots'].append(row)
        machine['total'] += row.total or 0
        machine['live'] += row.live or 0
        machine['die'] += row.die or 0
        machine['fail'] += row.fail or 0
        machine['elapsed_seconds'] = max(machine['elapsed_seconds'], row.elapsed_seconds or 0)
        if row.last_seen_at and (machine['last_seen_at'] is None or row.last_seen_at > machine['last_seen_at']):
            machine['last_seen_at'] = row.last_seen_at

    machine_list = list(machines.values())

    # Ẩn máy không gửi quá N phút (mặc định 2, cấu hình qua Setting)
    try:
        hide_minutes = max(1, int(Setting.get_value('creation_stats_hide_minutes', '2') or 2))
    except (TypeError, ValueError):
        hide_minutes = 2
    cutoff = datetime.utcnow() - timedelta(minutes=hide_minutes)
    machine_list = [m for m in machine_list if m['last_seen_at'] and m['last_seen_at'] >= cutoff]

    for machine in machine_list:
        machine['slot_count'] = len(machine['slots'])
        machine['rate'] = _fmt_rate(machine['live'], machine['die'])
        machine['elapsed_text'] = _fmt_secs(machine['elapsed_seconds'])
        machine['avg_live_text'] = _fmt_secs(machine['elapsed_seconds'] / machine['live']) if machine['live'] else '—'

    summary = {
        'machine_count': len(machine_list),
        'total': sum(m['total'] for m in machine_list),
        'live': sum(m['live'] for m in machine_list),
        'die': sum(m['die'] for m in machine_list),
        'fail': sum(m['fail'] for m in machine_list),
        'elapsed_seconds': sum(m['elapsed_seconds'] for m in machine_list),
    }
    summary['rate'] = _fmt_rate(summary['live'], summary['die'])
    summary['elapsed_text'] = _fmt_secs(summary['elapsed_seconds'])
    summary['avg_live_text'] = _fmt_secs(summary['elapsed_seconds'] / summary['live']) if summary['live'] else '—'

    ip_quality_settings = {
        'enabled': str(Setting.get_value('ip_quality_check_enabled', '1') or '').strip().lower() not in {'0', 'false', 'off', 'no', 'disabled'},
        'trial_samples': max(1, Setting.get_int_value('ip_trial_samples', 10)),
        'good_rate_percent': min(100.0, max(0.0, float(Setting.get_value('ip_good_rate_percent', '75') or 75))),
    }

    # Thống kê IP: gom theo từng IP, phân loại GOOD/BAD/TRIAL theo % hiện tại
    ip_stats = _compute_ip_quality_stats(
        ip_quality_settings['trial_samples'],
        ip_quality_settings['good_rate_percent'],
    )

    if request.headers.get('X-Requested-With') == 'XMLHttpRequest' or request.args.get('format') == 'json':
        return jsonify({
            'success': True,
            'data': {
                'machines': [
                    {
                        'name': machine['name'],
                        'slot_count': machine['slot_count'],
                        'last_seen_at': _iso_vn(machine['last_seen_at']) if machine['last_seen_at'] else None,
                        'last_seen_text': _fmt_vn(machine['last_seen_at']) if machine['last_seen_at'] else '—',
                        'total': machine['total'],
                        'live': machine['live'],
                        'die': machine['die'],
                        'fail': machine['fail'],
                        'rate': machine['rate'],
                        'elapsed_text': machine['elapsed_text'],
                        'avg_live_text': machine['avg_live_text'],
                    }
                    for machine in machine_list
                ],
                'summary': summary,
                'ip_quality_settings': ip_quality_settings,
                'ip_stats': ip_stats,
            }
        })

    return render_template(
        'admin/creation_stats.html',
        machines=machine_list,
        summary=summary,
        ip_quality_settings=ip_quality_settings,
        ip_stats=ip_stats,
    )


@admin_bp.route('/api/creation-stats/ip-quality/settings', methods=['GET', 'POST'])
@login_required
@admin_required
def creation_stats_ip_quality_settings():
    if request.method == 'GET':
        return jsonify({
            'success': True,
            'data': {
                'enabled': str(Setting.get_value('ip_quality_check_enabled', '1') or '').strip().lower() not in {'0', 'false', 'off', 'no', 'disabled'},
                'trial_samples': max(1, Setting.get_int_value('ip_trial_samples', 10)),
                'good_rate_percent': min(100.0, max(0.0, float(Setting.get_value('ip_good_rate_percent', '75') or 75))),
            }
        })

    data = request.get_json(silent=True) or {}
    enabled = bool(data.get('enabled', True))
    try:
        trial_samples = max(1, int(data.get('trial_samples', 10)))
    except (TypeError, ValueError):
        return jsonify({'success': False, 'message': 'Số mẫu tối thiểu không hợp lệ'}), 400
    try:
        good_rate_percent = float(data.get('good_rate_percent', 75))
    except (TypeError, ValueError):
        return jsonify({'success': False, 'message': 'Tỉ lệ LIVE không hợp lệ'}), 400

    good_rate_percent = min(100.0, max(0.0, good_rate_percent))

    try:
        Setting.set_value('ip_quality_check_enabled', '1' if enabled else '0')
        Setting.set_value('ip_trial_samples', str(trial_samples))
        Setting.set_value('ip_good_rate_percent', str(good_rate_percent))
        db.session.commit()
    except Exception:
        db.session.rollback()
        return jsonify({'success': False, 'message': 'Không thể lưu cấu hình IP'}), 500

    return jsonify({
        'success': True,
        'message': 'Đã lưu cấu hình kiểm tra IP',
        'data': {
            'enabled': enabled,
            'trial_samples': trial_samples,
            'good_rate_percent': good_rate_percent,
        }
    })


# ============================================================
# LỊCH SỬ CHECK CMT
# ============================================================

@admin_bp.route('/tools-management')
@login_required
@admin_required
def tools_management():
    from routes.tools import (
        TOOL_CATALOG,
        _build_tools_catalog,
        _get_tool_min_order_setting_key,
        get_vip_managed_tool_keys,
    )
    history_urls = {
        'binh_luan': url_for('admin.comment_console_history'),
        'check_cmt': url_for('admin.check_cmt_history'),
        'get_cookie_token': url_for('admin.get_cookie_token_history'),
    }
    tools = _build_tools_catalog()
    for tool in tools:
        tool['history_url'] = history_urls.get(tool['key'])

    vip_managed_keys = set(get_vip_managed_tool_keys())
    vip_managed_tools = [tool for tool in tools if tool['key'] in vip_managed_keys]
    available_non_vip_tools = [tool for tool in tools if tool['key'] not in vip_managed_keys]

    tools_min_order_enabled = {
        tool['key']: Setting.get_value(_get_tool_min_order_setting_key(tool['key']), '1') == '1'
        for tool in TOOL_CATALOG
    }
    tools_vip_only = Setting.get_value('tools_vip_only', '0') == '1'
    tool_vips = (
        db.session.query(UserToolVip, User)
        .join(User, User.id == UserToolVip.user_id)
        .order_by(UserToolVip.created_at.desc(), UserToolVip.id.desc())
        .all()
    )
    tool_vips = [
        {
            'id': vip.id,
            'username': user.username,
            'tool_key': vip.tool_key,
            'tool_title': next((t['title'] for t in tools if t['key'] == vip.tool_key), vip.tool_key),
            'created_at': vip.created_at,
            'expires_at': getattr(vip, 'expires_at', None),
        }
        for vip, user in tool_vips
    ]
    return render_template(
        'admin/tools_management.html',
        tools=tools,
        vip_managed_tools=vip_managed_tools,
        vip_managed_keys=vip_managed_keys,
        available_non_vip_tools=available_non_vip_tools,
        tools_min_order_enabled=tools_min_order_enabled,
        tools_vip_only=tools_vip_only,
        tools_min_order_amount=Setting.get_int_value('tools_min_order_amount_vnd', 50000),
        tools_order_window_days=Setting.get_int_value('tools_order_window_days', 3),
        tool_vips=tool_vips,
        now=utc_now(),
    )


@admin_bp.route('/settings/tools-access', methods=['POST'])
@login_required
@admin_required
def update_tools_access_settings():
    """Cập nhật điều kiện dùng tools (ngày, số tiền, từng tool)."""
    from routes.tools import _get_tool_min_order_setting_key, get_vip_managed_tool_keys
    vip_managed_keys = get_vip_managed_tool_keys()
    tools_vip_only = '1' if request.form.get('tools_vip_only') else '0'
    min_order_raw = (request.form.get('tools_min_order_amount') or '').strip()
    window_days_raw = (request.form.get('tools_order_window_days') or '').strip()

    try:
        min_order_amount = int(min_order_raw)
        window_days = int(window_days_raw)
        if min_order_amount < 0 or window_days < 1:
            raise ValueError
    except ValueError:
        flash('Điều kiện dùng tools không hợp lệ: số ngày ≥ 1 và số tiền là số nguyên không âm.', 'danger')
        return redirect(url_for('admin.tools_management'))

    for tool_key in vip_managed_keys:
        val = '1' if request.form.get(f'tools_min_order_enabled_{tool_key}') else '0'
        Setting.set_value(_get_tool_min_order_setting_key(tool_key), val)
    Setting.set_value('tools_vip_only', tools_vip_only)
    Setting.set_value('tools_min_order_amount_vnd', str(min_order_amount))
    Setting.set_value('tools_order_window_days', str(window_days))

    try:
        db.session.commit()
        flash('Đã cập nhật điều kiện dùng tools.', 'success')
    except Exception:
        db.session.rollback()
        flash('Đã xảy ra lỗi khi lưu điều kiện dùng tools.', 'danger')

    return redirect(url_for('admin.tools_management'))


@admin_bp.route('/settings/tools-vip-scope', methods=['POST'])
@login_required
@admin_required
def update_tools_vip_scope():
    """Thêm hoặc gỡ một tool khỏi phạm vi Tool VIP / điều kiện đơn hàng."""
    from routes.tools import (
        TOOL_CATALOG_BY_KEY,
        _get_tool_min_order_setting_key,
        get_vip_managed_tool_keys,
        set_vip_managed_tool_keys,
    )
    action = (request.form.get('action') or '').strip().lower()
    tool_key = (request.form.get('tool_key') or '').strip()

    if action not in ('add', 'remove') or tool_key not in TOOL_CATALOG_BY_KEY:
        flash('Yêu cầu cập nhật danh sách Tool VIP không hợp lệ.', 'danger')
        return redirect(url_for('admin.tools_management'))

    tool_title = TOOL_CATALOG_BY_KEY[tool_key]['title']
    current_keys = list(get_vip_managed_tool_keys())

    if action == 'add':
        if tool_key in current_keys:
            flash(f'"{tool_title}" đã có trong danh sách Tool VIP.', 'info')
            return redirect(url_for('admin.tools_management'))
        current_keys.append(tool_key)
        set_vip_managed_tool_keys(current_keys)
        if Setting.get_value(_get_tool_min_order_setting_key(tool_key)) is None:
            Setting.set_value(_get_tool_min_order_setting_key(tool_key), '1')
        msg = f'Đã thêm "{tool_title}" vào danh sách Tool VIP / điều kiện dùng tool.'
    else:
        if tool_key not in current_keys:
            flash(f'"{tool_title}" hiện không nằm trong danh sách Tool VIP.', 'info')
            return redirect(url_for('admin.tools_management'))
        current_keys = [k for k in current_keys if k != tool_key]
        set_vip_managed_tool_keys(current_keys)
        msg = f'Đã gỡ "{tool_title}" khỏi Tool VIP (user đăng nhập được dùng không cần VIP/đơn hàng).'

    try:
        db.session.commit()
        flash(msg, 'success')
    except Exception:
        db.session.rollback()
        flash('Không thể cập nhật danh sách Tool VIP, vui lòng thử lại.', 'danger')

    return redirect(url_for('admin.tools_management'))


@admin_bp.route('/settings/tools-vip/add', methods=['POST'])
@login_required
@admin_required
def add_tool_vip():
    """Thêm user vào danh sách VIP của tool (1 tool, tất cả tools, kèm hạn dùng)."""
    from routes.tools import TOOL_CATALOG
    username = (request.form.get('username') or '').strip()
    tool_key = (request.form.get('tool_key') or '').strip()
    days_raw = (request.form.get('vip_days') or '').strip()
    catalog_keys = {t['key'] for t in TOOL_CATALOG}
    if tool_key in ('', '__all__', 'all', '*'):
        tool_key = '__all__'
    valid_keys = catalog_keys | {'__all__'}
    if not username:
        flash('Vui lòng nhập username.', 'danger')
        return redirect(url_for('admin.tools_management'))
    if tool_key not in valid_keys:
        flash('Vui lòng chọn tool hợp lệ.', 'danger')
        return redirect(url_for('admin.tools_management'))
    days = None
    if days_raw:
        try:
            days = int(days_raw)
            if days < 1 or days > 3650:
                raise ValueError
        except ValueError:
            flash('Số ngày VIP không hợp lệ (1–3650, bỏ trống = vĩnh viễn).', 'danger')
            return redirect(url_for('admin.tools_management'))
    user = User.query.filter(db.func.lower(User.username) == username.lower()).first()
    if not user:
        flash(f'Không tìm thấy user "{username}".', 'danger')
        return redirect(url_for('admin.tools_management'))
    expires_at = (utc_now() + timedelta(days=days)) if days else None
    target_keys = [t['key'] for t in TOOL_CATALOG] if tool_key == '__all__' else [tool_key]
    try:
        added, skipped = 0, 0
        for key in target_keys:
            exists = UserToolVip.query.filter_by(user_id=user.id, tool_key=key).first()
            if exists:
                exists.expires_at = expires_at
                skipped += 1
                continue
            db.session.add(UserToolVip(user_id=user.id, tool_key=key, expires_at=expires_at))
            added += 1
        db.session.commit()
        suffix = f' — hạn {days} ngày' if days else ' — vĩnh viễn'
        if tool_key == '__all__':
            flash(f'Đã thêm "{username}" vào VIP tất cả tools{suffix} ({added} mới, {skipped} gia hạn).', 'success')
        elif added:
            flash(f'Đã thêm "{username}" vào VIP — tool {tool_key}{suffix}.', 'success')
        else:
            flash(f'Đã gia hạn VIP "{username}" — tool {tool_key}{suffix}.', 'success')
    except Exception:
        db.session.rollback()
        flash('Không thể thêm VIP, vui lòng thử lại.', 'danger')
    return redirect(url_for('admin.tools_management'))


@admin_bp.route('/settings/tools-vip/remove', methods=['POST'])
@login_required
@admin_required
def remove_tool_vip():
    """Xóa user khỏi danh sách VIP của tool."""
    vip_id = request.form.get('vip_id', type=int)
    if not vip_id:
        flash('Thiếu ID VIP.', 'danger')
        return redirect(url_for('admin.tools_management'))
    vip = UserToolVip.query.get(vip_id)
    if not vip:
        flash('Không tìm thấy bản ghi VIP.', 'danger')
        return redirect(url_for('admin.tools_management'))
    try:
        db.session.delete(vip)
        db.session.commit()
        flash('Đã xóa khỏi danh sách VIP.', 'success')
    except Exception:
        db.session.rollback()
        flash('Không thể xóa VIP.', 'danger')
    return redirect(url_for('admin.tools_management'))


@admin_bp.route('/settings/tools-vip/search-users')
@login_required
@admin_required
def search_users_for_vip():
    """Gợi ý username để admin gõ nhanh khi thêm VIP."""
    q = (request.args.get('q') or '').strip()
    if not q:
        return jsonify({'users': []})
    users = (
        User.query
        .filter(User.username.ilike(f'%{q}%'))
        .order_by(User.username.asc())
        .limit(10)
        .all()
    )
    return jsonify({'users': [u.username for u in users]})


@admin_bp.route('/check-cmt-history')
@login_required
@admin_required
def check_cmt_history():
    """Trang admin xem toàn bộ lịch sử check CMT của users."""
    return render_template('admin/check_cmt_history.html')


@admin_bp.route('/comment-console-history')
@login_required
@admin_required
def comment_console_history():
    from app.utils.datetime_utils import format_vn_datetime

    # Parse pagination params
    try:
        page = max(1, int(request.args.get('page', 1)))
    except (ValueError, TypeError):
        page = 1
    try:
        raw_per_page = int(request.args.get('per_page', 10))
        per_page = raw_per_page if raw_per_page in (10, 25, 50, 100, 200) else 10
    except (ValueError, TypeError):
        per_page = 10

    # Parse filters
    from_date_str = (request.args.get('from_date') or '').strip()
    to_date_str = (request.args.get('to_date') or '').strip()
    user_query = (request.args.get('user_query') or '').strip()

    # Base query with user join
    query = db.session.query(CommentConsoleRun, User).join(User, User.id == CommentConsoleRun.user_id)

    # Apply filters
    if user_query:
        if user_query.isdigit():
            query = query.filter(CommentConsoleRun.user_id == int(user_query))
        else:
            query = query.filter(User.username.ilike(f'%{user_query}%'))

    if from_date_str:
        try:
            df_date = datetime.strptime(from_date_str, '%Y-%m-%d').date()
            start_utc, _ = vn_date_range_to_utc(df_date, None)
            if start_utc:
                query = query.filter(CommentConsoleRun.started_at >= start_utc)
        except ValueError:
            from_date_str = ''

    if to_date_str:
        try:
            dt_date = datetime.strptime(to_date_str, '%Y-%m-%d').date()
            _, end_utc = vn_date_range_to_utc(None, dt_date)
            if end_utc:
                query = query.filter(CommentConsoleRun.started_at < end_utc)
        except ValueError:
            to_date_str = ''

    query = query.order_by(CommentConsoleRun.started_at.desc())
    pagination = query.paginate(page=page, per_page=per_page, error_out=False)
    rows = pagination.items

    import appcmt as comment_console_tool
    active_run_ids = comment_console_tool.get_active_comment_run_ids()

    # Build sessions list for template
    sessions = []
    for run, user in rows:
        display_status = 'running' if run.id in active_run_ids else run.status
        if display_status == 'running' and run.id not in active_run_ids:
            display_status = 'stopped'
        sessions.append({
            'id': run.id,
            'session_id': run.session_id,
            'user_id': run.user_id,
            'username': user.username,
            'status': display_status,
            'tokens_count': int(run.tokens_count or 0),
            'post_ids_count': int(run.post_ids_count or 0),
            'success_count': int(run.success_count or 0),
            'failed_count': int(run.failed_count or 0),
            'total_count': int(run.total_count or 0),
            'started_at': format_vn_datetime(run.started_at, with_seconds=False) if run.started_at else '',
            'finished_at': format_vn_datetime(run.finished_at, with_seconds=False) if run.finished_at else '',
        })

    # Stats for header chips (cheap count on current filtered query)
    stats_query = db.session.query(CommentConsoleRun, User).join(User, User.id == CommentConsoleRun.user_id)
    if user_query:
        if user_query.isdigit():
            stats_query = stats_query.filter(CommentConsoleRun.user_id == int(user_query))
        else:
            stats_query = stats_query.filter(User.username.ilike(f'%{user_query}%'))
    if from_date_str:
        try:
            df_date = datetime.strptime(from_date_str, '%Y-%m-%d').date()
            start_utc, _ = vn_date_range_to_utc(df_date, None)
            if start_utc:
                stats_query = stats_query.filter(CommentConsoleRun.started_at >= start_utc)
        except ValueError:
            pass
    if to_date_str:
        try:
            dt_date = datetime.strptime(to_date_str, '%Y-%m-%d').date()
            _, end_utc = vn_date_range_to_utc(None, dt_date)
            if end_utc:
                stats_query = stats_query.filter(CommentConsoleRun.started_at < end_utc)
        except ValueError:
            pass

    stat_total = stats_query.count()
    stat_completed = stats_query.filter(CommentConsoleRun.status == 'completed').count()
    stat_failed = stats_query.filter(CommentConsoleRun.status == 'failed').count()
    stat_running = 0
    if active_run_ids:
        stat_running = stats_query.filter(CommentConsoleRun.id.in_(active_run_ids)).count()

    return render_template('admin/comment_console_history.html',
        sessions=sessions,
        total=pagination.total,
        page=page,
        per_page=per_page,
        pages=pagination.pages,
        has_prev=pagination.has_prev,
        has_next=pagination.has_next,
        prev_num=pagination.prev_num if pagination.has_prev else None,
        next_num=pagination.next_num if pagination.has_next else None,
        from_date=from_date_str,
        to_date=to_date_str,
        user_query=user_query,
        stat_total=stat_total,
        stat_completed=stat_completed,
        stat_failed=stat_failed,
        stat_running=stat_running,
    )


@admin_bp.route('/api/wallet/deposit-toggle', methods=['GET', 'POST'])
@login_required
@admin_required
def wallet_deposit_toggle():
    setting_key = 'wallet_deposit_enabled'

    if request.method == 'GET':
        raw = str(Setting.get_value(setting_key, '1') or '').strip().lower()
        return jsonify({'enabled': raw not in {'0', 'false', 'off', 'no', 'disabled'}})

    payload = request.get_json(silent=True) or {}
    enabled = payload.get('enabled')
    if not isinstance(enabled, bool):
        return jsonify({'success': False, 'message': 'Giá trị không hợp lệ'}), 400

    try:
        Setting.set_value(setting_key, '1' if enabled else '0')
        db.session.commit()
        write_audit_log(
            action='settings.wallet_deposit_toggle',
            action_label='Bật/tắt nạp tiền',
            target_type='setting',
            target_id=None,
            target_label=setting_key,
            status='success',
            metadata={'enabled': enabled},
        )
        return jsonify({
            'success': True,
            'enabled': enabled,
            'message': 'Đã bật nạp tiền.' if enabled else 'Đã tắt nạp tiền.',
        })
    except Exception:
        db.session.rollback()
        return jsonify({'success': False, 'message': 'Không thể lưu cấu hình'}), 500


@admin_bp.route('/api/comment-console/settings/sold-uid', methods=['GET', 'POST'])
@login_required
@admin_required
def comment_console_sold_uid_setting():
    setting_key = 'comment_console_require_sold_uid'

    if request.method == 'GET':
        raw = str(Setting.get_value(setting_key, '1') or '').strip().lower()
        return jsonify({'enabled': raw not in {'0', 'false', 'off', 'no', 'disabled'}})

    payload = request.get_json(silent=True) or {}
    enabled = payload.get('enabled')
    if not isinstance(enabled, bool):
        return jsonify({'success': False, 'message': 'Giá trị enabled không hợp lệ'}), 400

    try:
        Setting.set_value(setting_key, '1' if enabled else '0')
        db.session.commit()
        return jsonify({
            'success': True,
            'enabled': enabled,
            'message': 'Đã bật kiểm tra UID đã bán.' if enabled else 'Đã tắt kiểm tra UID đã bán.',
        })
    except Exception:
        db.session.rollback()
        return jsonify({'success': False, 'message': 'Không thể lưu cấu hình'}), 500


@admin_bp.route('/api/comment-console/settings/token-concurrency', methods=['GET', 'POST'])
@login_required
@admin_required
def comment_console_token_concurrency_setting():
    setting_key = 'comment_console_default_token_concurrency'

    if request.method == 'GET':
        value = int(Setting.get_value(setting_key, '5') or 5)
        return jsonify({'value': value})

    old_value = int(Setting.get_value(setting_key, '5') or 5)
    payload = request.get_json(silent=True) or {}
    value = payload.get('value')
    reset_users = bool(payload.get('reset_users'))
    try:
        value = int(value)
    except (TypeError, ValueError):
        return jsonify({'success': False, 'message': 'Số luồng mặc định không hợp lệ'}), 400
    if value < 1 or value > 200:
        return jsonify({'success': False, 'message': 'Số luồng mặc định phải từ 1 đến 200'}), 400

    try:
        Setting.set_value(setting_key, str(value))
        updated_users = 0
        if reset_users:
            updated_users = User.query.filter(
                User.role != 'admin',
                or_(
                    User.comment_token_concurrency_limit != value,
                    User.comment_token_concurrency_limit.is_(None),
                ),
            ).update(
                {User.comment_token_concurrency_limit: value},
                synchronize_session=False,
            )
        else:
            updated_users = User.query.filter(
                User.role != 'admin',
                or_(
                    User.comment_token_concurrency_limit == old_value,
                    User.comment_token_concurrency_limit.is_(None),
                ),
            ).update(
                {User.comment_token_concurrency_limit: value},
                synchronize_session=False,
            )
        db.session.commit()
        message = (
            f'Đã reset {updated_users} user thường về số luồng mặc định {value}.'
            if reset_users
            else f'Đã lưu số luồng mặc định {value} và cập nhật {updated_users} user thường đang dùng mặc định cũ.'
        )
        return jsonify({
            'success': True,
            'value': value,
            'updated_users': updated_users,
            'message': message,
        })
    except Exception:
        db.session.rollback()
        return jsonify({'success': False, 'message': 'Không thể lưu cấu hình số luồng'}), 500


@admin_bp.route('/get-cookie-token-history')
@login_required
@admin_required
def get_cookie_token_history():
    return render_template('admin/get_cookie_token_history.html')


@admin_bp.route('/notifications', methods=['GET', 'POST'])
@login_required
@admin_required
def notifications():
    if request.method == 'POST':
        title = (request.form.get('title') or '').strip()
        body = (request.form.get('body') or '').strip()
        if not title or not body:
            flash('Tiêu đề và nội dung là bắt buộc.', 'danger')
            return redirect(url_for('admin.notifications'))

        raw_link_url = (request.form.get('link_url') or '').strip()[:1000]
        safe_link = safe_http_url(raw_link_url, allow_relative=True) if raw_link_url else None
        if raw_link_url and safe_link is None:
            flash('Liên kết thông báo chỉ chấp nhận URL http://, https:// hoặc đường dẫn nội bộ /...', 'danger')
            return redirect(url_for('admin.notifications'))

        notification = SiteNotification(
            title=title[:255],
            body=body,
            link_url=safe_link,
            link_label=(request.form.get('link_label') or '').strip()[:255] or None,
            dismiss_label=(request.form.get('dismiss_label') or '').strip()[:255] or 'Không hiện lại trong 3 tiếng.',
            snooze_hours=max(1, request.form.get('snooze_hours', type=int) or 3),
            is_active=bool(request.form.get('is_active')),
            show_on_every_load=bool(request.form.get('show_on_every_load')),
        )
        if notification.is_active:
            SiteNotification.query.update({SiteNotification.is_active: False})
        db.session.add(notification)
        db.session.commit()
        flash('Đã tạo thông báo.', 'success')
        return redirect(url_for('admin.notifications'))

    notifications = SiteNotification.query.order_by(SiteNotification.updated_at.desc(), SiteNotification.id.desc()).all()
    return render_template('admin/notifications.html', notifications=notifications, editing=None)


@admin_bp.route('/notifications/<int:notification_id>/edit', methods=['GET', 'POST'])
@login_required
@admin_required
def edit_notification(notification_id):
    notification = SiteNotification.query.get_or_404(notification_id)
    if request.method == 'POST':
        title = (request.form.get('title') or '').strip()
        body = (request.form.get('body') or '').strip()
        if not title or not body:
            flash('Tiêu đề và nội dung là bắt buộc.', 'danger')
            notifications = SiteNotification.query.order_by(SiteNotification.updated_at.desc(), SiteNotification.id.desc()).all()
            return render_template('admin/notifications.html', notifications=notifications, editing=notification)

        raw_link_url = (request.form.get('link_url') or '').strip()[:1000]
        safe_link = safe_http_url(raw_link_url, allow_relative=True) if raw_link_url else None
        if raw_link_url and safe_link is None:
            flash('Liên kết thông báo chỉ chấp nhận URL http://, https:// hoặc đường dẫn nội bộ /...', 'danger')
            notifications = SiteNotification.query.order_by(SiteNotification.updated_at.desc(), SiteNotification.id.desc()).all()
            return render_template('admin/notifications.html', notifications=notifications, editing=notification)

        notification.title = title[:255]
        notification.body = body
        notification.link_url = safe_link
        notification.link_label = (request.form.get('link_label') or '').strip()[:255] or None
        notification.dismiss_label = (request.form.get('dismiss_label') or '').strip()[:255] or 'Không hiện lại trong 3 tiếng.'
        notification.snooze_hours = max(1, request.form.get('snooze_hours', type=int) or 3)
        notification.is_active = bool(request.form.get('is_active'))
        notification.show_on_every_load = bool(request.form.get('show_on_every_load'))
        if notification.is_active:
            SiteNotification.query.filter(SiteNotification.id != notification.id).update({SiteNotification.is_active: False})
        db.session.commit()
        flash('Đã cập nhật thông báo.', 'success')
        return redirect(url_for('admin.notifications'))

    notifications = SiteNotification.query.order_by(SiteNotification.updated_at.desc(), SiteNotification.id.desc()).all()
    return render_template('admin/notifications.html', notifications=notifications, editing=notification)


@admin_bp.route('/notifications/<int:notification_id>/toggle', methods=['POST'])
@login_required
@admin_required
def toggle_notification(notification_id):
    notification = SiteNotification.query.get_or_404(notification_id)
    next_active = not bool(notification.is_active)
    if next_active:
        SiteNotification.query.update({SiteNotification.is_active: False})
    notification.is_active = next_active
    db.session.commit()
    flash('Đã cập nhật trạng thái thông báo.', 'success')
    return redirect(url_for('admin.notifications'))


@admin_bp.route('/notifications/<int:notification_id>/delete', methods=['POST'])
@login_required
@admin_required
def delete_notification(notification_id):
    notification = SiteNotification.query.get_or_404(notification_id)
    title = notification.title
    db.session.delete(notification)
    db.session.commit()
    flash(f'Đã xóa thông báo "{title}".', 'success')
    return redirect(url_for('admin.notifications'))


# ============================================================
# QUẢN LÝ LOG (Audit Logs)
# ============================================================

@admin_bp.route('/logs')
@login_required
@admin_required
def logs():
    """Trang xem nhật ký hoạt động của admin và người dùng."""
    # Lấy filter từ query string
    q = (request.args.get('q') or '').strip()
    action_filter = (request.args.get('action') or '').strip()
    actor_id = request.args.get('actor_id', type=int)
    role_filter = (request.args.get('role') or '').strip()
    status_filter = (request.args.get('status') or '').strip()
    target_type = (request.args.get('target_type') or '').strip()
    date_from = (request.args.get('date_from') or '').strip()
    date_to = (request.args.get('date_to') or '').strip()
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 50, type=int)
    if per_page not in [25, 50, 100, 200]:
        per_page = 50

    query = AuditLog.query

    if q:
        like = f'%{q}%'
        query = query.filter(or_(
            AuditLog.actor_username.ilike(like),
            AuditLog.actor_email.ilike(like),
            AuditLog.action.ilike(like),
            AuditLog.action_label.ilike(like),
            AuditLog.target_id.ilike(like),
            AuditLog.target_label.ilike(like),
            AuditLog.message.ilike(like),
            AuditLog.path.ilike(like),
            AuditLog.ip_address.ilike(like),
        ))

    if action_filter:
        query = query.filter(AuditLog.action == action_filter)

    if actor_id:
        query = query.filter(AuditLog.actor_id == actor_id)

    if role_filter:
        query = query.filter(AuditLog.actor_role == role_filter)

    if status_filter:
        query = query.filter(AuditLog.status == status_filter)

    if target_type:
        query = query.filter(AuditLog.target_type == target_type)

    # Filter theo ngày (user nhập theo giờ Việt Nam)
    start_utc, end_utc = vn_date_range_to_utc(
        datetime.strptime(date_from, '%Y-%m-%d').date() if date_from else None,
        datetime.strptime(date_to, '%Y-%m-%d').date() if date_to else None,
    )
    if start_utc:
        query = query.filter(AuditLog.created_at >= start_utc)
    if end_utc:
        query = query.filter(AuditLog.created_at < end_utc)

    query = query.order_by(desc(AuditLog.created_at))
    pagination = query.paginate(page=page, per_page=per_page, error_out=False)
    logs_list = pagination.items

    # Stats
    total_logs = AuditLog.query.count()
    # "Hôm nay" = 00:00 VN hôm nay -> chuyển sang UTC
    today_vn = (datetime.now(VN_TZ) if VN_TZ else datetime.utcnow() + timedelta(hours=7)).date()
    today_start_utc, _ = vn_date_range_to_utc(today_vn, None)
    today_start = today_start_utc if today_start_utc else datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
    today_logs = AuditLog.query.filter(AuditLog.created_at >= today_start).count()
    success_logs = AuditLog.query.filter(AuditLog.status == 'success').count()
    failed_logs = AuditLog.query.filter(AuditLog.status.in_(['failed', 'error', 'warning'])).count()

    # Distinct values cho filter dropdown
    distinct_actions = [
        r[0] for r in db.session.query(AuditLog.action).distinct().order_by(AuditLog.action).all()
        if r[0]
    ]
    distinct_target_types = [
        r[0] for r in db.session.query(AuditLog.target_type).distinct().order_by(AuditLog.target_type).all()
        if r[0]
    ]
    distinct_roles = [
        r[0] for r in db.session.query(AuditLog.actor_role).distinct().order_by(AuditLog.actor_role).all()
        if r[0]
    ]

    return render_template(
        'admin/logs.html',
        logs=logs_list,
        pagination=pagination,
        total_logs=total_logs,
        today_logs=today_logs,
        success_logs=success_logs,
        failed_logs=failed_logs,
        distinct_actions=distinct_actions,
        distinct_target_types=distinct_target_types,
        distinct_roles=distinct_roles,
        filter_q=q,
        filter_action=action_filter,
        filter_actor_id=actor_id,
        filter_role=role_filter,
        filter_status=status_filter,
        filter_target_type=target_type,
        filter_date_from=date_from,
        filter_date_to=date_to,
        per_page=per_page,
    )


@admin_bp.route('/logs/<int:log_id>')
@login_required
@admin_required
def log_detail(log_id):
    """API lấy chi tiết 1 log (dùng cho modal)."""
    log = AuditLog.query.get_or_404(log_id)
    import json
    meta = log.to_metadata_dict() if hasattr(log, 'to_metadata_dict') else {}
    try:
        meta = json.loads(log.metadata_json) if log.metadata_json else {}
    except Exception:
        meta = {}
    return jsonify({
        'id': log.id,
        'created_at': _fmt_vn(log.created_at),
        'created_at_iso': _iso_vn(log.created_at),
        'actor_username': log.actor_username,
        'actor_email': log.actor_email,
        'actor_role': log.actor_role,
        'action': log.action,
        'action_label': log.action_label,
        'target_type': log.target_type,
        'target_id': log.target_id,
        'target_label': log.target_label,
        'method': log.method,
        'path': log.path,
        'endpoint': log.endpoint,
        'ip_address': log.ip_address,
        'user_agent': log.user_agent,
        'status': log.status,
        'message': log.message,
        'metadata': meta,
    })


@admin_bp.route('/logs/export')
@login_required
@admin_required
def logs_export():
    """Xuất log ra CSV theo filter hiện tại."""
    import csv
    from io import StringIO
    from flask import Response

    q = (request.args.get('q') or '').strip()
    action_filter = (request.args.get('action') or '').strip()
    actor_id = request.args.get('actor_id', type=int)
    role_filter = (request.args.get('role') or '').strip()
    status_filter = (request.args.get('status') or '').strip()
    target_type = (request.args.get('target_type') or '').strip()
    date_from = (request.args.get('date_from') or '').strip()
    date_to = (request.args.get('date_to') or '').strip()

    query = AuditLog.query

    if q:
        like = f'%{q}%'
        query = query.filter(or_(
            AuditLog.actor_username.ilike(like),
            AuditLog.actor_email.ilike(like),
            AuditLog.action.ilike(like),
            AuditLog.action_label.ilike(like),
            AuditLog.target_id.ilike(like),
            AuditLog.target_label.ilike(like),
            AuditLog.message.ilike(like),
        ))
    if action_filter:
        query = query.filter(AuditLog.action == action_filter)
    if actor_id:
        query = query.filter(AuditLog.actor_id == actor_id)
    if role_filter:
        query = query.filter(AuditLog.actor_role == role_filter)
    if status_filter:
        query = query.filter(AuditLog.status == status_filter)
    if target_type:
        query = query.filter(AuditLog.target_type == target_type)
    if date_from:
        try:
            df_date = datetime.strptime(date_from, '%Y-%m-%d').date()
            start_utc, _ = vn_date_range_to_utc(df_date, None)
            if start_utc:
                query = query.filter(AuditLog.created_at >= start_utc)
        except ValueError:
            pass
    if date_to:
        try:
            dt_date = datetime.strptime(date_to, '%Y-%m-%d').date()
            _, end_utc = vn_date_range_to_utc(None, dt_date)
            if end_utc:
                query = query.filter(AuditLog.created_at < end_utc)
        except ValueError:
            pass

    query = query.order_by(desc(AuditLog.created_at)).limit(10000)

    si = StringIO()
    writer = csv.writer(si)
    writer.writerow(['id', 'created_at', 'actor_id', 'actor_username', 'actor_role', 'action', 'action_label', 'target_type', 'target_id', 'target_label', 'method', 'path', 'ip_address', 'status', 'message', 'metadata_json'])
    for log in query.all():
        writer.writerow([
            log.id,
            _fmt_vn(log.created_at),
            log.actor_id or '',
            log.actor_username or '',
            log.actor_role or '',
            log.action or '',
            log.action_label or '',
            log.target_type or '',
            log.target_id or '',
            log.target_label or '',
            log.method or '',
            log.path or '',
            log.ip_address or '',
            log.status or '',
            (log.message or '').replace('\n', ' '),
            (log.metadata_json or '').replace('\n', ' '),
        ])

    write_audit_log(
        action='audit_log.export',
        action_label='Xuất log ra CSV',
        target_type='audit_log',
        status='success',
        message=f'Admin xuất log với filter',
    )

    output = si.getvalue()
    return Response(
        output,
        mimetype='text/csv',
        headers={'Content-Disposition': 'attachment; filename=audit_logs.csv'}
    )
