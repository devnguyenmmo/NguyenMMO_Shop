# ============================================================
# ROUTE: QUẢN LÝ MÃ GIẢM GIÁ (ADMIN)
# ============================================================

from datetime import datetime
from app.utils.datetime_utils import utc_now
from flask import Blueprint, render_template, request, redirect, url_for, flash, jsonify
from flask_login import login_required, current_user
from models import db, DiscountCode, DiscountUsage, ProductQuantityDiscount, Product, Category, User
from utils.audit import write_audit_log
from sqlalchemy import or_
from sqlalchemy.orm import joinedload
import json
import math

discounts_bp = Blueprint('discounts', __name__, url_prefix='/admin/discounts')


def admin_required_discount(f):
    """Decorator kiểm tra quyền admin"""
    from functools import wraps
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin():
            flash('Bạn không có quyền truy cập.', 'danger')
            return redirect(url_for('main.home'))
        return f(*args, **kwargs)
    return decorated_function


# ==================== HELPER: VALIDATE & CALCULATE ====================

def _discount_applies_to_product(discount, product):
    """Kiểm tra mã giảm có áp dụng cho product hiện tại không."""
    scope_type = discount.scope_type or 'all'
    if scope_type == 'all':
        return True

    raw = discount.scope_value or ''
    try:
        values = json.loads(raw) if raw else []
        if not isinstance(values, list):
            values = [values]
    except Exception:
        values = [x.strip() for x in raw.split(',') if x.strip()]

    ids = set()
    for value in values:
        try:
            ids.add(int(value))
        except (ValueError, TypeError):
            pass

    if scope_type == 'product':
        return product.id in ids
    if scope_type == 'category':
        return product.category_id in ids
    return False


def calculate_discount_amount(discount, order_total):
    """Tính số tiền giảm cho một mã trên tổng tiền đã truyền vào."""
    if discount.discount_type == 'percentage':
        discount_amount = order_total * discount.discount_value / 100
        if discount.max_discount_amount and discount.max_discount_amount > 0:
            discount_amount = min(discount_amount, discount.max_discount_amount)
    else:
        discount_amount = discount.discount_value
    return round(min(discount_amount, order_total))


def get_best_active_discount_for_product(product, order_total, user_id=None):
    """Lấy mã giảm active tốt nhất có thể tự áp cho product/order_total."""
    now = datetime.utcnow()
    query = DiscountCode.query.filter(
        DiscountCode.deleted_at.is_(None),
        DiscountCode.is_active == True,
        or_(DiscountCode.start_date.is_(None), DiscountCode.start_date <= now),
        or_(DiscountCode.end_date.is_(None), DiscountCode.end_date >= now),
        or_(DiscountCode.usage_limit.is_(None), DiscountCode.used_count < DiscountCode.usage_limit),
        or_(DiscountCode.min_order_value.is_(None), DiscountCode.min_order_value <= order_total),
    )

    best = None
    best_amount = 0
    for discount in query.all():
        if not _discount_applies_to_product(discount, product):
            continue
        if user_id and discount.per_user_limit and discount.per_user_limit > 0:
            used = DiscountUsage.query.filter_by(discount_id=discount.id, user_id=user_id).count()
            if used >= discount.per_user_limit:
                continue
        amount = calculate_discount_amount(discount, order_total)
        if amount > best_amount:
            best = discount
            best_amount = amount
    return best, best_amount


_UNSET = object()


def _quantity_rule_matches(rule, quantity, max_override=_UNSET):
    """Kiểm tra mức giảm theo số lượng có khớp số lượng mua (1 lần mua) không."""
    if not rule or not getattr(rule, 'is_active', True):
        return False
    qty = int(quantity or 0)
    min_q = int(getattr(rule, 'min_quantity', 1) or 1)
    max_q = getattr(rule, 'max_quantity', None) if max_override is _UNSET else max_override
    if qty < min_q:
        return False
    if max_q is not None and qty > int(max_q):
        return False
    return True


def format_quantity_range_label(min_q, max_q):
    """Nhãn đầy đủ cho khoảng số lượng sau khi chuẩn hóa đầu mốc."""
    min_q = int(min_q or 1)
    if max_q is None:
        return f'Từ {min_q} SP trở lên'
    max_q = int(max_q)
    if max_q == min_q:
        return f'Đúng {min_q} SP'
    return f'Từ {min_q} – {max_q} SP'


def _quantity_rule_short_label(rule, max_override=_UNSET):
    min_q = int(getattr(rule, 'min_quantity', 1) or 1)
    max_q = getattr(rule, 'max_quantity', None) if max_override is _UNSET else max_override
    if max_q is None:
        return f'SL>={min_q}'
    max_q = int(max_q)
    if max_q == min_q:
        return f'SL={min_q}'
    return f'SL {min_q}-{max_q}'


def calculate_quantity_discount_amount(rule, base_unit_price, quantity, max_override=_UNSET):
    """Tính số tiền được giảm khi áp dụng 1 mức giảm theo số lượng trong 1 lần mua."""
    qty = max(1, int(quantity or 1))
    total_before = float(base_unit_price or 0) * qty
    if total_before <= 0 or not _quantity_rule_matches(rule, qty, max_override=max_override):
        return 0

    dtype = getattr(rule, 'discount_type', '')
    dval = float(getattr(rule, 'discount_value', 0) or 0)
    if not math.isfinite(dval):
        return 0

    if dtype == 'percentage':
        if dval <= 0:
            return 0
        amount = total_before * min(dval, 100.0) / 100.0
    elif dtype == 'unit_price':
        if dval < 0:
            return 0
        target_total = round(dval * qty)
        amount = max(0.0, total_before - target_total)
    else:
        return 0

    return round(min(max(amount, 0.0), total_before))


def resolve_effective_quantity_bounds(rules, base_unit_price=None):
    """Chuẩn hóa mốc trên thực tế khi các khoảng liên tiếp bị trùng đầu mốc.

    VD: 5000–10000, 10000–20000, 20000–50000, >=50000.
    Khi có mức active khác bắt đầu đúng tại `max_quantity` (và `max_quantity > min_quantity`),
    đầu mốc chạm thuộc về mức cao hơn nên mức thấp hơn chỉ áp dụng tới `max_quantity - 1`
    (5000–9999, 10000–19999, 20000–49999, >=50000).
    """
    active_mins = set()
    for r in (rules or ()):
        if not r or not getattr(r, 'is_active', True):
            continue
        min_q = int(getattr(r, 'min_quantity', 1) or 1)
        if base_unit_price is not None:
            if calculate_quantity_discount_amount(r, base_unit_price, min_q) <= 0:
                continue
        active_mins.add(min_q)

    effective = {}
    for idx, r in enumerate(rules or ()):
        min_q = int(getattr(r, 'min_quantity', 1) or 1)
        raw_max = getattr(r, 'max_quantity', None)
        eff_max = int(raw_max) if raw_max is not None else None
        if eff_max is not None and eff_max > min_q and eff_max in active_mins:
            eff_max = eff_max - 1
        key = getattr(r, 'id', None)
        effective[key if key is not None else ('idx', idx)] = (min_q, eff_max)
    return effective


def _effective_bound_for_rule(eff_bounds, rule, idx=0):
    key = getattr(rule, 'id', None)
    if key is not None and key in eff_bounds:
        return eff_bounds[key]
    return eff_bounds.get(('idx', idx), (
        int(getattr(rule, 'min_quantity', 1) or 1),
        int(rule.max_quantity) if getattr(rule, 'max_quantity', None) is not None else None,
    ))


def get_active_quantity_discounts_for_product(product_or_id, category_id=None):
    """Lấy danh sách các mức giảm giá theo SL đang bật của 1 sản phẩm (gồm cả mức áp cho danh mục)."""
    if not product_or_id:
        return []
    if hasattr(product_or_id, 'id'):
        pid = int(product_or_id.id)
        if category_id is None:
            category_id = getattr(product_or_id, 'category_id', None)
    else:
        pid = int(product_or_id)
        if category_id is None:
            category_id = db.session.query(Product.category_id).filter_by(id=pid).scalar()

    conditions = [ProductQuantityDiscount.product_id == pid]
    if category_id is not None:
        conditions.append(ProductQuantityDiscount.category_id == int(category_id))

    rows = ProductQuantityDiscount.query.filter(
        ProductQuantityDiscount.is_active.is_(True),
        or_(*conditions),
    ).all()
    rows.sort(key=lambda r: (
        int(r.min_quantity or 1),
        int(r.max_quantity) if r.max_quantity is not None else 10**9,
        0 if r.product_id is not None else 1,
        int(r.id or 0),
    ))
    return rows


def get_best_quantity_discount_for_product(product, base_unit_price, quantity, rules=None):
    """Chọn mức giảm theo SL tốt nhất khớp với số lượng mua trong 1 lần mua."""
    qty = max(1, int(quantity or 1))
    if rules is None:
        rules = get_active_quantity_discounts_for_product(
            product.id, category_id=getattr(product, 'category_id', None)
        )

    eff_bounds = resolve_effective_quantity_bounds(rules, base_unit_price=base_unit_price)
    best_rule = None
    best_amount = 0
    best_key = (-1, -1, -1, -1, -1)
    for idx, rule in enumerate(rules):
        min_q, eff_max = _effective_bound_for_rule(eff_bounds, rule, idx)
        if not _quantity_rule_matches(rule, qty, max_override=eff_max):
            continue
        amount = calculate_quantity_discount_amount(rule, base_unit_price, qty, max_override=eff_max)
        if amount <= 0:
            continue
        # Ưu tiên giảm nhiều nhất; bằng nhau thì ưu tiên mức riêng của SP, mốc min cao hơn, khoảng hẹp hơn, mới hơn.
        is_prod_specific = 1 if getattr(rule, 'product_id', None) is not None else 0
        narrow_score = -int(eff_max) if eff_max is not None else -(10**9)
        key = (amount, is_prod_specific, min_q, narrow_score, int(getattr(rule, 'id', 0) or 0))
        if key > best_key:
            best_key = key
            best_rule = rule
            best_amount = amount
    return best_rule, best_amount


def calculate_product_order_pricing(product, user_id=None, quantity=1, manual_code=None):
    """Tính toán đầy đủ giá cuối cho 1 lần mua 1 sản phẩm.

    Kết hợp:
    - Giá bán hiện tại (kể cả sale đếm ngược `effective_price`)
    - Giá riêng theo user (`UserProductPrice` / `User.discount_percent`)
    - Tự áp ưu đãi tốt nhất giữa `DiscountCode` active và `ProductQuantityDiscount` active theo số lượng mua
    - Mã giảm giá nhập tay (nếu có): ưu tiên khi giảm >= ưu đãi tự động

    Trả về dict với `discount_code_obj` CHỈ là `DiscountCode | None` (không bao giờ
    trả `ProductQuantityDiscount` vào field này để tránh lỗi FK bảng `discount_usages`).
    """
    from models import UserProductPrice
    qty = max(1, int(quantity or 1))
    original_unit_price = float(product.effective_price or 0)
    base_unit_price = float(UserProductPrice.get_price(product, user_id) if user_id else original_unit_price)
    total_before_discount = base_unit_price * qty

    code_obj, code_amount = get_best_active_discount_for_product(
        product, total_before_discount, user_id=user_id
    )
    qty_rules = get_active_quantity_discounts_for_product(
        product.id, category_id=getattr(product, 'category_id', None)
    )
    qty_rule, qty_amount = get_best_quantity_discount_for_product(
        product, base_unit_price, qty, rules=qty_rules
    )

    if qty_amount > 0 and qty_amount >= code_amount:
        eff_bounds = resolve_effective_quantity_bounds(qty_rules, base_unit_price=base_unit_price)
        _, eff_max = _effective_bound_for_rule(eff_bounds, qty_rule)
        discount_amount = qty_amount
        discount_code_obj = None
        quantity_discount_obj = qty_rule
        discount_code_label = _quantity_rule_short_label(qty_rule, max_override=eff_max)
        discount_source = 'quantity'
    elif code_amount > 0 and code_obj is not None:
        discount_amount = code_amount
        discount_code_obj = code_obj
        quantity_discount_obj = None
        discount_code_label = code_obj.code
        discount_source = 'code'
    else:
        discount_amount = 0
        discount_code_obj = None
        quantity_discount_obj = None
        discount_code_label = None
        discount_source = None

    manual_valid = True
    manual_message = ''
    manual_code_clean = (manual_code or '').strip()
    if manual_code_clean:
        ok, msg, manual_amt, manual_obj = validate_discount_code(
            manual_code_clean,
            total_before_discount,
            user_id=user_id,
            cart_items=[{'product': product}],
        )
        if not ok:
            manual_valid = False
            manual_message = msg
        elif manual_amt >= discount_amount:
            discount_amount = manual_amt
            discount_code_obj = manual_obj
            quantity_discount_obj = None
            discount_code_label = manual_obj.code
            discount_source = 'code'

    total_after_discount = max(0, round(total_before_discount - discount_amount))
    return {
        'quantity': qty,
        'original_unit_price': original_unit_price,
        'base_unit_price': base_unit_price,
        'total_before_discount': total_before_discount,
        'discount_amount': discount_amount,
        'total_after_discount': total_after_discount,
        'unit_price_after_discount': total_after_discount / qty if qty else 0,
        'discount_code_obj': discount_code_obj,
        'quantity_discount_obj': quantity_discount_obj,
        'discount_code_label': discount_code_label if discount_amount > 0 else None,
        'discount_source': discount_source if discount_amount > 0 else None,
        'manual_valid': manual_valid,
        'manual_message': manual_message,
    }


def get_discounted_order_total(product, user_id=None, quantity=1):
    """Tính tổng tiền cuối cho một sản phẩm/số lượng theo giá riêng + ưu đãi active tốt nhất."""
    pricing = calculate_product_order_pricing(product, user_id=user_id, quantity=quantity)
    return (
        pricing['total_after_discount'],
        pricing['discount_code_obj'],
        pricing['discount_amount'],
        pricing['total_before_discount'],
        pricing['base_unit_price'],
    )


def get_display_price(product, user_id=None):
    """Giá cuối hiển thị cho 1 sản phẩm: giá riêng user-product + ưu đãi active tốt nhất."""
    total, discount, discount_amount, _, base_price = get_discounted_order_total(
        product, user_id=user_id, quantity=1
    )
    return total, discount, discount_amount, base_price


def build_product_pricing_meta(product, user_id=None, active_discounts=None, quantity_rules=None, usage_by_discount=None):
    """Tạo dict metadata giá cho frontend JS (chỉ dữ liệu của user hiện tại, không lộ dữ liệu user khác)."""
    from models import UserProductPrice
    orig_price = float(product.effective_price or 0)
    base_price = float(UserProductPrice.get_price(product, user_id) if user_id else orig_price)

    if active_discounts is None:
        now = datetime.utcnow()
        active_discounts = DiscountCode.query.filter(
            DiscountCode.deleted_at.is_(None),
            DiscountCode.is_active == True,
            or_(DiscountCode.start_date.is_(None), DiscountCode.start_date <= now),
            or_(DiscountCode.end_date.is_(None), DiscountCode.end_date >= now),
            or_(DiscountCode.usage_limit.is_(None), DiscountCode.used_count < DiscountCode.usage_limit),
        ).all()

    if quantity_rules is None:
        quantity_rules = get_active_quantity_discounts_for_product(
            product.id, category_id=getattr(product, 'category_id', None)
        )

    applicable_codes = []
    best_code_amt_1 = 0
    for d in active_discounts:
        if not _discount_applies_to_product(d, product):
            continue
        if user_id is not None and d.per_user_limit and d.per_user_limit > 0:
            if usage_by_discount is not None:
                used = usage_by_discount.get(d.id, 0)
            else:
                used = DiscountUsage.query.filter_by(discount_id=d.id, user_id=user_id).count()
            if used >= d.per_user_limit:
                continue
        applicable_codes.append({
            'type': d.discount_type,
            'value': float(d.discount_value or 0),
            'min_order': float(d.min_order_value or 0),
            'max_discount': float(d.max_discount_amount or 0),
        })
        if (d.min_order_value or 0) <= base_price:
            amt = calculate_discount_amount(d, base_price)
            if amt > best_code_amt_1:
                best_code_amt_1 = amt

    _, best_qty_amt_1 = get_best_quantity_discount_for_product(
        product, base_price, 1, rules=quantity_rules
    )
    best_amt_1 = max(best_code_amt_1, best_qty_amt_1)
    disp_price = max(0, round(base_price - best_amt_1))

    eff_bounds = resolve_effective_quantity_bounds(quantity_rules, base_unit_price=base_price)
    tiers = []
    for idx, r in enumerate(quantity_rules):
        min_q, eff_max = _effective_bound_for_rule(eff_bounds, r, idx)
        tiers.append({
            'min': min_q,
            'max': eff_max,
            'type': r.discount_type,
            'value': float(r.discount_value or 0),
            'note': getattr(r, 'note', '') or '',
            'label': _quantity_rule_short_label(r, max_override=eff_max),
            'range_label': format_quantity_range_label(min_q, eff_max),
        })
    return {
        'orig': orig_price,
        'base': base_price,
        'disp': disp_price,
        'tiers': tiers,
        'codes': applicable_codes,
    }


def validate_discount_code(code, order_total, user_id=None, cart_items=None):
    """
    Kiểm tra và tính toán mã giảm giá.
    Returns: (success, message, discount_amount, discount_obj)
    """
    code = (code or '').strip().upper()
    if not code:
        return False, 'Vui lòng nhập mã giảm giá', 0, None

    discount = DiscountCode.query.filter_by(code=code).filter(
        DiscountCode.deleted_at.is_(None)
    ).first()

    if not discount:
        return False, 'Mã giảm giá không tồn tại', 0, None

    now = datetime.utcnow()

    if not discount.is_active:
        return False, 'Mã giảm giá đang bị tắt', 0, None

    if discount.start_date and discount.start_date > now:
        return False, 'Mã giảm giá chưa đến thời gian sử dụng', 0, None

    if discount.end_date and discount.end_date < now:
        return False, 'Mã giảm giá đã hết hạn', 0, None

    if discount.usage_limit is not None and discount.used_count >= discount.usage_limit:
        return False, 'Mã giảm giá đã hết lượt sử dụng', 0, None

    if order_total < (discount.min_order_value or 0):
        min_val = int(discount.min_order_value or 0)
        return False, f'Đơn hàng tối thiểu {min_val:,}đ để dùng mã này'.replace(',', '.'), 0, None

    if cart_items:
        products = [item.get('product') for item in cart_items if item.get('product')]
        if products and not any(_discount_applies_to_product(discount, product) for product in products):
            return False, 'Mã giảm giá không áp dụng cho sản phẩm này', 0, None

    # Kiểm tra giới hạn mỗi user
    if user_id and discount.per_user_limit and discount.per_user_limit > 0:
        user_usage_count = DiscountUsage.query.filter_by(
            discount_id=discount.id, user_id=user_id
        ).count()
        if user_usage_count >= discount.per_user_limit:
            return False, 'Bạn đã sử dụng hết lượt cho mã này', 0, None

    # Tính tiền giảm
    if discount.discount_type == 'percentage':
        discount_amount = order_total * discount.discount_value / 100
        if discount.max_discount_amount and discount.max_discount_amount > 0:
            discount_amount = min(discount_amount, discount.max_discount_amount)
    else:
        discount_amount = discount.discount_value

    # Không giảm quá tổng đơn
    discount_amount = min(discount_amount, order_total)
    discount_amount = round(discount_amount)

    return True, 'Áp dụng mã giảm giá thành công', discount_amount, discount


# ==================== API VALIDATE (cho frontend checkout) ====================

@discounts_bp.route('/api/validate', methods=['POST'])
@login_required
def api_validate():
    """API kiểm tra mã giảm giá - dùng ở trang mua hàng"""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'success': False, 'message': 'Dữ liệu không hợp lệ'}), 400
    code = data.get('code', '')
    if not isinstance(code, str):
        return jsonify({'success': False, 'message': 'Mã giảm giá không hợp lệ'}), 400
    order_total = data.get('order_total', 0)
    if isinstance(order_total, bool):
        return jsonify({'success': False, 'message': 'Số tiền không hợp lệ'}), 400

    try:
        order_total = float(order_total)
    except (ValueError, TypeError):
        return jsonify({'success': False, 'message': 'Số tiền không hợp lệ'}), 400

    if not math.isfinite(order_total) or order_total < 0:
        return jsonify({'success': False, 'message': 'Số tiền không hợp lệ'}), 400

    success, message, discount_amount, discount = validate_discount_code(
        code, order_total, user_id=current_user.id
    )

    if success:
        return jsonify({
            'success': True,
            'message': message,
            'discount_amount': discount_amount,
            'total_before': order_total,
            'total_after': max(order_total - discount_amount, 0),
            'code': discount.code,
            'discount_type': discount.discount_type,
            'discount_value': discount.discount_value,
        })
    else:
        return jsonify({'success': False, 'message': message})


# ==================== ADMIN: DANH SÁCH ====================

@discounts_bp.route('/')
@login_required
@admin_required_discount
def index():
    """Trang quản lý mã giảm giá"""
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 10, type=int)
    search = request.args.get('search', '').strip()
    status_filter = request.args.get('status', '')
    type_filter = request.args.get('discount_type', '')

    if per_page not in [25, 50, 100, 200]:
        per_page = 25

    query = DiscountCode.query.filter(DiscountCode.deleted_at.is_(None))

    if search:
        query = query.filter(or_(
            DiscountCode.code.ilike(f'%{search}%'),
            DiscountCode.description.ilike(f'%{search}%')
        ))

    if type_filter:
        query = query.filter(DiscountCode.discount_type == type_filter)

    # Lọc theo trạng thái
    now = datetime.utcnow()
    if status_filter == 'active':
        query = query.filter(
            DiscountCode.is_active == True,
            or_(DiscountCode.start_date.is_(None), DiscountCode.start_date <= now),
            or_(DiscountCode.end_date.is_(None), DiscountCode.end_date > now),
        )
    elif status_filter == 'inactive':
        query = query.filter(DiscountCode.is_active == False)
    elif status_filter == 'expired':
        query = query.filter(DiscountCode.end_date < now)
    elif status_filter == 'scheduled':
        query = query.filter(DiscountCode.start_date > now)
    elif status_filter == 'exhausted':
        query = query.filter(
            DiscountCode.usage_limit.isnot(None),
            DiscountCode.used_count >= DiscountCode.usage_limit
        )

    discounts = query.order_by(DiscountCode.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    # Thống kê tổng
    all_codes = DiscountCode.query.filter(DiscountCode.deleted_at.is_(None))
    stats = {
        'total': all_codes.count(),
        'active': all_codes.filter(
            DiscountCode.is_active == True,
            or_(DiscountCode.start_date.is_(None), DiscountCode.start_date <= now),
            or_(DiscountCode.end_date.is_(None), DiscountCode.end_date > now),
        ).count(),
        'expired': all_codes.filter(DiscountCode.end_date < now).count(),
        'total_used': db.session.query(db.func.sum(DiscountCode.used_count)).filter(
            DiscountCode.deleted_at.is_(None)
        ).scalar() or 0,
    }

    from collections import OrderedDict
    categories = Category.catalog_order(include_hidden=True)

    # Danh sách user đang được giảm giá cố định (mua mọi sản phẩm được giảm %)
    user_discounts = User.query.filter(User.discount_percent > 0).order_by(
        User.discount_percent.desc()
    ).all()

    # Danh sách sản phẩm + cấu hình giảm giá theo số lượng từng sản phẩm / danh mục
    all_products = (
        Product.query.options(joinedload(Product.cat))
        .filter(Product.is_deleted.is_(False))
        .order_by(Product.category_id, Product.name, Product.id)
        .all()
    )
    products_by_category = OrderedDict()
    products_price_map = {}
    cat_product_prices = {}
    for p in all_products:
        cat_name = p.cat.name if p.cat else (p.category or 'Khác')
        products_by_category.setdefault(cat_name, []).append(p)
        eff_price = float(p.effective_price or 0)
        products_price_map[p.id] = {
            'name': p.name,
            'price': float(p.price or 0),
            'effective_price': eff_price,
            'category_id': p.category_id,
        }
        if p.category_id is not None:
            cat_product_prices.setdefault(p.category_id, []).append(eff_price)

    categories_meta_map = {}
    for c in categories:
        c_prices = cat_product_prices.get(c.id, [])
        categories_meta_map[c.id] = {
            'id': c.id,
            'name': c.name,
            'product_count': len(c_prices),
            'min_price': min(c_prices) if c_prices else 0,
            'max_price': max(c_prices) if c_prices else 0,
        }

    quantity_discounts = (
        ProductQuantityDiscount.query.options(
            joinedload(ProductQuantityDiscount.product),
            joinedload(ProductQuantityDiscount.category),
        )
        .outerjoin(Product, ProductQuantityDiscount.product_id == Product.id)
        .outerjoin(Category, ProductQuantityDiscount.category_id == Category.id)
        .order_by(
            ProductQuantityDiscount.category_id.is_(None).asc(),
            db.func.coalesce(Category.name, Product.name, '').asc(),
            ProductQuantityDiscount.min_quantity.asc(),
            ProductQuantityDiscount.max_quantity.asc(),
            ProductQuantityDiscount.id.asc(),
        )
        .all()
    )
    quantity_discounts_data = {}
    for r in quantity_discounts:
        quantity_discounts_data[r.id] = {
            'id': r.id,
            'scope_type': r.scope_type,
            'product_id': r.product_id or '',
            'category_id': r.category_id or '',
            'min_quantity': int(r.min_quantity),
            'max_quantity': int(r.max_quantity) if r.max_quantity is not None else '',
            'qty_mode': 'range' if r.max_quantity is not None else 'from_up',
            'discount_type': r.discount_type,
            'discount_value': float(r.discount_value),
            'is_active': bool(r.is_active),
            'note': r.note or '',
        }

    # Build all-discount data dict for JS edit modal (safe tojson)
    all_for_edit = DiscountCode.query.filter(DiscountCode.deleted_at.is_(None)).all()
    discounts_data = {}
    for d in all_for_edit:
        discounts_data[d.id] = {
            'code': d.code,
            'description': d.description or '',
            'discount_type': d.discount_type,
            'discount_value': d.discount_value,
            'min_order_value': d.min_order_value or 0,
            'max_discount_amount': d.max_discount_amount or 0,
            'usage_limit': d.usage_limit or 0,
            'per_user_limit': d.per_user_limit or 1,
            'start_date': d.start_date.strftime('%Y-%m-%dT%H:%M') if d.start_date else '',
            'end_date': d.end_date.strftime('%Y-%m-%dT%H:%M') if d.end_date else '',
            'is_active': bool(d.is_active),
            'internal_note': d.internal_note or '',
        }

    return render_template('admin/discounts.html',
                           discounts=discounts,
                           stats=stats,
                           search=search,
                           status_filter=status_filter,
                           type_filter=type_filter,
                           per_page=per_page,
                           categories=categories,
                           categories_meta_map=categories_meta_map,
                           user_discounts=user_discounts,
                           all_products=all_products,
                           products_by_category=products_by_category,
                           products_price_map=products_price_map,
                           quantity_discounts=quantity_discounts,
                           quantity_discounts_data=quantity_discounts_data,
                           discounts_data=discounts_data)


# ==================== ADMIN: GIẢM GIÁ THEO SỐ LƯỢNG SẢN PHẨM ====================

def _parse_quantity_discount_form(form, exclude_rule_id=None):
    """Validate và trích xuất dữ liệu form cấu hình giảm giá theo SL (theo sản phẩm hoặc danh mục)."""
    errors = []

    raw_scope = (form.get('scope_type') or '').strip().lower()
    raw_product_id = (form.get('product_id') or '').strip()
    raw_category_id = (form.get('category_id') or '').strip()
    if raw_scope not in ('product', 'category'):
        scope_type = 'category' if (raw_category_id and not raw_product_id) else 'product'
    else:
        scope_type = raw_scope

    product = None
    category = None
    if scope_type == 'category':
        try:
            category_id = int(raw_category_id)
            category = db.session.get(Category, category_id)
            if not category:
                errors.append('Danh mục không tồn tại.')
        except (ValueError, TypeError):
            errors.append('Vui lòng chọn danh mục hợp lệ.')
    else:
        try:
            product_id = int(raw_product_id)
            product = Product.query.filter_by(id=product_id, is_deleted=False).first()
            if not product:
                errors.append('Sản phẩm không tồn tại hoặc đã bị xóa.')
        except (ValueError, TypeError):
            errors.append('Vui lòng chọn sản phẩm hợp lệ.')

    qty_mode = (form.get('qty_mode') or '').strip()
    raw_min_qty = (form.get('min_quantity') or '').strip()
    raw_max_qty = (form.get('max_quantity') or '').strip()
    if qty_mode not in ('from_up', 'range'):
        qty_mode = 'range' if raw_max_qty != '' else 'from_up'

    min_quantity = None
    try:
        min_quantity = int(raw_min_qty)
        if min_quantity < 1 or min_quantity > 1_000_000:
            errors.append('Số lượng tối thiểu phải từ 1 đến 1.000.000.')
    except (ValueError, TypeError):
        errors.append('Số lượng tối thiểu không hợp lệ.')

    max_quantity = None
    if qty_mode == 'range':
        if raw_max_qty == '':
            errors.append('Vui lòng nhập số lượng tối đa khi chọn khoảng từ ... đến ....')
        else:
            try:
                max_quantity = int(raw_max_qty)
                if max_quantity < 1 or max_quantity > 1_000_000:
                    errors.append('Số lượng tối đa phải từ 1 đến 1.000.000.')
                elif min_quantity is not None and max_quantity < min_quantity:
                    errors.append('Số lượng tối đa phải lớn hơn hoặc bằng số lượng tối thiểu.')
            except (ValueError, TypeError):
                errors.append('Số lượng tối đa không hợp lệ.')

    discount_type = (form.get('discount_type') or '').strip()
    if discount_type not in ('percentage', 'unit_price'):
        errors.append('Hình thức ưu đãi không hợp lệ.')

    raw_value = (form.get('discount_value') or '').strip()
    discount_value = None
    try:
        discount_value = float(raw_value)
        if not math.isfinite(discount_value) or discount_value <= 0:
            errors.append('Giá trị ưu đãi phải lớn hơn 0.')
        elif discount_type == 'percentage' and discount_value > 100:
            errors.append('Phần trăm giảm không được vượt quá 100%.')
        elif discount_type == 'unit_price' and discount_value > 1_000_000_000:
            errors.append('Đơn giá không hợp lệ.')
    except (ValueError, TypeError):
        errors.append('Giá trị ưu đãi không hợp lệ.')

    note = (form.get('note') or '').strip()[:255]
    is_active = form.get('is_active') == 'on'

    adjust_existing = []
    adjust_notes = []
    if not errors:
        scope_query = None
        if scope_type == 'category' and category is not None:
            scope_query = ProductQuantityDiscount.query.filter(
                ProductQuantityDiscount.category_id == category.id,
                ProductQuantityDiscount.product_id.is_(None),
            )
            dup_msg = 'Danh mục này đã có cấu hình trùng mốc số lượng này. Hãy sửa cấu hình cũ.'
        elif product is not None:
            scope_query = ProductQuantityDiscount.query.filter(
                ProductQuantityDiscount.product_id == product.id,
                ProductQuantityDiscount.category_id.is_(None),
            )
            dup_msg = 'Sản phẩm này đã có cấu hình trùng mốc số lượng này. Hãy sửa cấu hình cũ.'
        else:
            dup_msg = ''

        if scope_query is not None:
            if exclude_rule_id is not None:
                scope_query = scope_query.filter(ProductQuantityDiscount.id != exclude_rule_id)
            existing_rules = scope_query.all()

            # 1) Kiểm tra trùng nguyên vẹn trước khi tự động tách đầu mốc
            for ex in existing_rules:
                if int(ex.min_quantity) == min_quantity and (
                    (max_quantity is None and ex.max_quantity is None)
                    or (max_quantity is not None and ex.max_quantity is not None and int(ex.max_quantity) == max_quantity)
                ):
                    errors.append(dup_msg)
                    break

            # 2) Tự xử lý chạm đầu mốc giữa các mức đang bật cùng phạm vi
            #    VD: đã có 5000–10000, thêm 10000–20000 => tự chỉnh mức cũ thành 5000–9999.
            #    Hoặc đã có 10000–20000, thêm 5000–10000 => tự chỉnh mức mới thành 5000–9999.
            if not errors and is_active:
                planned_ex_max = {
                    ex.id: (int(ex.max_quantity) if ex.max_quantity is not None else None)
                    for ex in existing_rules
                }
                for ex in existing_rules:
                    if not ex.is_active:
                        continue
                    ex_min = int(ex.min_quantity)
                    ex_max = planned_ex_max[ex.id]
                    if ex_max is not None and ex_max == min_quantity and ex_min < ex_max:
                        new_ex_max = min_quantity - 1
                        planned_ex_max[ex.id] = new_ex_max
                        adjust_existing.append((ex, new_ex_max))
                        adjust_notes.append(f'mức cũ {ex_min}–{ex_max} → {ex_min}–{new_ex_max}')
                    elif max_quantity is not None and max_quantity == ex_min and min_quantity < max_quantity:
                        old_max = max_quantity
                        max_quantity = ex_min - 1
                        adjust_notes.append(f'mức mới {min_quantity}–{old_max} → {min_quantity}–{max_quantity}')

                # Kiểm tra trùng mốc sau khi tự chỉnh
                seen_bounds = {(min_quantity, max_quantity)}
                for ex in existing_rules:
                    bound = (int(ex.min_quantity), planned_ex_max[ex.id])
                    if bound in seen_bounds:
                        errors.append(dup_msg)
                        break
                    seen_bounds.add(bound)

                # Chặn chồng lấn thực sự giữa 2 khoảng có chặn trên (VD: 5000–15000 và 10000–20000)
                if not errors and max_quantity is not None:
                    for ex in existing_rules:
                        if not ex.is_active:
                            continue
                        ex_min = int(ex.min_quantity)
                        ex_max = planned_ex_max[ex.id]
                        if ex_max is None:
                            continue
                        if min_quantity <= ex_max and ex_min <= max_quantity:
                            errors.append(
                                f'Khoảng {min_quantity}–{max_quantity} bị chồng lấn với mức đã có '
                                f'({format_quantity_range_label(ex_min, ex_max)}).'
                            )
                            break

    return errors, {
        'scope_type': scope_type,
        'product': product,
        'category': category,
        'min_quantity': min_quantity,
        'max_quantity': max_quantity,
        'discount_type': discount_type,
        'discount_value': discount_value,
        'note': note or None,
        'is_active': is_active,
        'adjust_existing': adjust_existing,
        'adjust_notes': adjust_notes,
    }


@discounts_bp.route('/quantity/create', methods=['POST'])
@login_required
@admin_required_discount
def create_quantity_discount():
    """Thêm mức giảm giá theo số lượng trong 1 lần mua cho 1 sản phẩm hoặc toàn bộ danh mục."""
    errors, parsed = _parse_quantity_discount_form(request.form)
    if errors:
        for err in errors:
            flash(err, 'danger')
        return redirect(url_for('discounts.index') + '#quantity-discounts')

    product = parsed['product']
    category = parsed['category']
    for ex_rule, new_ex_max in parsed.get('adjust_existing') or ():
        ex_rule.max_quantity = new_ex_max
    rule = ProductQuantityDiscount(
        product_id=product.id if product else None,
        category_id=category.id if category else None,
        min_quantity=parsed['min_quantity'],
        max_quantity=parsed['max_quantity'],
        discount_type=parsed['discount_type'],
        discount_value=parsed['discount_value'],
        note=parsed['note'],
        is_active=parsed['is_active'],
    )
    db.session.add(rule)
    db.session.commit()

    target_name = f'danh mục "{category.name}"' if category else product.name
    val_text = (
        f"giảm {parsed['discount_value']:g}%"
        if parsed['discount_type'] == 'percentage'
        else f"giá {int(round(parsed['discount_value'])):,}đ/SP".replace(',', '.')
    )
    write_audit_log(
        action='discount.quantity_create',
        action_label=f'Thêm giảm giá theo SL cho {target_name} ({rule.quantity_range_label}: {val_text})',
        target_type='product_quantity_discount',
        target_id=rule.id,
        target_label=rule.target_label,
        status='success',
        metadata={
            'scope_type': parsed['scope_type'],
            'product_id': product.id if product else None,
            'category_id': category.id if category else None,
            'min_quantity': rule.min_quantity,
            'max_quantity': rule.max_quantity,
            'discount_type': rule.discount_type,
            'discount_value': rule.discount_value,
        },
    )

    msg = f'Đã thêm ưu đãi "{rule.quantity_range_label} → {val_text}" cho {target_name}.'
    if parsed.get('adjust_notes'):
        msg += ' Tự tách đầu mốc trùng: ' + '; '.join(parsed['adjust_notes']) + '.'
    flash(msg, 'success')
    return redirect(url_for('discounts.index') + '#quantity-discounts')


@discounts_bp.route('/quantity/<int:rule_id>/update', methods=['POST'])
@login_required
@admin_required_discount
def update_quantity_discount(rule_id):
    """Cập nhật mức giảm giá theo số lượng."""
    rule = db.session.get(ProductQuantityDiscount, rule_id)
    if not rule:
        flash('Không tìm thấy cấu hình giảm giá theo số lượng.', 'danger')
        return redirect(url_for('discounts.index') + '#quantity-discounts')

    errors, parsed = _parse_quantity_discount_form(request.form, exclude_rule_id=rule.id)
    if errors:
        for err in errors:
            flash(err, 'danger')
        return redirect(url_for('discounts.index') + '#quantity-discounts')

    product = parsed['product']
    category = parsed['category']
    for ex_rule, new_ex_max in parsed.get('adjust_existing') or ():
        ex_rule.max_quantity = new_ex_max
    rule.product_id = product.id if product else None
    rule.category_id = category.id if category else None
    rule.min_quantity = parsed['min_quantity']
    rule.max_quantity = parsed['max_quantity']
    rule.discount_type = parsed['discount_type']
    rule.discount_value = parsed['discount_value']
    rule.note = parsed['note']
    rule.is_active = parsed['is_active']
    db.session.commit()

    target_name = f'danh mục "{category.name}"' if category else product.name
    write_audit_log(
        action='discount.quantity_update',
        action_label=f'Cập nhật giảm giá theo SL cho {target_name} ({rule.quantity_range_label})',
        target_type='product_quantity_discount',
        target_id=rule.id,
        target_label=rule.target_label,
        status='success',
        metadata={
            'scope_type': parsed['scope_type'],
            'product_id': product.id if product else None,
            'category_id': category.id if category else None,
            'min_quantity': rule.min_quantity,
            'max_quantity': rule.max_quantity,
            'discount_type': rule.discount_type,
            'discount_value': rule.discount_value,
            'is_active': rule.is_active,
        },
    )

    msg = f'Đã cập nhật mức giảm giá theo SL cho {target_name}.'
    if parsed.get('adjust_notes'):
        msg += ' Tự tách đầu mốc trùng: ' + '; '.join(parsed['adjust_notes']) + '.'
    flash(msg, 'success')
    return redirect(url_for('discounts.index') + '#quantity-discounts')


@discounts_bp.route('/quantity/<int:rule_id>/toggle', methods=['POST'])
@login_required
@admin_required_discount
def toggle_quantity_discount(rule_id):
    """Bật/tắt nhanh cấu hình giảm giá theo số lượng."""
    rule = ProductQuantityDiscount.query.get_or_404(rule_id)
    rule.is_active = not rule.is_active
    db.session.commit()

    status_text = 'bật' if rule.is_active else 'tắt'
    target_name = rule.target_label
    write_audit_log(
        action='discount.quantity_toggle',
        action_label=f'Đã {status_text} giảm giá theo SL ({rule.quantity_range_label}) cho {target_name}',
        target_type='product_quantity_discount',
        target_id=rule.id,
        target_label=target_name,
        status='success',
        metadata={'is_active': rule.is_active},
    )

    flash(f'Đã {status_text} mức giảm theo SL cho "{target_name}".', 'success')
    return redirect(url_for('discounts.index') + '#quantity-discounts')


@discounts_bp.route('/quantity/<int:rule_id>/delete', methods=['POST'])
@login_required
@admin_required_discount
def delete_quantity_discount(rule_id):
    """Xóa cấu hình giảm giá theo số lượng."""
    rule = ProductQuantityDiscount.query.get_or_404(rule_id)
    target_name = rule.target_label
    label = rule.quantity_range_label
    db.session.delete(rule)
    db.session.commit()

    write_audit_log(
        action='discount.quantity_delete',
        action_label=f'Xóa giảm giá theo SL ({label}) cho {target_name}',
        target_type='product_quantity_discount',
        target_id=rule_id,
        target_label=target_name,
        status='success',
    )

    flash(f'Đã xóa mức giảm theo SL ({label}) của "{target_name}".', 'success')
    return redirect(url_for('discounts.index') + '#quantity-discounts')


# ==================== ADMIN: GIẢM GIÁ THEO USER ====================

@discounts_bp.route('/users/set', methods=['POST'])
@login_required
@admin_required_discount
def set_user_discount():
    """Gán % giảm giá cố định cho 1 user (mua mọi sản phẩm được giảm)."""
    username = (request.form.get('username') or '').strip()
    percent_raw = request.form.get('discount_percent', '')

    if not username:
        flash('Vui lòng nhập tên đăng nhập.', 'danger')
        return redirect(url_for('discounts.index'))

    user = User.query.filter(
        db.func.lower(User.username) == username.lower()
    ).first()
    if not user:
        flash(f'Không tìm thấy user "{username}".', 'danger')
        return redirect(url_for('discounts.index'))

    try:
        percent = float(percent_raw)
    except (ValueError, TypeError):
        flash('Phần trăm giảm không hợp lệ.', 'danger')
        return redirect(url_for('discounts.index'))

    if not math.isfinite(percent) or percent < 0 or percent > 100:
        flash('Phần trăm giảm phải từ 0 đến 100.', 'danger')
        return redirect(url_for('discounts.index'))

    user.discount_percent = percent
    db.session.commit()

    write_audit_log(
        action='discount.user_set',
        action_label=f'Đặt giảm giá {percent}% cho {user.username}',
        target_type='user',
        target_id=user.id,
        target_label=user.username,
        status='success',
        metadata={'discount_percent': percent},
    )

    if percent > 0:
        flash(f'Đã đặt giảm {percent:g}% cho user "{user.username}".', 'success')
    else:
        flash(f'Đã bỏ giảm giá cho user "{user.username}".', 'success')
    return redirect(url_for('discounts.index'))


@discounts_bp.route('/users/<int:user_id>/remove', methods=['POST'])
@login_required
@admin_required_discount
def remove_user_discount(user_id):
    """Bỏ giảm giá cố định của 1 user."""
    user = User.query.get_or_404(user_id)
    user.discount_percent = 0
    db.session.commit()

    write_audit_log(
        action='discount.user_remove',
        action_label=f'Bỏ giảm giá cho {user.username}',
        target_type='user',
        target_id=user.id,
        target_label=user.username,
        status='success',
    )

    flash(f'Đã bỏ giảm giá cho user "{user.username}".', 'success')
    return redirect(url_for('discounts.index'))


# ==================== ADMIN: TẠO MÃ ====================

@discounts_bp.route('/create', methods=['POST'])
@login_required
@admin_required_discount
def create():
    """Tạo mã giảm giá mới"""
    code = (request.form.get('code') or '').strip().upper()
    description = (request.form.get('description') or '').strip()
    discount_type = request.form.get('discount_type', 'percentage')
    discount_value = request.form.get('discount_value', 0)
    min_order_value = request.form.get('min_order_value', 0)
    max_discount_amount = request.form.get('max_discount_amount', '')
    usage_limit = request.form.get('usage_limit', '')
    per_user_limit = request.form.get('per_user_limit', 1)
    start_date = request.form.get('start_date', '')
    end_date = request.form.get('end_date', '')
    is_active = request.form.get('is_active') == 'on'
    scope_type = request.form.get('scope_type', 'all')
    scope_value = request.form.get('scope_value', '')
    internal_note = (request.form.get('internal_note') or '').strip()

    # Validate
    errors = []
    if not code:
        errors.append('Mã giảm giá không được để trống.')
    elif not all(c.isalnum() or c in '-_' for c in code):
        errors.append('Mã chỉ được chứa A-Z, 0-9, dấu gạch ngang hoặc gạch dưới.')
    elif DiscountCode.query.filter_by(code=code).filter(DiscountCode.deleted_at.is_(None)).first():
        errors.append(f'Mã "{code}" đã tồn tại.')

    if discount_type not in ('percentage', 'fixed'):
        errors.append('Loại giảm không hợp lệ.')

    if scope_type not in ('all', 'product', 'category'):
        errors.append('Phạm vi áp dụng không hợp lệ.')

    try:
        discount_value = float(discount_value)
        if not math.isfinite(discount_value) or discount_value <= 0:
            errors.append('Giá trị giảm phải lớn hơn 0.')
        if discount_type == 'percentage' and discount_value > 100:
            errors.append('Giảm theo % không được vượt quá 100.')
    except (ValueError, TypeError):
        errors.append('Giá trị giảm không hợp lệ.')

    try:
        min_order_value = float(min_order_value) if min_order_value else 0
        if not math.isfinite(min_order_value) or min_order_value < 0:
            errors.append('Đơn tối thiểu không được âm.')
    except (ValueError, TypeError):
        errors.append('Đơn tối thiểu không hợp lệ.')

    max_disc = None
    if max_discount_amount:
        try:
            max_disc = float(max_discount_amount)
            if not math.isfinite(max_disc) or max_disc < 0:
                errors.append('Mức giảm tối đa không được âm.')
        except (ValueError, TypeError):
            errors.append('Mức giảm tối đa không hợp lệ.')

    u_limit = None
    if usage_limit:
        try:
            u_limit = int(usage_limit)
            if u_limit <= 0:
                errors.append('Tổng lượt sử dụng phải lớn hơn 0.')
        except (ValueError, TypeError):
            errors.append('Tổng lượt sử dụng không hợp lệ.')

    try:
        per_user_limit = int(per_user_limit) if per_user_limit != '' and per_user_limit is not None else 1
        if per_user_limit < 1:
            errors.append('Giới hạn mỗi user phải ít nhất là 1.')
    except (ValueError, TypeError):
        errors.append('Giới hạn mỗi user không hợp lệ.')
        per_user_limit = 1

    s_date = None
    e_date = None
    if start_date:
        try:
            s_date = datetime.strptime(start_date, '%Y-%m-%dT%H:%M')
        except ValueError:
            try:
                s_date = datetime.strptime(start_date, '%Y-%m-%d')
            except ValueError:
                errors.append('Ngày bắt đầu không hợp lệ.')

    if end_date:
        try:
            e_date = datetime.strptime(end_date, '%Y-%m-%dT%H:%M')
        except ValueError:
            try:
                e_date = datetime.strptime(end_date, '%Y-%m-%d')
            except ValueError:
                errors.append('Ngày kết thúc không hợp lệ.')

    if s_date and e_date and e_date <= s_date:
        errors.append('Ngày kết thúc phải sau ngày bắt đầu.')

    if e_date and e_date < datetime.utcnow():
        errors.append('Không thể tạo mã đã hết hạn.')

    if errors:
        for err in errors:
            flash(err, 'danger')
        return redirect(url_for('discounts.index'))

    discount = DiscountCode(
        code=code,
        description=description,
        discount_type=discount_type,
        discount_value=discount_value,
        min_order_value=min_order_value,
        max_discount_amount=max_disc,
        usage_limit=u_limit,
        per_user_limit=per_user_limit,
        start_date=s_date,
        end_date=e_date,
        is_active=is_active,
        scope_type=scope_type,
        scope_value=scope_value if scope_type != 'all' else None,
        internal_note=internal_note,
        created_by=current_user.id,
    )
    db.session.add(discount)
    db.session.commit()

    write_audit_log(
        action='discount.create',
        action_label=f'Tạo mã giảm giá {code}',
        target_type='discount',
        target_id=discount.id,
        target_label=code,
        status='success',
        metadata={'discount_type': discount_type, 'discount_value': discount_value},
    )

    flash(f'Tạo mã giảm giá "{code}" thành công!', 'success')
    return redirect(url_for('discounts.index'))


# ==================== ADMIN: CẬP NHẬT MÃ ====================

@discounts_bp.route('/<int:discount_id>/update', methods=['POST'])
@login_required
@admin_required_discount
def update(discount_id):
    """Cập nhật mã giảm giá"""
    discount = DiscountCode.query.filter_by(id=discount_id).filter(
        DiscountCode.deleted_at.is_(None)
    ).first_or_404()

    code = (request.form.get('code') or '').strip().upper()
    description = (request.form.get('description') or '').strip()
    discount_type = request.form.get('discount_type', 'percentage')
    discount_value = request.form.get('discount_value', 0)
    min_order_value = request.form.get('min_order_value', 0)
    max_discount_amount = request.form.get('max_discount_amount', '')
    usage_limit = request.form.get('usage_limit', '')
    per_user_limit = request.form.get('per_user_limit', 1)
    start_date = request.form.get('start_date', '')
    end_date = request.form.get('end_date', '')
    is_active = request.form.get('is_active') == 'on'
    scope_type = request.form.get('scope_type', 'all')
    scope_value = request.form.get('scope_value', '')
    internal_note = (request.form.get('internal_note') or '').strip()

    errors = []
    if not code:
        errors.append('Mã giảm giá không được để trống.')
    elif not all(c.isalnum() or c in '-_' for c in code):
        errors.append('Mã chỉ được chứa A-Z, 0-9, dấu gạch ngang hoặc gạch dưới.')
    else:
        existing = DiscountCode.query.filter_by(code=code).filter(
            DiscountCode.deleted_at.is_(None), DiscountCode.id != discount.id
        ).first()
        if existing:
            errors.append(f'Mã "{code}" đã tồn tại.')

    if discount_type not in ('percentage', 'fixed'):
        errors.append('Loại giảm không hợp lệ.')

    if scope_type not in ('all', 'product', 'category'):
        errors.append('Phạm vi áp dụng không hợp lệ.')

    try:
        discount_value = float(discount_value)
        if not math.isfinite(discount_value) or discount_value <= 0:
            errors.append('Giá trị giảm phải lớn hơn 0.')
        if discount_type == 'percentage' and discount_value > 100:
            errors.append('Giảm theo % không được vượt quá 100.')
    except (ValueError, TypeError):
        errors.append('Giá trị giảm không hợp lệ.')

    try:
        min_order_value = float(min_order_value) if min_order_value else 0
        if not math.isfinite(min_order_value) or min_order_value < 0:
            errors.append('Đơn tối thiểu không được âm.')
    except (ValueError, TypeError):
        errors.append('Đơn tối thiểu không hợp lệ.')
        min_order_value = 0

    max_disc = None
    if max_discount_amount:
        try:
            max_disc = float(max_discount_amount)
            if not math.isfinite(max_disc) or max_disc < 0:
                errors.append('Mức giảm tối đa không được âm.')
        except (ValueError, TypeError):
            errors.append('Mức giảm tối đa không hợp lệ.')

    u_limit = None
    if usage_limit:
        try:
            u_limit = int(usage_limit)
            if u_limit <= 0:
                errors.append('Tổng lượt sử dụng phải lớn hơn 0.')
        except (ValueError, TypeError):
            errors.append('Tổng lượt sử dụng không hợp lệ.')

    try:
        per_user_limit = int(per_user_limit) if per_user_limit != '' and per_user_limit is not None else 1
        if per_user_limit < 1:
            errors.append('Giới hạn mỗi user phải ít nhất là 1.')
    except (ValueError, TypeError):
        errors.append('Giới hạn mỗi user không hợp lệ.')
        per_user_limit = 1

    s_date = None
    e_date = None
    if start_date:
        try:
            s_date = datetime.strptime(start_date, '%Y-%m-%dT%H:%M')
        except ValueError:
            try:
                s_date = datetime.strptime(start_date, '%Y-%m-%d')
            except ValueError:
                errors.append('Ngày bắt đầu không hợp lệ.')
    if end_date:
        try:
            e_date = datetime.strptime(end_date, '%Y-%m-%dT%H:%M')
        except ValueError:
            try:
                e_date = datetime.strptime(end_date, '%Y-%m-%d')
            except ValueError:
                errors.append('Ngày kết thúc không hợp lệ.')

    if s_date and e_date and e_date <= s_date:
        errors.append('Ngày kết thúc phải sau ngày bắt đầu.')

    if errors:
        for err in errors:
            flash(err, 'danger')
        return redirect(url_for('discounts.index'))

    discount.code = code
    discount.description = description
    discount.discount_type = discount_type
    discount.discount_value = discount_value
    discount.min_order_value = min_order_value
    discount.max_discount_amount = max_disc
    discount.usage_limit = u_limit
    discount.per_user_limit = per_user_limit
    discount.start_date = s_date
    discount.end_date = e_date
    discount.is_active = is_active
    discount.scope_type = scope_type
    discount.scope_value = scope_value if scope_type != 'all' else None
    discount.internal_note = internal_note

    db.session.commit()

    write_audit_log(
        action='discount.update',
        action_label=f'Cập nhật mã giảm giá {code}',
        target_type='discount',
        target_id=discount.id,
        target_label=code,
        status='success',
    )

    flash(f'Cập nhật mã "{code}" thành công!', 'success')
    return redirect(url_for('discounts.index'))


# ==================== ADMIN: BẬT/TẮT ====================

@discounts_bp.route('/<int:discount_id>/toggle', methods=['POST'])
@login_required
@admin_required_discount
def toggle(discount_id):
    """Bật/tắt nhanh mã giảm giá"""
    discount = DiscountCode.query.filter_by(id=discount_id).filter(
        DiscountCode.deleted_at.is_(None)
    ).first_or_404()

    discount.is_active = not discount.is_active
    db.session.commit()

    status_text = 'bật' if discount.is_active else 'tắt'
    write_audit_log(
        action='discount.toggle',
        action_label=f'Đã {status_text} mã giảm giá {discount.code}',
        target_type='discount',
        target_id=discount.id,
        target_label=discount.code,
        status='success',
        metadata={'is_active': discount.is_active},
    )

    flash(f'Đã {status_text} mã "{discount.code}".', 'success')
    return redirect(url_for('discounts.index'))


# ==================== ADMIN: XÓA ====================

@discounts_bp.route('/<int:discount_id>/delete', methods=['POST'])
@login_required
@admin_required_discount
def delete(discount_id):
    """Soft delete mã giảm giá"""
    discount = DiscountCode.query.filter_by(id=discount_id).filter(
        DiscountCode.deleted_at.is_(None)
    ).first_or_404()

    # Nếu mã đã được sử dụng -> soft delete
    if discount.used_count > 0:
        discount.deleted_at = utc_now()
        discount.is_active = False
    else:
        db.session.delete(discount)

    db.session.commit()

    write_audit_log(
        action='discount.delete',
        action_label=f'Xóa mã giảm giá {discount.code}',
        target_type='discount',
        target_id=discount.id,
        target_label=discount.code,
        status='success',
    )

    flash(f'Đã xóa mã "{discount.code}".', 'success')
    return redirect(url_for('discounts.index'))

