# ============================================================
# ROUTE: CHỨC NĂNG CHÍNH (MAIN)
# ============================================================
# Chứa các route: trang chủ, giới thiệu
# ============================================================

from flask import Blueprint, render_template, request, jsonify, Response, redirect, url_for, current_app, send_from_directory
from flask_login import current_user
from models import (
    db, Product, Category, Order, OrderItem, WalletTransaction, User,
    AccountItem, PrivateAccountDelivery, Setting, DiscountCode, DiscountUsage,
    ProductQuantityDiscount, UserProductPrice, VIP_TOOL_VIRTUAL_STOCK, CONTACT_ADMIN_STOCK,
)
from collections import OrderedDict
from datetime import datetime, timedelta
from types import SimpleNamespace
import math
import os
import sys
import threading
from functools import wraps
import time
from sqlalchemy import event, func, or_, case, and_
from sqlalchemy.orm import joinedload, load_only
from flask_babel import gettext as _
import requests
from .weather_api import WeatherAPI
from utils.url_safety import safe_redirect_target
from utils.ip_helper import (
    _get_trusted_networks,
    _is_failover_authenticated,
    _parse_ip,
    _should_trust_proxy_headers,
)

main_bp = Blueprint('main', __name__)

# Short-TTL in-memory cache for read-heavy public storefront snapshots.
# Polling chạy mỗi 10s nên TTL 15s để 2 poll liên tiếp trúng cache, giảm tải Neon.
# Storefront writes invalidate immediately; tool history alone does not change it.
_HOME_CACHE_TTL = 15.0
_HOME_CACHE_REFRESH_GRACE = 15.0
_home_cache_lock = threading.Lock()
_home_cache = {
    'version': 0,
    'stocks': None,
    'catalog': None,          # (version, expires_at, snapshot_dict)
    'recent_public': None,    # (version, expires_at, (orders, deposits))
    'recent_admin': None,     # (version, expires_at, (orders, deposits))
    'recent_html_public': None,  # (version, expires_at, html_str)
    'recent_html_admin': None,   # (version, expires_at, html_str)
}


_refresh_locks = {key: threading.Lock() for key in ('catalog', 'stocks', 'recent_public', 'recent_admin')}


def _serialize_refresh(key):
    """Refresh expired display data in background, bounded to 15s of grace.

    Writes still clear entries immediately. Purchases always validate live stock
    and prices independently of these display snapshots.
    """
    def decorate(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            wait_for_refresh = kwargs.pop('_wait_for_refresh', False)
            name = key(*args, **kwargs) if callable(key) else key
            with _home_cache_lock:
                entry = _home_cache[name]
                valid = entry and entry[0] == _home_cache['version']
            now = time.monotonic()
            if valid and now < entry[1]:
                return entry[2]
            if valid and not wait_for_refresh and now < entry[1] + _HOME_CACHE_REFRESH_GRACE:
                lock = _refresh_locks[name]
                if lock.acquire(blocking=False):
                    app = current_app._get_current_object()

                    def refresh():
                        try:
                            with app.app_context():
                                fn(*args, **kwargs)
                        except Exception:
                            app.logger.exception('Storefront snapshot refresh failed: %s', name)
                        finally:
                            lock.release()

                    try:
                        threading.Thread(target=refresh, name='refresh-' + name, daemon=True).start()
                    except Exception:
                        lock.release()
                        raise
                return entry[2]
            with _refresh_locks[name]:
                return fn(*args, **kwargs)
        return wrapped
    return decorate


def invalidate_home_cache():
    """Invalidate cached storefront snapshots immediately after DB writes."""
    with _home_cache_lock:
        _home_cache['version'] += 1
        _home_cache['stocks'] = None
        _home_cache['catalog'] = None
        _home_cache['recent_public'] = None
        _home_cache['recent_admin'] = None
        _home_cache['recent_html_public'] = None
        _home_cache['recent_html_admin'] = None


# Bảng chỉ ghi lịch sử tool/audit: commit/bulk-write của chúng không đổi tồn kho cửa hàng.
_NON_STOREFRONT_TABLES = frozenset({
    'audit_logs',
    'check_comment_histories',
    'comment_console_runs',
    'comment_console_run_items',
    'get_cookie_token_runs',
    'get_cookie_token_run_items',
    'telegram_links',
    'telegram_tickets',
    'telegram_ticket_messages',
    'login_history',
    'creation_machine_stats',
    'ip_quality_records',
})


def _is_non_storefront_row(row):
    try:
        table = getattr(getattr(row, '__mapper__', None), 'local_table', None)
        name = getattr(table, 'name', None)
    except Exception:
        name = None
    return name in _NON_STOREFRONT_TABLES


@event.listens_for(db.session.__class__, 'before_flush')
def _track_storefront_changes(session, flush_context, instances):
    changed = list(session.new) + list(session.dirty) + list(session.deleted)
    if changed:
        # Only skip types known to be unrelated; new/unknown models stay conservative.
        affects_storefront = any(not _is_non_storefront_row(row) for row in changed)
        session.info['storefront_changed'] = session.info.get('storefront_changed', False) or affects_storefront


@event.listens_for(db.session.__class__, 'do_orm_execute')
def _track_storefront_sql(execute_state):
    if execute_state.is_select:
        return
    # Bulk/textual writes bypass ORM flush tracking: chỉ invalidate khi chạm
    # bảng liên quan cửa hàng; write vào bảng lịch sử tool/audit thì bỏ qua.
    stmt = getattr(execute_state, 'statement', None)
    table = getattr(stmt, 'table', None)
    if table is not None:
        try:
            name = getattr(table, 'name', None) or getattr(table, 'fullname', '')
        except Exception:
            name = ''
        if name in _NON_STOREFRONT_TABLES:
            # Ghi chú rõ False để after_commit không invalidate theo mặc định.
            session_state = execute_state.session.info
            session_state.setdefault('storefront_changed', False)
            return
    execute_state.session.info['storefront_changed'] = True


@event.listens_for(db.session.__class__, 'after_rollback')
def _reset_storefront_changes(session):
    session.info.pop('storefront_changed', None)


@event.listens_for(db.session.__class__, 'after_commit')
def _on_db_session_after_commit(session):
    # Chỉ invalidate khi có write chạm bảng cửa hàng; commit trắng (chỉ đọc)
    # hoặc chỉ ghi lịch sử tool/audit thì giữ cache.
    if session.info.pop('storefront_changed', False) is True:
        invalidate_home_cache()


class _CatalogProduct(SimpleNamespace):
    # Cache fields, not time-dependent prices; expiry must work inside the cache TTL.
    sale_state = Product.sale_state
    effective_price = Product.effective_price


@_serialize_refresh('catalog')
def _snapshot_categories_and_products():
    """Return cached public catalog + public stocks + active discounts (TTL 5s)."""
    now_mono = time.monotonic()
    with _home_cache_lock:
        ver = _home_cache['version']
        entry = _home_cache['catalog']
        if entry and entry[0] == ver and now_mono < entry[1]:
            return entry[2]

    categories_rows = Category.catalog_order(include_hidden=False)
    cat_by_id = {}
    categories = []
    for c in categories_rows:
        ns = SimpleNamespace(
            id=c.id,
            name=c.name,
            icon=c.icon,
            description=c.description,
            private_user_enabled=bool(c.private_user_enabled),
        )
        cat_by_id[c.id] = ns
        categories.append(ns)

    products_rows = (
        Product.catalog_query().options(joinedload(Product.cat))
        .order_by(Product.category_id, Product.created_at.desc())
        .all()
    )
    category_positions = {category.id: index for index, category in enumerate(categories_rows)}
    products_rows.sort(key=lambda product: category_positions.get(product.category_id, len(category_positions)))

    stock_snapshot = _snapshot_public_stocks(_wait_for_refresh=True)
    private_ids = [p.id for p in stock_snapshot['all_products'] if p.private_user_stock_enabled]

    now_utc = datetime.utcnow()
    active_discounts = [
        SimpleNamespace(
            id=d.id,
            discount_type=d.discount_type,
            discount_value=d.discount_value,
            min_order_value=d.min_order_value,
            max_discount_amount=d.max_discount_amount,
            usage_limit=d.usage_limit,
            used_count=d.used_count,
            per_user_limit=d.per_user_limit,
            scope_type=d.scope_type,
            scope_value=d.scope_value,
        )
        for d in DiscountCode.query.filter(
            DiscountCode.deleted_at.is_(None),
            DiscountCode.is_active == True,
            or_(DiscountCode.start_date.is_(None), DiscountCode.start_date <= now_utc),
            or_(DiscountCode.end_date.is_(None), DiscountCode.end_date >= now_utc),
            or_(DiscountCode.usage_limit.is_(None), DiscountCode.used_count < DiscountCode.usage_limit),
        ).all()
    ]

    quantity_discounts_by_product = {}
    quantity_discounts_by_category = {}
    for r in ProductQuantityDiscount.query.filter(ProductQuantityDiscount.is_active.is_(True)).all():
        rule_ns = SimpleNamespace(
            id=r.id,
            product_id=r.product_id,
            category_id=r.category_id,
            min_quantity=int(r.min_quantity),
            max_quantity=int(r.max_quantity) if r.max_quantity is not None else None,
            discount_type=r.discount_type,
            discount_value=float(r.discount_value),
            is_active=True,
            note=r.note or '',
        )
        if r.product_id is not None:
            quantity_discounts_by_product.setdefault(r.product_id, []).append(rule_ns)
        elif r.category_id is not None:
            quantity_discounts_by_category.setdefault(r.category_id, []).append(rule_ns)
    for bucket in (quantity_discounts_by_product, quantity_discounts_by_category):
        for rules in bucket.values():
            rules.sort(key=lambda r: (r.min_quantity, r.max_quantity if r.max_quantity is not None else 10**9, r.id))

    products = []
    all_products = []
    public_stocks_map = {}
    vip_unlimited_map = {}
    for p in products_rows:
        cat_ns = cat_by_id.get(p.category_id)
        is_vip = bool(p.vip_tool_key)
        is_private = (not is_vip) and not p.contact_admin and bool(cat_ns and cat_ns.private_user_enabled)
        stock_val = stock_snapshot['public_stocks_map'].get(p.id, 0)
        vip_unlim = stock_snapshot['vip_unlimited_map'].get(p.id, False)

        public_stocks_map[p.id] = stock_val
        vip_unlimited_map[p.id] = vip_unlim
        prod_ns = _CatalogProduct(
            id=p.id,
            name=p.name,
            description=p.description,
            price=p.price,
            original_price=p.original_price,
            sale_duration_hours=p.sale_duration_hours,
            sale_repeat=p.sale_repeat,
            sale_started_at=p.sale_started_at,
            category=p.category,
            category_id=p.category_id,
            cat=cat_ns,
            is_deleted=bool(p.is_deleted),
            is_vip_tool_product=is_vip,
            vip_days_per_unit=p.vip_days_per_unit,
            vip_stock_unlimited=vip_unlim,
            private_user_stock_enabled=is_private,
        )
        all_products.append(prod_ns)
        if not p.is_deleted:
            products.append(prod_ns)

    snapshot = {
        'categories': categories,
        'products': products,
        'all_products': all_products,
        'public_stocks_map': public_stocks_map,
        'vip_unlimited_map': vip_unlimited_map,
        'private_ids': private_ids,
        'active_discounts': active_discounts,
        'quantity_discounts_by_product': quantity_discounts_by_product,
        'quantity_discounts_by_category': quantity_discounts_by_category,
    }
    with _home_cache_lock:
        if _home_cache['version'] == ver:
            _home_cache['catalog'] = (ver, min(time.monotonic() + _HOME_CACHE_TTL,
                                               stock_snapshot['expires_at']), snapshot)
    return snapshot


@_serialize_refresh('stocks')
def _snapshot_public_stocks():
    """One SQL round trip for public stocks; no prices, discounts or account payloads."""
    with _home_cache_lock:
        ver = _home_cache['version']
        entry = _home_cache['stocks']
        if entry and entry[0] == ver and time.monotonic() < entry[1]:
            return entry[2]

    delivered = db.exists().where(PrivateAccountDelivery.account_item_id == AccountItem.id,
                                  PrivateAccountDelivery.product_id == AccountItem.product_id)
    counts = db.session.query(
        AccountItem.product_id.label('pid'),
        func.count(AccountItem.id).label('total'),
        func.sum(case((and_(AccountItem.is_sold.is_(False), ~delivered), 1), else_=0)).label('available'),
    ).filter(AccountItem.is_deleted.is_(False)).group_by(AccountItem.product_id).subquery()
    # Bảng settings rất nhỏ nên join 1 round trip rẻ hơn 2 round trip tới Neon
    # (mỗi round trip qua tunnel/Neon tốn hàng trăm ms khi cold).
    rows = Product.catalog_query().with_entities(
        Product.id, Product.vip_tool_key, Product.contact_admin,
        Category.private_user_enabled, Setting.value,
        counts.c.total, counts.c.available,
    ).outerjoin(Category, Product.category_id == Category.id).outerjoin(
        counts, counts.c.pid == Product.id,
    ).outerjoin(Setting, Setting.key == db.literal('vip_stock_limit:') + db.cast(Product.id, db.String)).all()
    products, stocks, unlimited = [], {}, {}
    for pid, vip_key, contact, private, limit, total, available in rows:
        is_private = bool(private and not vip_key and not contact)
        is_unlimited = False
        if vip_key:
            try:
                is_unlimited = limit is None or not str(limit).strip()
                stock = VIP_TOOL_VIRTUAL_STOCK if is_unlimited else max(0, int(str(limit).strip()))
            except ValueError:
                stock, is_unlimited = VIP_TOOL_VIRTUAL_STOCK, True
        elif contact:
            stock = CONTACT_ADMIN_STOCK
        else:
            stock = int((total if is_private else available) or 0)
        products.append(SimpleNamespace(id=pid, private_user_stock_enabled=is_private))
        stocks[pid], unlimited[pid] = stock, is_unlimited
    snapshot = {'all_products': products, 'public_stocks_map': stocks, 'vip_unlimited_map': unlimited,
                'expires_at': time.monotonic() + _HOME_CACHE_TTL}
    with _home_cache_lock:
        if _home_cache['version'] == ver:
            _home_cache['stocks'] = (ver, snapshot['expires_at'], snapshot)
    return snapshot


def _resolve_user_stocks(snapshot, products):
    stocks_map = dict(snapshot['public_stocks_map'])
    private_ids = [p.id for p in products if p.private_user_stock_enabled]
    if not private_ids or not current_user.is_authenticated:
        return stocks_map
    user_id = int(current_user.id)
    delivered = db.session.query(PrivateAccountDelivery.account_item_id).filter(
        PrivateAccountDelivery.product_id.in_(private_ids),
        PrivateAccountDelivery.user_id == user_id,
        PrivateAccountDelivery.account_item_id.isnot(None),
    )
    legacy = db.session.query(AccountItem.id).join(OrderItem, AccountItem.order_item_id == OrderItem.id).join(
        Order, OrderItem.order_id == Order.id,
    ).filter(AccountItem.product_id.in_(private_ids), Order.user_id == user_id)
    rows = db.session.query(AccountItem.product_id, func.count(AccountItem.id)).filter(
        AccountItem.product_id.in_(private_ids), AccountItem.is_deleted.is_(False),
        ~AccountItem.id.in_(delivered.union(legacy)),
    ).group_by(AccountItem.product_id).all()
    stocks_map.update(dict.fromkeys(private_ids, 0))
    stocks_map.update({pid: int(count) for pid, count in rows})
    return stocks_map


def _format_compact_qty(qty):
    """Định dạng gọn mốc số lượng (vd: 5000 -> '5k', 1500 -> '1.5k', 100 -> '100')."""
    n = int(qty or 0)
    if n >= 1_000_000 and n % 1_000_000 == 0:
        return f'{n // 1_000_000}M'
    if n >= 1000 and n % 1000 == 0:
        return f'{n // 1000}k'
    if n >= 1000 and n % 100 == 0:
        return f'{n / 1000:g}k'
    return f'{n:,}'.replace(',', '.')


def _format_compact_qty_range(min_q, max_q, next_min_q=None):
    min_s = _format_compact_qty(min_q)
    if max_q is None:
        return f'Từ {min_s}'
    max_i = int(max_q)
    if max_i == int(min_q):
        return min_s
    if next_min_q is not None and max_i + 1 == int(next_min_q):
        return f'Từ {min_s}'
    return f'{min_s}–{_format_compact_qty(max_i)}'


def _format_full_qty_range(min_q, max_q):
    min_s = f'{int(min_q):,}'.replace(',', '.')
    if max_q is None:
        return f'từ {min_s}'
    if int(max_q) == int(min_q):
        return min_s
    max_s = f'{int(max_q):,}'.replace(',', '.')
    return f'{min_s}–{max_s}'


def _resolve_user_storefront_data(snapshot, products):
    """Keep personalized prices and per-product pricing metadata outside shared cache."""
    from routes.discounts import (
        _discount_applies_to_product,
        _effective_bound_for_rule,
        calculate_discount_amount,
        calculate_quantity_discount_amount,
        get_best_quantity_discount_for_product,
        resolve_effective_quantity_bounds,
        _quantity_rule_short_label,
    )
    stocks_map = _resolve_user_stocks(snapshot, products)
    is_auth = current_user.is_authenticated
    user_id = current_user.id if is_auth else None

    user_pct_default = float(getattr(current_user, 'discount_percent', 0) or 0) if is_auth else 0.0
    custom_pct_by_prod = {}
    if user_id is not None and products:
        pids = [p.id for p in products]
        for row in UserProductPrice.query.filter(
            UserProductPrice.user_id == int(user_id),
            UserProductPrice.product_id.in_(pids),
        ).all():
            custom_pct_by_prod[row.product_id] = float(row.discount_percent or 0)

    active_discounts = snapshot['active_discounts']
    qty_discounts_by_prod = snapshot.get('quantity_discounts_by_product') or {}
    qty_discounts_by_cat = snapshot.get('quantity_discounts_by_category') or {}
    usage_by_discount = {}
    if user_id is not None and active_discounts:
        limited_dids = [d.id for d in active_discounts if d.per_user_limit and d.per_user_limit > 0]
        if limited_dids:
            rows = (
                db.session.query(DiscountUsage.discount_id, func.count(DiscountUsage.id))
                .filter(
                    DiscountUsage.user_id == int(user_id),
                    DiscountUsage.discount_id.in_(limited_dids),
                )
                .group_by(DiscountUsage.discount_id)
                .all()
            )
            usage_by_discount = {did: int(cnt) for did, cnt in rows}

    prices_map = {}
    pricing_meta_map = {}
    for p in products:
        pct = custom_pct_by_prod.get(p.id, user_pct_default) if user_id is not None else 0.0
        price = p.effective_price
        base_price = price if pct == 0 else round(price * (1 - pct / 100))
        best_code_amt = 0
        applicable_codes = []
        for d in active_discounts:
            if not _discount_applies_to_product(d, p):
                continue
            if user_id is not None and d.per_user_limit and d.per_user_limit > 0:
                if usage_by_discount.get(d.id, 0) >= d.per_user_limit:
                    continue
            applicable_codes.append({
                'type': d.discount_type,
                'value': float(d.discount_value or 0),
                'min_order': float(d.min_order_value or 0),
                'max_discount': float(d.max_discount_amount or 0),
            })
            if (d.min_order_value or 0) <= base_price:
                amt = calculate_discount_amount(d, base_price)
                if amt > best_code_amt:
                    best_code_amt = amt

        prod_qty_rules = list(qty_discounts_by_prod.get(p.id) or ())
        if p.category_id is not None:
            cat_rules = qty_discounts_by_cat.get(p.category_id)
            if cat_rules:
                prod_qty_rules.extend(cat_rules)
                prod_qty_rules.sort(key=lambda r: (
                    r.min_quantity,
                    r.max_quantity if r.max_quantity is not None else 10**9,
                    0 if r.product_id is not None else 1,
                    r.id,
                ))
        _, best_qty_amt = get_best_quantity_discount_for_product(
            p, base_price, 1, rules=prod_qty_rules
        )
        best_amt = max(best_code_amt, best_qty_amt)
        disp_price = max(0, round(base_price - best_amt))
        prices_map[p.id] = disp_price

        eff_bounds = resolve_effective_quantity_bounds(prod_qty_rules, base_unit_price=base_price)
        promo_tiers = []
        serialized_tiers = []
        for idx, r in enumerate(prod_qty_rules):
            min_q, eff_max = _effective_bound_for_rule(eff_bounds, r, idx)
            serialized_tiers.append({
                'min': min_q,
                'max': eff_max,
                'type': r.discount_type,
                'value': float(r.discount_value),
                'note': r.note or '',
                'label': _quantity_rule_short_label(r, max_override=eff_max),
            })
            tier_amt = calculate_quantity_discount_amount(r, base_price, min_q, max_override=eff_max)
            if tier_amt <= 0:
                continue
            final_unit = max(0, round((base_price * min_q - tier_amt) / min_q))
            pct_off = round((base_price - final_unit) * 100 / base_price) if base_price > 0 else 0
            promo_tiers.append({
                'min': min_q,
                'max': eff_max,
                'qty_label': '',
                'qty_full_label': _format_full_qty_range(min_q, eff_max),
                'type': r.discount_type,
                'value': float(r.discount_value),
                'unit_price': int(final_unit),
                'base_price': int(round(base_price)),
                'pct_off': int(pct_off),
                'note': r.note or '',
            })

        for idx_t, t in enumerate(promo_tiers):
            next_min = promo_tiers[idx_t + 1]['min'] if idx_t + 1 < len(promo_tiers) else None
            t['qty_label'] = _format_compact_qty_range(t['min'], t['max'], next_min_q=next_min)

        pricing_meta_map[p.id] = {
            'orig': float(price or 0),
            'base': float(base_price or 0),
            'disp': float(disp_price),
            'tiers': serialized_tiers,
            'promo_tiers': promo_tiers,
            'codes': applicable_codes,
        }

    return stocks_map, prices_map, pricing_meta_map


def _resolve_user_stocks_and_prices(snapshot, products):
    """Keep personalized prices outside the shared public stock cache."""
    stocks_map, prices_map, _ = _resolve_user_storefront_data(snapshot, products)
    return stocks_map, prices_map


@main_bp.app_template_global()
def activity_demo_enabled(kind):
    return Setting.get_int_value('activity_demo_' + kind) > 0


@main_bp.post('/api/recent-activity/demo/<kind>')
def set_activity_demo(kind):
    if not current_user.is_authenticated or not current_user.is_admin():
        return jsonify(success=False), 403
    payload = request.get_json(silent=True)
    if (kind not in ('orders', 'deposits') or not isinstance(payload, dict)
            or type(payload.get('enabled')) is not bool):
        return jsonify(success=False), 400
    key = 'activity_demo_' + kind
    started = Setting.get_int_value(key) or int(time.time())
    Setting.set_value(key, str(started) if payload['enabled'] else '0')
    db.session.commit()
    Setting.clear_cache()
    invalidate_home_cache()
    return jsonify(success=True)


def _display_recent_activity(is_admin_view):
    orders, deposits = _snapshot_recent_activity(is_admin_view)
    orders_snap, deposits_snap = list(orders), list(deposits)
    for rows, is_order in ((orders_snap, True), (deposits_snap, False)):
        kind = 'orders' if is_order else 'deposits'
        started = Setting.get_int_value('activity_demo_' + kind)
        if started:
            if is_order:
                products = _snapshot_categories_and_products()['products']
                if not products:
                    continue
            second = int(time.time())
            elapsed = max(0, second - started)
            latest = (elapsed // 30) * 2 + int(elapsed % 30 >= 10)
            for slot in range(latest, max(-1, latest - 50), -1):
                timestamp = datetime.utcfromtimestamp(started + (slot // 2) * 30 + (slot % 2) * 10)
                names = ('min', 'lin', 'bao', 'anh', 'nam')
                name = names[(slot + int(is_order)) % len(names)]
                row = SimpleNamespace(id=f'demo-{started}-{slot}', demo=True,
                                      user=SimpleNamespace(username=name + '***'))
                if is_order:
                    product = products[slot % len(products)]
                    row.total_amount = product.effective_price
                    row.id = f'{row.id}-{product.id}-{product.name}-{row.total_amount}'
                    row.items = [SimpleNamespace(quantity=1, product_name=product.name)]
                    row.created_at = timestamp
                else:
                    row.amount = (50000, 200000, 100000)[slot % 3]
                    row.updated_at = timestamp
                rows.append(row)
            date_field = 'created_at' if is_order else 'updated_at'
            rows.sort(key=lambda row: getattr(row, date_field) or datetime.min, reverse=True)
            del rows[50:]
    return orders_snap, deposits_snap


@_serialize_refresh(lambda is_admin_view: 'recent_admin' if is_admin_view else 'recent_public')
def _snapshot_recent_activity(is_admin_view: bool):
    """Fetch recent orders & deposits with eager-loaded user/items (cached 5s per role)."""
    cache_key = 'recent_admin' if is_admin_view else 'recent_public'
    now_mono = time.monotonic()
    with _home_cache_lock:
        ver = _home_cache['version']
        entry = _home_cache[cache_key]
        if entry and entry[0] == ver and now_mono < entry[1]:
            return entry[2]

    recent_limit = 50 if is_admin_view else 5
    # 2 query nhỏ dùng index (orders.created_at, wallet.status/updated_at),
    # mỗi query eager-load user + items để không phát sinh N+1.
    orders_rows = (
        Order.query.options(
            load_only(Order.id, Order.total_amount, Order.created_at, Order.user_id),
            joinedload(Order.user).load_only(User.id, User.username),
            joinedload(Order.items).load_only(
                OrderItem.id, OrderItem.order_id, OrderItem.quantity, OrderItem.product_name),
        )
        .order_by(Order.created_at.desc(), Order.id.desc())
        .limit(recent_limit)
        .all()
    )
    deposits_rows = (
        WalletTransaction.query.options(
            load_only(WalletTransaction.id, WalletTransaction.amount,
                      WalletTransaction.updated_at, WalletTransaction.user_id),
            joinedload(WalletTransaction.user).load_only(User.id, User.username),
        )
        .filter_by(status='completed')
        .order_by(WalletTransaction.updated_at.desc(), WalletTransaction.id.desc())
        .limit(recent_limit)
        .all()
    )
    orders_by_id, deposits_snap = {}, []
    for o in orders_rows:
        uname = o.user.username if o.user else 'user'
        orders_by_id[o.id] = SimpleNamespace(
            id=o.id, total_amount=o.total_amount, created_at=o.created_at,
            user=SimpleNamespace(username=uname), items=[
                SimpleNamespace(quantity=it.quantity or 0, product_name=it.product_name or '')
                for it in (o.items or [])
            ],
        )
    for d in deposits_rows:
        uname = d.user.username if d.user else 'user'
        deposits_snap.append(SimpleNamespace(id=d.id, amount=d.amount,
                                             updated_at=d.updated_at,
                                             user=SimpleNamespace(username=uname)))
    orders_snap = list(orders_by_id.values())

    result = (orders_snap, deposits_snap)
    html_key = 'recent_html_admin' if is_admin_view else 'recent_html_public'
    with _home_cache_lock:
        if _home_cache['version'] == ver:
            _home_cache[cache_key] = (ver, time.monotonic() + _HOME_CACHE_TTL, result)
            # Xóa HTML cache cũ ngay khi snapshot mới từ DB đã sẵn sàng (tránh SWR phục vụ HTML cũ thêm 15s).
            _home_cache[html_key] = None
    return result


def warm_storefront_cache(app):
    """Làm ấm cache trang chủ ngay khi khởi động (chạy ở thread nền).

    Request đầu tiên sau deploy/restart thường chịu full cold cost của Neon
    (TLS + TCP + 3-4 round trip snapshot) nên trang chủ mất ~10s và tunnel
    cắt request. Warm ở startup để khách đầu tiên trúng cache ấm ngay.
    Chỉ warm snapshot public (khách vãng lai); snapshot admin (limit 50)
    để request admin đầu tiên tự build.
    """
    try:
        with app.app_context():
            _snapshot_public_stocks()
            _snapshot_categories_and_products()
            _snapshot_recent_activity(False)
    except Exception as e:
        print(f'  [warmup] Bỏ qua làm ấm cache trang chủ: {e}', flush=True)


def _filter_and_group_products(all_products, category_id=None, search=None):
    filtered = all_products
    if category_id:
        filtered = [p for p in filtered if p.category_id == category_id]
    if search:
        needle = search.lower()
        filtered = [p for p in filtered if needle in (p.name or '').lower()]
    grouped = OrderedDict()
    for p in filtered:
        cat_name = p.cat.name if p.cat else (p.category or 'Khác')
        if cat_name not in grouped:
            grouped[cat_name] = []
        grouped[cat_name].append(p)
    return filtered, grouped


def _build_user_prices_map(products):
    """Trả về dict {product_id: display_price} đã gồm giá riêng và mã giảm active."""
    user_id = current_user.id if current_user.is_authenticated else None
    from routes.discounts import get_display_price
    return {p.id: get_display_price(p, user_id)[0] for p in products}


@main_bp.route('/sitemap.xml')
def sitemap_xml():
    return Response('', mimetype='application/xml')


@main_bp.route('/favicon.ico')
def favicon():
    logo_path = os.path.join(current_app.static_folder or '', 'logo.png')
    if os.path.isfile(logo_path):
        return send_from_directory(current_app.static_folder, 'logo.png', mimetype='image/png')
    return '', 204


@main_bp.route('/robots.txt')
def robots_txt():
    return Response(
        "User-agent: *\nDisallow: /admin/\nDisallow: /auth/\nDisallow: /wallet/\nDisallow: /account/\n",
        mimetype='text/plain',
    )


@main_bp.route('/page')
def empty_page():
    return '', 204


@main_bp.route('/policy')
def policy():
    """Trang chính sách sử dụng dịch vụ"""
    return render_template('policy.html')


def _safe_language_next(raw):
    """Chỉ chấp nhận path nội bộ (/...), không protocol-relative hay host ngoài."""
    fallback = url_for('main.home')
    target = safe_redirect_target(raw, fallback=fallback, same_host=request.host)
    if target.startswith('/lang/'):
        return fallback
    return target


def _is_trusted_https_request():
    if request.is_secure:
        return True
    failover_authed = _is_failover_authenticated()
    if not _should_trust_proxy_headers(failover_authed):
        return False
    peer_ip = _parse_ip(request.remote_addr)
    if not (failover_authed or (peer_ip is not None and any(peer_ip in net for net in _get_trusted_networks()))):
        return False
    forwarded_proto = (request.headers.get('X-Forwarded-Proto') or '').split(',')[0].strip().lower()
    return forwarded_proto == 'https'


@main_bp.route('/lang/<lang>', methods=['POST'])
def set_language(lang):
    """Đổi ngôn ngữ UI (cookie lang=vi|en, URL không đổi). Bot Telegram không dùng route này."""
    if lang not in ('vi', 'en'):
        lang = 'vi'
    nxt = _safe_language_next(request.args.get('next') or request.form.get('next') or request.referrer)
    resp = redirect(nxt)
    resp.set_cookie(
        'lang', lang,
        max_age=365 * 24 * 3600,
        httponly=True,
        samesite='Lax',
        path='/',
        secure=_is_trusted_https_request(),
    )
    return resp


@main_bp.route('/')
def home():
    """Trang chủ - hiển thị danh sách sản phẩm nhóm theo danh mục"""
    category_id = request.args.get('category', type=int)
    search = request.args.get('search')

    snapshot = _snapshot_categories_and_products()
    products, grouped = _filter_and_group_products(snapshot['products'], category_id, search)
    stocks_map, prices_map, pricing_meta_map = _resolve_user_storefront_data(snapshot, products)

    is_admin_view = bool(current_user.is_authenticated and current_user.is_admin())
    recent_orders, recent_deposits = _display_recent_activity(is_admin_view)

    return render_template('home.html',
                           grouped_products=grouped,
                           categories=snapshot['categories'],
                           selected_category=category_id,
                           search_query=search,
                           recent_orders=recent_orders,
                           recent_deposits=recent_deposits,
                           stocks_map=stocks_map,
                           vip_unlimited_map=snapshot['vip_unlimited_map'],
                           user_prices_map=prices_map,
                           pricing_meta_map=pricing_meta_map)


_WEATHER_CACHE_TTL = 300.0
_WEATHER_CACHE_MAX = 128
_weather_cache_lock = threading.Lock()
_weather_cache = OrderedDict()


def _weather_cache_get(key):
    now = time.monotonic()
    with _weather_cache_lock:
        entry = _weather_cache.get(key)
        if entry is None:
            return None
        expires_at, value = entry
        if now >= expires_at:
            _weather_cache.pop(key, None)
            return None
        _weather_cache.move_to_end(key)
        return value


def _weather_cache_set(key, value, ttl=_WEATHER_CACHE_TTL):
    expires_at = time.monotonic() + ttl
    with _weather_cache_lock:
        _weather_cache[key] = (expires_at, value)
        _weather_cache.move_to_end(key)
        while len(_weather_cache) > _WEATHER_CACHE_MAX:
            _weather_cache.popitem(last=False)


def _parse_weather_coords():
    lat_raw = request.args.get('lat')
    lon_raw = request.args.get('lon')
    if lat_raw is None or lon_raw is None or str(lat_raw).strip() == '' or str(lon_raw).strip() == '':
        return None, None
    try:
        lat = float(lat_raw)
        lon = float(lon_raw)
    except (ValueError, TypeError):
        return None, None
    if not (math.isfinite(lat) and math.isfinite(lon)):
        return None, None
    if lat < -90.0 or lat > 90.0 or lon < -180.0 or lon > 180.0:
        return None, None
    return lat, lon


@main_bp.route('/api/weather/location')
def get_location():
    """Lấy vị trí theo IP"""
    try:
        cached = _weather_cache_get(('location',))
        if cached is not None:
            return jsonify(cached)
        response = requests.get("http://ip-api.com/json/", timeout=5)
        data = response.json()
        if data.get("status") == "success":
            payload = {
                'success': True,
                'city': data.get("city"),
                'lat': data.get("lat"),
                'lon': data.get("lon")
            }
            _weather_cache_set(('location',), payload)
            return jsonify(payload)
        return jsonify({'success': False, 'message': 'Không thể lấy vị trí'}), 400
    except Exception:
        return jsonify({'success': False, 'message': 'Không thể lấy vị trí'}), 500


@main_bp.route('/api/weather/forecast')
def get_weather_forecast():
    """Lấy thời tiết"""
    try:
        lat, lon = _parse_weather_coords()
        if lat is None or lon is None:
            return jsonify({'success': False, 'message': 'Tọa độ không hợp lệ'}), 400

        days_raw = request.args.get('days')
        hours_raw = request.args.get('hours')
        if days_raw is not None:
            try:
                days = int(days_raw)
            except (TypeError, ValueError):
                return jsonify({'success': False, 'message': 'Số ngày phải từ 1 đến 16'}), 400
        else:
            days = 7
        if hours_raw is not None:
            try:
                hours = int(hours_raw)
            except (TypeError, ValueError):
                return jsonify({'success': False, 'message': 'Số giờ phải từ 0 đến 168'}), 400
        else:
            hours = 0
        if days < 1 or days > 16:
            return jsonify({'success': False, 'message': 'Số ngày phải từ 1 đến 16'}), 400
        if hours < 0 or hours > 168:
            return jsonify({'success': False, 'message': 'Số giờ phải từ 0 đến 168'}), 400

        cache_key = ('forecast', round(lat, 3), round(lon, 3), days, hours)
        cached = _weather_cache_get(cache_key)
        if cached is not None:
            return jsonify(cached)

        weather_codes = {
            0: "Trời quang", 1: "Ít mây", 2: "Nhiều mây", 3: "U ám",
            45: "Sương mù", 48: "Sương mù đóng băng",
            51: "Mưa phùn nhẹ", 53: "Mưa phùn vừa", 55: "Mưa phùn nặng",
            61: "Mưa nhẹ", 63: "Mưa vừa", 65: "Mưa to",
            71: "Tuyết nhẹ", 73: "Tuyết vừa", 75: "Tuyết to",
            80: "Mưa rào nhẹ", 81: "Mưa rào vừa", 82: "Mưa rào nặng",
            95: "Giông", 96: "Giông kèm mưa đá"
        }

        if hours > 0:
            # Lấy thời tiết theo giờ
            url = f"https://api.open-meteo.com/v1/forecast?latitude={lat}&longitude={lon}&hourly=temperature_2m,weather_code,precipitation,wind_speed_10m&timezone=auto&forecast_hours={hours}"
            response = requests.get(url, timeout=10)
            data = response.json()

            hourly_data = []
            for i in range(min(hours, len(data["hourly"]["time"]))):
                hourly_data.append({
                    'time': data["hourly"]["time"][i],
                    'temperature': data["hourly"]["temperature_2m"][i],
                    'weather': weather_codes.get(data["hourly"]["weather_code"][i], "N/A"),
                    'precipitation': data["hourly"]["precipitation"][i],
                    'wind_speed': data["hourly"]["wind_speed_10m"][i]
                })

            payload = {'success': True, 'type': 'hourly', 'data': hourly_data}
            _weather_cache_set(cache_key, payload)
            return jsonify(payload)
        else:
            # Lấy thời tiết theo ngày
            url = f"https://api.open-meteo.com/v1/forecast?latitude={lat}&longitude={lon}&daily=temperature_2m_max,temperature_2m_min,weather_code,precipitation_sum,wind_speed_10m_max&timezone=auto&forecast_days={days}"
            response = requests.get(url, timeout=10)
            data = response.json()

            daily_data = []
            for i in range(len(data["daily"]["time"])):
                daily_data.append({
                    'date': data["daily"]["time"][i],
                    'temp_max': data["daily"]["temperature_2m_max"][i],
                    'temp_min': data["daily"]["temperature_2m_min"][i],
                    'weather': weather_codes.get(data["daily"]["weather_code"][i], "N/A"),
                    'precipitation': data["daily"]["precipitation_sum"][i],
                    'wind_speed': data["daily"]["wind_speed_10m_max"][i]
                })

            payload = {'success': True, 'type': 'daily', 'data': daily_data}
            _weather_cache_set(cache_key, payload)
            return jsonify(payload)

    except Exception:
        return jsonify({'success': False, 'message': 'Không thể lấy dữ liệu thời tiết'}), 500


@main_bp.route('/api/weather/current-location')
def get_current_location_weather():
    """Lấy thời tiết vị trí hiện tại"""
    try:
        cached = _weather_cache_get(('current-location',))
        if cached is not None:
            return jsonify(cached)

        weather = WeatherAPI()
        try:
            location = weather.get_location()
            if not location:
                return jsonify({'success': False, 'message': 'Không thể lấy vị trí'}), 400
            weather_data = weather.get_weather_7_days(location['lat'], location['lon'])
        finally:
            weather.close()

        if not weather_data:
            return jsonify({'success': False, 'message': 'Không thể lấy dữ liệu thời tiết'}), 500

        payload = {
            'success': True,
            'city': location['city'],
            'lat': location['lat'],
            'lon': location['lon'],
            'weather': weather_data
        }
        _weather_cache_set(('current-location',), payload)
        return jsonify(payload)
    except Exception:
        return jsonify({'success': False, 'message': 'Không thể lấy dữ liệu thời tiết'}), 500


@main_bp.route('/api/weather/7days')
def get_weather_7days():
    """Lấy thời tiết 7 ngày"""
    try:
        lat, lon = _parse_weather_coords()
        if lat is None or lon is None:
            return jsonify({'success': False, 'message': 'Tọa độ không hợp lệ'}), 400

        cache_key = ('7days', round(lat, 3), round(lon, 3))
        cached = _weather_cache_get(cache_key)
        if cached is not None:
            return jsonify(cached)

        weather = WeatherAPI()
        try:
            city = weather.get_city_from_coords(lat, lon)
            weather_data = weather.get_weather_7_days(lat, lon)
        finally:
            weather.close()

        if not weather_data:
            return jsonify({'success': False, 'message': 'Không thể lấy dữ liệu thời tiết'}), 500

        payload = {
            'success': True,
            'city': city,
            'weather': weather_data
        }
        _weather_cache_set(cache_key, payload)
        return jsonify(payload)
    except Exception:
        return jsonify({'success': False, 'message': 'Không thể lấy dữ liệu thời tiết'}), 500


@main_bp.route('/api/weather/24hours')
def get_weather_24hours():
    """Lấy thời tiết 24 giờ cho một ngày"""
    try:
        lat, lon = _parse_weather_coords()
        date_str = (request.args.get('date') or '').strip()
        if lat is None or lon is None or not date_str:
            return jsonify({'success': False, 'message': 'Thông tin không hợp lệ'}), 400
        try:
            datetime.strptime(date_str, '%Y-%m-%d')
        except ValueError:
            return jsonify({'success': False, 'message': 'Định dạng ngày phải là YYYY-MM-DD'}), 400

        cache_key = ('24hours', round(lat, 3), round(lon, 3), date_str)
        cached = _weather_cache_get(cache_key)
        if cached is not None:
            return jsonify(cached)

        weather = WeatherAPI()
        try:
            weather_data = weather.get_weather_24_hours(lat, lon, date_str)
        finally:
            weather.close()

        if not weather_data:
            return jsonify({'success': False, 'message': 'Không thể lấy dữ liệu thời tiết'}), 500

        payload = {
            'success': True,
            'date': date_str,
            'weather': weather_data
        }
        _weather_cache_set(cache_key, payload)
        return jsonify(payload)
    except Exception:
        return jsonify({'success': False, 'message': 'Không thể lấy dữ liệu thời tiết'}), 500


@main_bp.route('/api/products-filter')
def products_filter():
    """API lọc sản phẩm không reload trang"""
    category_id = request.args.get('category', type=int)
    search = request.args.get('search')

    snapshot = _snapshot_categories_and_products()
    products, grouped = _filter_and_group_products(snapshot['products'], category_id, search)
    stocks_map, prices_map, pricing_meta_map = _resolve_user_storefront_data(snapshot, products)

    is_admin_view = bool(current_user.is_authenticated and current_user.is_admin())
    recent_orders, recent_deposits = _display_recent_activity(is_admin_view)

    html = render_template('partials/products_list.html',
                           grouped_products=grouped,
                           recent_orders=recent_orders,
                           recent_deposits=recent_deposits,
                           stocks_map=stocks_map,
                           vip_unlimited_map=snapshot['vip_unlimited_map'],
                           user_prices_map=prices_map,
                           pricing_meta_map=pricing_meta_map)

    return jsonify({'success': True, 'html': html})


@main_bp.route('/api/recent-activity')
def recent_activity():
    """API cập nhật realtime đơn hàng và nạp tiền gần đây trên trang chủ."""
    from flask_babel import get_locale as babel_get_locale
    is_admin_view = bool(current_user.is_authenticated and current_user.is_admin())
    demo_active = activity_demo_enabled('orders') or activity_demo_enabled('deposits')
    lang = str(babel_get_locale() or 'vi')
    html_key = 'recent_html_admin' if is_admin_view else 'recent_html_public'
    snap_key = 'recent_admin' if is_admin_view else 'recent_public'
    now_mono = time.monotonic()
    with _home_cache_lock:
        ver = _home_cache['version']
        cached_html = _home_cache[html_key]
        if (
            not demo_active
            and cached_html
            and cached_html[0] == ver
            and now_mono < cached_html[1]
            and cached_html[2] == lang
        ):
            resp = jsonify({'success': True, 'html': cached_html[3]})
            resp.headers['Cache-Control'] = 'no-store'
            return resp

    recent_orders, recent_deposits = _display_recent_activity(is_admin_view)
    html = render_template('partials/recent_activity.html',
                           recent_orders=recent_orders,
                           recent_deposits=recent_deposits)
    now_after = time.monotonic()
    with _home_cache_lock:
        snap_entry = _home_cache.get(snap_key)
        snap_fresh = bool(snap_entry and snap_entry[0] == ver and now_after < snap_entry[1])
        # Chỉ lưu HTML cache khi snapshot còn mới (không lưu ngược snapshot SWR cũ thêm 15s).
        if not demo_active and _home_cache['version'] == ver and snap_fresh:
            _home_cache[html_key] = (ver, min(snap_entry[1], now_after + _HOME_CACHE_TTL), lang, html)
    resp = jsonify({'success': True, 'html': html})
    resp.headers['Cache-Control'] = 'no-store'
    return resp


@main_bp.route('/api/products-stock', methods=['GET'])
def get_products_stock():
    """API lấy stock realtime của nhiều sản phẩm"""
    try:
        product_ids = request.args.getlist('product_ids')
        if not product_ids:
            product_ids = request.args.get('ids') or request.args.get('product_ids')

        # Handle comma-separated IDs string
        if isinstance(product_ids, str):
            product_ids = [x.strip() for x in product_ids.split(',') if x.strip().isdigit()]

        if not product_ids:
            return jsonify({'success': True, 'stocks': {}}), 200

        # Ensure all IDs are integers
        clean_ids = []
        for pid in product_ids:
            try:
                clean_ids.append(int(pid))
            except (ValueError, TypeError):
                pass

        if not clean_ids:
            return jsonify({'success': True, 'stocks': {}}), 200

        clean_set = set(clean_ids)
        snapshot = _snapshot_public_stocks()
        matched_products = [p for p in snapshot['all_products'] if p.id in clean_set]
        stocks_map = _resolve_user_stocks(snapshot, matched_products)
        stocks = {str(p.id): stocks_map.get(p.id, 0) for p in matched_products}

        return jsonify({'success': True, 'stocks': stocks}), 200

    except Exception:
        return jsonify({'success': False, 'message': 'Lỗi server', 'stocks': {}}), 500
