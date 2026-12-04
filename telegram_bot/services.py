"""Nghiệp vụ bot Telegram, dùng thẳng model + helper của shop (một DB, một logic)."""

from collections import OrderedDict
import csv
import html
import io
import json
import logging
import os
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import case, func, or_
from sqlalchemy.orm import joinedload, selectinload

from models import (
    db, User, Product, Category, Order, OrderItem, PrivateAccountDelivery, AccountItem,
    WalletTransaction, DiscountCode, DiscountUsage, ProductQuantityDiscount, Setting, CONTACT_ADMIN_STOCK,
)
from app.utils.datetime_utils import (utc_now, vn_date_range_to_utc, VN_TZ, sql_vn_bucket, to_vietnam_time,
                                      format_vn_datetime)
from utils.audit import write_audit_log
from utils.order_limits import MAX_ORDER_QUANTITY, parse_order_quantity
from . import cache
from .models import TelegramLink, TelegramOrder, TelegramTopup, TelegramTicket, TelegramTicketMessage, TelegramCheckoutSession

log = logging.getLogger('telegram_bot')

MAX_QTY = MAX_ORDER_QUANTITY
MAX_LINK_CACHE = 10_000
LINK_CACHE_TTL = 300.0
MAX_LOGIN_ATTEMPTS_KEYS = 10_000
LOGIN_ATTEMPT_WINDOW = 600.0
LOGIN_MAX_FAILURES = 5


def save_checkout_session(chat_id, state, data, coupon=None):
    """Persist only checkout identifiers, never account/password input."""
    table = TelegramCheckoutSession.__table__
    values = dict(telegram_id=int(chat_id), state=state, product_id=int(data['pid']),
        quantity=parse_order_quantity(data.get('qty')), coupon=str(coupon)[:100] if coupon else None,
        expires_at=utc_now()+timedelta(minutes=15))
    if db.engine.dialect.name == 'postgresql':
        from sqlalchemy.dialects.postgresql import insert
    else:
        from sqlalchemy.dialects.sqlite import insert
    statement = insert(table).values(**values)
    statement = statement.on_conflict_do_update(index_elements=[table.c.telegram_id],
        set_={key:value for key,value in values.items() if key != 'telegram_id'})
    # Separate connection: session bookkeeping must never commit an order/wallet transaction.
    with db.engine.begin() as connection:
        connection.execute(table.delete().where(table.c.expires_at <= utc_now()))
        connection.execute(statement)


def load_checkout_session(chat_id):
    table = TelegramCheckoutSession.__table__
    with db.engine.connect() as connection:
        row = connection.execute(table.select().where(table.c.telegram_id == int(chat_id))).mappings().first()
    if not row or row['expires_at'] <= utc_now() or row['state'] not in ('qty','coupon'):
        return None
    data = {'pid':row['product_id']}
    if row['quantity'] is not None:
        data['qty'] = row['quantity']
    return dict(state=row['state'],data=data,coupon=row['coupon'],
        exp=row['expires_at'].replace(tzinfo=timezone.utc).timestamp())


def clear_checkout_session(chat_id):
    table = TelegramCheckoutSession.__table__
    with db.engine.begin() as connection:
        connection.execute(table.delete().where(table.c.telegram_id == int(chat_id)))

_cache_lock = threading.Lock()
_link_cache = OrderedDict()       # telegram_id -> (user_id, expires_at)
_login_attempts = OrderedDict()   # rate_key -> [timestamps]


def money(value):
    return f'{int(round(value or 0)):,}đ'.replace(',', '.')


def balance_text(user, amount=None):
    """Số dư hiển thị: admin mua miễn phí -> 'Vô hạn' (giống web), còn lại theo số tiền."""
    if user is not None and user.is_admin():
        return 'Vô hạn'
    return money(user.balance if amount is None and user is not None else amount)


def admin_ids():
    raw = os.environ.get('TELEGRAM_ADMIN_IDS', '')
    return {int(x) for x in raw.replace(' ', '').split(',') if x.strip().lstrip('-').isdigit()}


# ----------------------------------------------------------------- người dùng

def _unique_username(base):
    name, n = base, 0
    while User.query.filter_by(username=name).first():
        n += 1
        name = f'{base}_{secrets.token_hex(2)}'
    return name


def _create_web_user(tg):
    tid = tg['id']
    default_email = f'tg{tid}@telegram.local'
    # Nếu từng có user tự tạo tg<tid>@telegram.local chưa liên kết với Telegram khác (vd sau khi /unlink),
    # tái sử dụng lại thay vì đụng UNIQUE users.email làm khóa chết tài khoản.
    existing = User.query.filter_by(email=default_email).first()
    if existing is not None:
        taken = TelegramLink.query.filter_by(user_id=existing.id).first()
        if taken is None:
            return existing
        email = f'tg{tid}_{secrets.token_hex(3)}@telegram.local'
        while User.query.filter_by(email=email).first() is not None:
            email = f'tg{tid}_{secrets.token_hex(3)}@telegram.local'
    else:
        email = default_email

    user = User(
        username=_unique_username(f'tg_{tid}'),
        email=email,
        role='user',
        is_active=True,
        balance=0,
    )
    # Không có mật khẩu web (check_password luôn False). Tránh hash scrypt ~0.1–1s trên CPU yếu của Render.
    user.password_hash = '!telegram-no-password'
    db.session.add(user)
    db.session.flush()
    return user


def _get_cached_link_uid(tid):
    now = time.monotonic()
    with _cache_lock:
        entry = _link_cache.get(tid)
        if entry is None:
            return None
        uid, exp = entry if isinstance(entry, tuple) else (entry, now + LINK_CACHE_TTL)
        if exp <= now:
            _link_cache.pop(tid, None)
            return None
        _link_cache.move_to_end(tid)
        return uid


def _set_cached_link_uid(tid, uid):
    now = time.monotonic()
    with _cache_lock:
        while _link_cache:
            k, v = next(iter(_link_cache.items()))
            v_exp = v[1] if isinstance(v, tuple) else (now + 1)
            if v_exp <= now:
                _link_cache.popitem(last=False)
            else:
                break
        while len(_link_cache) >= MAX_LINK_CACHE:
            _link_cache.popitem(last=False)
        _link_cache[tid] = (uid, now + LINK_CACHE_TTL)


def _pop_cached_link(tid):
    with _cache_lock:
        _link_cache.pop(tid, None)


def get_user(tg, chat_id=None, touch=False):
    """User web tương ứng với tài khoản Telegram (tự tạo nếu chưa có)."""
    tid = tg['id']
    uid = _get_cached_link_uid(tid)
    if uid:
        user = db.session.get(User, uid)
        if user and not touch:
            return user
    link = TelegramLink.query.filter_by(telegram_id=tid).first()
    if link is None:
        user = _create_web_user(tg)
        link = TelegramLink(telegram_id=tid, user_id=user.id, chat_id=chat_id or tid,
                            tg_username=(tg.get('username') or '')[:80],
                            first_name=(tg.get('first_name') or '')[:120])
        db.session.add(link)
        db.session.commit()
    elif touch:
        link.tg_username = (tg.get('username') or '')[:80]
        link.first_name = (tg.get('first_name') or '')[:120]
        link.chat_id = chat_id or link.chat_id
        link.last_seen = utc_now()
        db.session.commit()
    _set_cached_link_uid(tid, link.user_id)
    return db.session.get(User, link.user_id)


def is_admin(tg, user):
    return tg['id'] in admin_ids() or bool(user and user.is_admin())


def _prune_login_attempts_locked(now):
    stale = [k for k, ts in _login_attempts.items() if not ts or max(ts) <= now - LOGIN_ATTEMPT_WINDOW]
    for k in stale:
        _login_attempts.pop(k, None)
    while len(_login_attempts) >= MAX_LOGIN_ATTEMPTS_KEYS:
        _login_attempts.popitem(last=False)


def login_web_account(tg, ident, password):
    """Liên kết Telegram với tài khoản web hiện có. Trả (ok, msg)."""
    now = time.time()
    ident = (ident or '').strip()
    if not ident or not password:
        return False, 'Sai tên đăng nhập hoặc mật khẩu.'

    ident_norm = ident.lower()
    target = User.query.filter(
        or_(func.lower(User.username) == ident_norm, func.lower(User.email) == ident_norm)
    ).first()

    attempt_keys = [f"tg:{tg['id']}", f"user:{ident_norm}"]
    if target is not None:
        attempt_keys.append(f"uid:{target.id}")

    with _cache_lock:
        for k in attempt_keys:
            recent = [t for t in _login_attempts.get(k, []) if now - t < LOGIN_ATTEMPT_WINDOW]
            if recent:
                _login_attempts[k] = recent
                _login_attempts.move_to_end(k)
            else:
                _login_attempts.pop(k, None)
            if len(recent) >= LOGIN_MAX_FAILURES:
                return False, 'Thử sai quá nhiều lần, vui lòng đợi 10 phút.'

    if not target or not target.check_password(password):
        with _cache_lock:
            _prune_login_attempts_locked(now)
            for k in attempt_keys:
                recent = [t for t in _login_attempts.get(k, []) if now - t < LOGIN_ATTEMPT_WINDOW]
                recent.append(now)
                _login_attempts[k] = recent
                _login_attempts.move_to_end(k)
        return False, 'Sai tên đăng nhập hoặc mật khẩu.'

    if not target.is_active:
        return False, 'Tài khoản đang bị khóa.'

    if target.is_admin():
        if tg['id'] not in admin_ids():
            log.warning(
                'Blocked Telegram bot /login link attempt to admin user=%s from tg_id=%s',
                target.username,
                tg['id'],
            )
            write_audit_log(
                action='telegram.admin_link_attempt',
                action_label='Chặn liên kết Telegram vào tài khoản admin qua bot',
                target_type='user',
                target_id=target.id,
                target_label=target.username,
                status='warning',
                actor=target,
                metadata={'telegram_id': tg['id'], 'tg_username': tg.get('username')},
            )
            return (
                False,
                'Tài khoản admin không thể liên kết trực tiếp qua bot. Vui lòng đăng nhập bằng Telegram Widget trên web hoặc thêm TELEGRAM_ADMIN_IDS.',
            )
        log.warning('Admin account %s linked to Telegram tg_id=%s', target.username, tg['id'])
        write_audit_log(
            action='telegram.admin_link',
            action_label='Liên kết Telegram vào tài khoản admin',
            target_type='user',
            target_id=target.id,
            target_label=target.username,
            status='warning',
            actor=target,
            metadata={'telegram_id': tg['id'], 'tg_username': tg.get('username')},
        )

    other = TelegramLink.query.filter(TelegramLink.user_id == target.id,
                                      TelegramLink.telegram_id != tg['id']).first()
    if other:
        return False, 'Tài khoản web này đã liên kết với một Telegram khác. Dùng /unlink ở Telegram đó trước.'
    link = TelegramLink.query.filter_by(telegram_id=tg['id']).first()
    old_user_id = link.user_id if link else None
    if old_user_id and old_user_id != target.id:
        old_user = db.session.get(User, old_user_id)
        if old_user and (old_user.email or '').endswith('@telegram.local'):
            has_open_topup = WalletTransaction.query.filter(
                WalletTransaction.user_id == old_user_id,
                WalletTransaction.status == 'pending',
                or_(WalletTransaction.credited.is_(False), WalletTransaction.credited.is_(None)),
                WalletTransaction.created_at >= utc_now() - timedelta(minutes=15),
            ).first() is not None
            if has_open_topup:
                return (
                    False,
                    'Bạn đang có lệnh nạp tiền chờ xử lý trên tài khoản Telegram hiện tại. '
                    'Hãy hoàn tất hoặc hủy lệnh nạp trước khi liên kết tài khoản web để tránh cộng nhầm ví.',
                )
    if link:
        link.user_id = target.id
    else:
        db.session.add(TelegramLink(telegram_id=tg['id'], user_id=target.id, chat_id=tg['id'],
                                    tg_username=(tg.get('username') or '')[:80]))
    db.session.commit()
    _set_cached_link_uid(tg['id'], target.id)
    _drop_empty_auto_user(old_user_id, target.id)
    return True, f'Đã liên kết với tài khoản web <b>{target.username}</b>. Số dư: <b>{balance_text(target)}</b>'


def unlink_account(tg):
    link = TelegramLink.query.filter_by(telegram_id=tg['id']).first()
    if not link:
        return None
    u = db.session.get(User, link.user_id)
    if u and (u.email or '').endswith('@telegram.local'):
        # Đang dùng tài khoản Telegram tự tạo (chưa liên kết web) -> không xóa link tránh lỗi/mồ côi.
        return None
    old = link.user_id
    db.session.delete(link)
    db.session.commit()
    _pop_cached_link(tg['id'])
    return old


def _drop_empty_auto_user(user_id, keep_id):
    """Xóa user tự tạo (tg_xxx) nếu chưa có đơn/số dư sau khi khách liên kết tài khoản thật."""
    if not user_id or user_id == keep_id:
        return
    u = db.session.get(User, user_id)
    if not u or not u.email.endswith('@telegram.local') or (u.balance or 0) > 0:
        return
    if Order.query.filter_by(user_id=u.id).first() or WalletTransaction.query.filter_by(user_id=u.id).first():
        return
    if TelegramLink.query.filter_by(user_id=u.id).first():
        return
    try:
        db.session.delete(u)
        db.session.commit()
    except Exception:
        db.session.rollback()


# ------------------------------------------------------------------- catalog

def catalog():
    """Snapshot danh mục + sản phẩm hiển thị (cache, tự xóa khi có commit)."""
    def build():
        cats = Category.catalog_order(include_hidden=False)
        visible_ids = {c.id for c in cats}
        rows = Product.query.filter(Product.is_deleted.is_(False)).order_by(Product.id).all()
        private = {c.id: bool(c.private_user_enabled) for c in cats}
        prods, by_cat, tool_cats = {}, {}, set()
        for p in rows:
            cid = p.category_id or 0
            if cid and cid not in visible_ids:
                continue
            if p.vip_tool_key:  # VIP tool chỉ bán/dùng trên web: danh mục này mở link tools
                tool_cats.add(cid)
                continue
            prods[p.id] = dict(id=p.id, name=p.name, price=float(p.price or 0),
                               stock=CONTACT_ADMIN_STOCK if p.contact_admin else int(p.stock or 0),
                               cat=cid, desc=p.description or '', private=private.get(cid, False),
                               contact=bool(p.contact_admin), timed_sale=bool(p.original_price))
            by_cat.setdefault(cid, []).append(p.id)
        def stock_of(cid):
            return sum(prods[pid]['stock'] for pid in by_cat.get(cid, []))
        out = [dict(id=c.id, name=c.name, count=len(by_cat.get(c.id, [])), stock=stock_of(c.id),
                    tools=c.id in tool_cats) for c in cats]
        if by_cat.get(0):
            out.append(dict(id=0, name='Khác', count=len(by_cat[0]), stock=stock_of(0), tools=False))
        return dict(cats=out, prods=prods, by_cat=by_cat)
    return cache.get('catalog', 20, build)


def search_products(text, limit=20):
    needle = (text or '').strip().casefold()
    if not needle:
        return []
    snap = catalog()
    return [p for p in snap['prods'].values() if needle in p['name'].casefold()][:limit]


def live_stock(product_dict, user):
    if product_dict['private']:
        p = db.session.get(Product, product_dict['id'])
        return p.available_stock_for_user(user.id) if p else 0
    return product_dict['stock']


def _has_discounts():
    """Có mã giảm giá hoặc mức giảm theo SL nào đang bật không (cache; nếu không có thì khỏi truy vấn khi báo giá)."""
    return cache.get('has_discounts', 15, lambda: (
        DiscountCode.query.filter(
            DiscountCode.deleted_at.is_(None), DiscountCode.is_active.is_(True)
        ).first() is not None
        or ProductQuantityDiscount.query.filter(
            ProductQuantityDiscount.is_active.is_(True)
        ).first() is not None
    ))


def quantity_discounts_for_product(product_id, category_id=None):
    """Danh sách mức giảm theo số lượng (1 lần mua) đang bật cho 1 sản phẩm (gồm cả mức theo danh mục)."""
    def build():
        by_prod, by_cat = {}, {}
        for r in ProductQuantityDiscount.query.filter(
            ProductQuantityDiscount.is_active.is_(True)
        ).all():
            d = r.to_public_dict()
            if r.product_id is not None:
                by_prod.setdefault(r.product_id, []).append(d)
            elif r.category_id is not None:
                by_cat.setdefault(r.category_id, []).append(d)
        return by_prod, by_cat
    by_prod, by_cat = cache.get('qty_discounts', 15, build)
    pid = int(product_id)
    if category_id is None:
        prod_info = catalog()['prods'].get(pid)
        category_id = prod_info['cat'] if prod_info else None
    rules = list(by_prod.get(pid, ()))
    if category_id:
        rules.extend(by_cat.get(int(category_id), ()))
    rules.sort(key=lambda x: (
        x['min'],
        x['max'] if x['max'] is not None else 10**9,
        0 if x.get('scope') == 'product' else 1,
        x['id'],
    ))
    active_mins = {int(r['min']) for r in rules}
    normalized = []
    for r in rules:
        d = dict(r)
        if d['max'] is not None and int(d['max']) > int(d['min']) and int(d['max']) in active_mins:
            d['max'] = int(d['max']) - 1
        normalized.append(d)
    return normalized


def _custom_price_users():
    from models import UserProductPrice
    return cache.get('custom_price_users', 15,
                     lambda: {uid for (uid,) in db.session.query(UserProductPrice.user_id).distinct().all()})


def _has_preorders():
    return cache.get('has_preorders', 15, lambda: Order.query.filter(
        Order.is_preorder.is_(True), Order.preorder_status == 'waiting').first() is not None)


def price_quote(product, user, qty, code=None):
    """Báo giá (tổng, mã áp dụng, giảm, trước giảm). `product` là dict cache hoặc Product.

    Đường nhanh (0 truy vấn) khi không có mã giảm giá / giá riêng nào áp dụng; ngược lại dùng
    đúng hàm của shop để kết quả khớp web.
    """
    is_dict = isinstance(product, dict)
    if is_dict and product.get('timed_sale'):
        product = db.session.get(Product, product['id'])
        is_dict = False
    if not code and not (user.discount_percent or 0) and user.id not in _custom_price_users() \
            and not _has_discounts():
        base = product['price'] if is_dict else product.effective_price
        total = round(base * qty)
        return True, '', dict(total=total, before=total, discount=0, code=None, obj=None)
    from routes.discounts import calculate_product_order_pricing
    if is_dict:
        product = db.session.get(Product, product['id'])
    pricing = calculate_product_order_pricing(
        product, user_id=user.id, quantity=qty, manual_code=code or None
    )
    if code and not pricing['manual_valid']:
        return False, pricing['manual_message'], None
    return True, '', dict(
        total=pricing['total_after_discount'],
        before=pricing['total_before_discount'],
        discount=pricing['discount_amount'],
        code=pricing['discount_code_label'],
        obj=pricing['discount_code_obj'],
    )


# ------------------------------------------------------------------- mua hàng

def _audit_background(**kw):
    """Ghi audit log ở luồng nền để không cộng thêm vòng truy vấn vào thời gian phản hồi."""
    import telegram_bot
    bot = telegram_bot.get_bot()
    if bot is None:
        return write_audit_log(**kw)

    def run():
        with bot.app.app_context():
            try:
                write_audit_log(**kw)
            finally:
                db.session.remove()
    bot.pool.submit(run)


def _claim_accounts(accounts, order_item_id, exc_type):
    """Như api.claim_accounts_for_order_item nhưng không để ORM phát sinh UPDATE thừa sau khi chốt."""
    from sqlalchemy.orm.attributes import set_committed_value
    ids = [a.id for a in accounts]
    if not ids:
        return
    now = utc_now()
    updated = AccountItem.query.filter(
        AccountItem.id.in_(ids), db.or_(AccountItem.is_sold.is_(False), AccountItem.is_sold.is_(None))
    ).update({'is_sold': True, 'order_item_id': order_item_id, 'sold_at': now}, synchronize_session=False)
    if updated != len(ids):
        raise exc_type()
    for a in accounts:
        set_committed_value(a, 'is_sold', True)
        set_committed_value(a, 'order_item_id', order_item_id)
        set_committed_value(a, 'sold_at', now)


def purchase(user, product_id, qty, code=None, telegram_id=None):
    """Mua hàng đúng logic web (routes.products.buy). Trả dict ok/msg/order_code/lines."""
    from types import SimpleNamespace
    from sqlalchemy.orm.attributes import set_committed_value
    from api import (get_accounts_for_sale, claim_accounts_for_order_item, AccountsAlreadySold,
                     persist_live_check_inventory, preorder_reserved_qty, format_sold_account_data)
    qty = parse_order_quantity(qty)
    if qty is None:
        return dict(ok=False, msg=f'Số lượng phải từ 1 đến {MAX_QTY}.')
    product = Product.catalog_query().options(joinedload(Product.cat)).filter_by(
        id=product_id, is_deleted=False).first()
    if not product or product.is_vip_tool_product:
        return dict(ok=False, msg='Sản phẩm không tồn tại hoặc chỉ bán trên web.')
    ok, msg, q = price_quote(product, user, qty, code)
    if not ok:
        return dict(ok=False, msg=msg)
    total, unit = q['total'], q['total'] / qty
    free = user.is_admin()
    balance = user.balance or 0
    if not free and balance < total:
        return dict(ok=False, msg=f'Số dư không đủ. Cần {money(total)}, hiện có {money(balance)}.', need_topup=True)
    # Snapshot trước commit (commit làm hết hạn các object ORM -> tránh truy vấn nạp lại).
    actor = SimpleNamespace(id=user.id, username=user.username, email=user.email, role=user.role)
    pid, pname, pcost = product.id, product.name, product.cost_price or 0
    private = product.private_user_stock_enabled
    if product.contact_admin:
        return _purchase_contact_admin(user, actor, pid, pname, qty, q, total, unit, free, balance, telegram_id)

    for attempt in range(2):
        try:
            reserved = preorder_reserved_qty(product) if (not private and _has_preorders()) else 0
            if reserved > 0 and not free:
                if qty > max(0, product.available_stock_for_user(actor.id) - reserved):
                    return dict(ok=False, msg='Hàng đang được ưu tiên cho đơn đặt trước. Vui lòng thử lại sau.')
            sale = get_accounts_for_sale(product, qty, user_id=actor.id)
            if not sale['success']:
                persist_live_check_inventory(product)
                return dict(ok=False, msg=sale['message'])
            accounts = sale['accounts']
            delivered_n = len(accounts)
            if delivered_n != qty and delivered_n > 0:
                qty = delivered_n
                ok, msg, q = price_quote(product, user, qty, code)
                if not ok:
                    persist_live_check_inventory(product)
                    return dict(ok=False, msg=msg)
                total, unit = q['total'], q['total'] / qty
            lines = [format_sold_account_data(product, a.account_data) for a in accounts]

            order = Order(user_id=actor.id, total_amount=total,
                          total_before_discount=q['before'] if q['discount'] > 0 else None,
                          discount_code=q['code'], discount_amount=q['discount'], status='pending')
            db.session.add(order)
            db.session.flush()
            order_id = order.id
            cost_total = sum((a.cost_price if a.cost_price is not None else pcost) for a in accounts)
            item = OrderItem(order_id=order_id, product_id=pid, product_name=pname, quantity=qty,
                             price_at_purchase=unit, cost_price=cost_total / qty, cost_snapshot=True)
            db.session.add(item)
            db.session.flush()

            if private:
                for acc, line in zip(accounts, lines):
                    db.session.add(PrivateAccountDelivery(
                        user_id=actor.id, order_item_id=item.id, product_id=pid, account_item_id=acc.id,
                        account_data=line))
            else:
                _claim_accounts(accounts, item.id, AccountsAlreadySold)

            product.sync_stock()
            new_balance = balance
            if not free:
                row = db.session.execute(
                    db.text("UPDATE users SET balance = balance - :t WHERE id = :u AND balance >= :t "
                            "RETURNING balance"), {'t': total, 'u': actor.id}).first()
                if row is None:
                    db.session.rollback()
                    return dict(ok=False, msg='Số dư không đủ.', need_topup=True)
                new_balance = row[0]
            if q['obj'] is not None and q['discount'] > 0:
                q['obj'].used_count = (q['obj'].used_count or 0) + 1
                db.session.add(DiscountUsage(discount_id=q['obj'].id, user_id=actor.id, order_id=order_id,
                                             code=q['obj'].code, discount_amount=q['discount'],
                                             order_total_before=q['before'], order_total_after=total))
            db.session.add(TelegramOrder(order_id=order_id, telegram_id=telegram_id))
            db.session.commit()
            break
        except AccountsAlreadySold:
            db.session.rollback()
            if attempt == 1:
                return dict(ok=False, msg='Kho vừa thay đổi do có đơn mua cùng lúc, vui lòng thử lại.')
            product = Product.catalog_query().filter_by(id=product_id, is_deleted=False).first()
            if product is None:
                return dict(ok=False, msg='Sản phẩm không còn bán.')
        except Exception:
            db.session.rollback()
            _audit_background(action='order.purchase', action_label='Mua hàng Telegram thất bại',
                              target_type='product', target_id=product_id, status='failed',
                              metadata={'quantity': qty, 'total': total}, actor=actor)
            return dict(ok=False, msg='Đã xảy ra lỗi khi đặt hàng, vui lòng thử lại.')

    set_committed_value(user, 'balance', new_balance)
    code_text = f'ORD-{order_id:05d}'
    _audit_background(action='order.purchase', action_label='Mua hàng (Telegram)', target_type='order',
                      target_id=order_id, target_label=code_text, status='success', actor=actor,
                      metadata={'order_id': order_id, 'product_id': pid, 'quantity': qty, 'total_amount': total,
                                'channel': 'telegram', 'balance_after': new_balance})
    return dict(ok=True, order_code=code_text, order_id=order_id, lines=lines, total=total, balance=new_balance)


def _purchase_contact_admin(user, actor, pid, pname, qty, q, total, unit, free, balance, telegram_id):
    """Như web (_buy_contact_admin_product): trừ ví + đơn chờ admin giao tay, khách liên hệ Telegram admin."""
    from sqlalchemy.orm.attributes import set_committed_value
    try:
        order = Order(user_id=actor.id, total_amount=total,
                      total_before_discount=q['before'] if q['discount'] > 0 else None,
                      discount_code=q['code'], discount_amount=q['discount'], status='pending',
                      is_preorder=True, preorder_status='waiting')
        db.session.add(order)
        db.session.flush()
        order_id = order.id
        db.session.add(OrderItem(order_id=order_id, product_id=pid, product_name=pname, quantity=qty,
                                 price_at_purchase=unit, cost_price=0, cost_snapshot=False))
        new_balance = balance
        if not free:
            row = db.session.execute(
                db.text("UPDATE users SET balance = balance - :t WHERE id = :u AND balance >= :t "
                        "RETURNING balance"), {'t': total, 'u': actor.id}).first()
            if row is None:
                db.session.rollback()
                return dict(ok=False, msg='Số dư không đủ.', need_topup=True)
            new_balance = row[0]
        if q['obj'] is not None and q['discount'] > 0:
            q['obj'].used_count = (q['obj'].used_count or 0) + 1
            db.session.add(DiscountUsage(discount_id=q['obj'].id, user_id=actor.id, order_id=order_id,
                                         code=q['obj'].code, discount_amount=q['discount'],
                                         order_total_before=q['before'], order_total_after=total))
        db.session.add(TelegramOrder(order_id=order_id, telegram_id=telegram_id))
        db.session.commit()
    except Exception:
        db.session.rollback()
        _audit_background(action='order.purchase', action_label='Mua hàng Telegram thất bại',
                          target_type='product', target_id=pid, status='failed',
                          metadata={'quantity': qty, 'total': total}, actor=actor)
        return dict(ok=False, msg='Đã xảy ra lỗi khi đặt hàng, vui lòng thử lại.')
    set_committed_value(user, 'balance', new_balance)
    code_text = f'ORD-{order_id:05d}'
    _audit_background(action='order.purchase', action_label='Mua sản phẩm liên hệ admin (Telegram)',
                      target_type='order', target_id=order_id, target_label=code_text, status='success',
                      actor=actor, metadata={'order_id': order_id, 'product_id': pid, 'quantity': qty,
                                             'total_amount': total, 'channel': 'telegram',
                                             'balance_after': new_balance})
    return dict(ok=True, order_code=code_text, order_id=order_id, lines=[], total=total, balance=new_balance,
                contact_admin=True)


def delivered_lines(order):
    from api import format_sold_account_data
    lines = []
    for item in order.items:
        rows = AccountItem.query.filter_by(order_item_id=item.id).order_by(AccountItem.id).all()
        if rows:
            lines += [format_sold_account_data(item.product, r.account_data) for r in rows]
        else:
            lines += [format_sold_account_data(item.product, r.account_data) for r in PrivateAccountDelivery.query
                      .filter_by(order_item_id=item.id).order_by(PrivateAccountDelivery.id).all()]
    return lines


def user_orders(user, page, per=6):
    q = Order.query.filter_by(user_id=user.id)
    total = q.count()
    rows = q.order_by(Order.id.desc()).offset(page * per).limit(per).all()
    return rows, total


# --------------------------------------------------------------------- ví/nạp

def create_topup(user, amount, chat_id):
    from routes.wallet import (wallet_deposits_enabled, parse_deposit_amount, generate_random_description,
                               create_vietqr_url, notify_deposit_created, EXPIRY_MINUTES, MIN_DEPOSIT_AMOUNT,
                               MAX_DEPOSIT_AMOUNT, get_deposit_bonus)
    import telegram_bot
    if not wallet_deposits_enabled():
        return None, 'Chức năng nạp tiền đang tạm đóng.'
    amt = parse_deposit_amount(str(amount))
    if amt is None:
        return None, f'Số tiền nạp phải từ {money(MIN_DEPOSIT_AMOUNT)} đến {money(MAX_DEPOSIT_AMOUNT)}.'
    pending = WalletTransaction.query.filter(
        WalletTransaction.user_id == user.id, WalletTransaction.status == 'pending',
        WalletTransaction.expired_at > utc_now()).count()
    if pending >= 3:
        return None, 'Bạn đang có 3 lệnh nạp chưa hoàn tất. Hãy hoàn tất hoặc hủy bớt.'
    desc = generate_random_description()
    tx = WalletTransaction(user_id=user.id, amount=amt, description=desc, qr_url=create_vietqr_url(amt, desc),
                           status='pending', expired_at=utc_now() + timedelta(minutes=EXPIRY_MINUTES))
    db.session.add(tx)
    db.session.flush()
    db.session.add(TelegramTopup(wallet_tx_id=tx.id, chat_id=chat_id))
    db.session.commit()
    notify_deposit_created()
    write_audit_log(
        action='wallet.deposit_request',
        action_label='Tạo yêu cầu nạp tiền (Telegram)',
        target_type='wallet',
        target_id=tx.id,
        target_label=tx.transaction_code,
        status='success',
        actor=user,
        metadata={'amount': amt, 'transaction_code': tx.transaction_code, 'channel': 'telegram'},
    )
    live = telegram_bot.get_bot()
    if live:
        live.notifier_wake()
    bonus_pct, bonus = get_deposit_bonus(amt)
    return dict(tx=tx, bonus=bonus, bonus_pct=bonus_pct, minutes=EXPIRY_MINUTES), ''


def cancel_topup(user, tx_id):
    from routes.wallet import (
        set_uncredited_transaction_status,
        reconcile_wallet_transaction,
        get_mb_bank_history_api_url,
        _fetch_mb_bank_history,
    )
    tx = WalletTransaction.query.filter_by(id=tx_id, user_id=user.id).first()
    if not tx:
        return False
    if tx.status != 'pending' or tx.credited:
        return False
    # Kiểm tra bank trước khi hủy để tránh bỏ sót giao dịch vừa chuyển khoản.
    if get_mb_bank_history_api_url():
        bank_transactions = _fetch_mb_bank_history()
        if bank_transactions is not None:
            reconcile_wallet_transaction(tx, bank_transactions=bank_transactions, bank_available=True)
            if tx.status != 'pending' or tx.credited:
                return False
    if not set_uncredited_transaction_status(tx, 'cancelled'):
        db.session.rollback()
        return False
    db.session.commit()
    write_audit_log(
        action='wallet.deposit_cancel',
        action_label='Hủy giao dịch nạp tiền (Telegram)',
        target_type='wallet',
        target_id=tx.id,
        target_label=tx.transaction_code,
        status='info',
        actor=user,
        metadata={'amount': tx.amount, 'transaction_code': tx.transaction_code, 'channel': 'telegram'},
    )
    return True


def reconcile_topup(tx_id):
    from routes.wallet import reconcile_wallet_transaction, _fetch_mb_bank_history
    tx = db.session.get(WalletTransaction, tx_id)
    if tx and tx.status not in ('completed', 'cancelled') and not tx.credited:
        bank_transactions = _fetch_mb_bank_history()
        reconcile_wallet_transaction(
            tx,
            bank_transactions=bank_transactions,
            bank_available=(bank_transactions is not None),
        )
    return tx


def wallet_history(user, page, per=8):
    q = WalletTransaction.query.filter_by(user_id=user.id)
    return q.order_by(WalletTransaction.id.desc()).offset(page * per).limit(per).all(), q.count()


def active_coupons():
    now = datetime.utcnow()
    return DiscountCode.query.filter(
        DiscountCode.deleted_at.is_(None), DiscountCode.is_active.is_(True),
        or_(DiscountCode.start_date.is_(None), DiscountCode.start_date <= now),
        or_(DiscountCode.end_date.is_(None), DiscountCode.end_date >= now),
        or_(DiscountCode.usage_limit.is_(None), DiscountCode.used_count < DiscountCode.usage_limit),
    ).order_by(DiscountCode.id.desc()).limit(10).all()


# ------------------------------------------------------------------- hỗ trợ

def create_ticket(user, chat_id, subject, text):
    t = TelegramTicket(user_id=user.id, chat_id=chat_id, subject=subject[:200])
    t.messages.append(TelegramTicketMessage(sender='user', text=text[:3000]))
    db.session.add(t)
    db.session.commit()
    return t


def add_ticket_message(ticket, sender, text):
    ticket.messages.append(TelegramTicketMessage(sender=sender, text=text[:3000]))
    ticket.status = 'open' if sender == 'user' else 'answered'
    db.session.commit()


# ---------------------------------------------------------------- thống kê

def _range(period):
    today = datetime.now(VN_TZ).date()
    if period == 'today':
        return vn_date_range_to_utc(today, today)
    if period == '7d':
        return vn_date_range_to_utc(today - timedelta(days=6), today)
    if period == '30d':
        return vn_date_range_to_utc(today - timedelta(days=29), today)
    return None, None


def finance(period='today'):
    """Doanh thu / chi phí / lợi nhuận - CÙNG công thức trang web admin "Quản lý Đơn hàng"
    (routes/admin.py::orders) khi lọc đúng khoảng ngày đó (giờ VN):
      - Đơn tính: mọi đơn trong khoảng, trừ đơn đặt trước đang chờ (preorder_status='waiting').
      - Doanh thu = SUM(orders.total_amount) (đã trừ giảm giá).
      - Chi phí  = vốn hàng đã bán (order_items.cost_price*quantity, chỉ item cost_snapshot)
                   + acc DIE bị xoá trong khoảng (account_items.cost_price theo deleted_at).
      - Lợi nhuận = Doanh thu - Chi phí.
    4 câu SQL tổng hợp, không tải bản ghi -> nhanh."""
    start, end = _range(period)
    conds = [or_(Order.is_preorder.is_(False), Order.is_preorder.is_(None), Order.preorder_status != 'waiting')]
    if start:
        conds.append(Order.created_at >= start)
    if end:
        conds.append(Order.created_at < end)
    n, revenue = db.session.query(func.count(Order.id), func.coalesce(func.sum(Order.total_amount), 0)) \
        .filter(*conds).one()
    goods_cost = db.session.query(func.coalesce(func.sum(OrderItem.cost_price * OrderItem.quantity), 0)) \
        .join(Order, Order.id == OrderItem.order_id) \
        .filter(*conds, OrderItem.cost_snapshot.is_(True), OrderItem.cost_price.isnot(None)).scalar()
    dead_conds = [AccountItem.is_deleted.is_(True), AccountItem.live_status == 'die', AccountItem.deleted_at.isnot(None)]
    if start:
        dead_conds.append(AccountItem.deleted_at >= start)
    if end:
        dead_conds.append(AccountItem.deleted_at < end)
    dead_n, dead_cost = db.session.query(func.count(AccountItem.id), func.coalesce(func.sum(AccountItem.cost_price), 0)) \
        .join(Product, AccountItem.product_id == Product.id).filter(*dead_conds).one()
    tg_n, tg_revenue = db.session.query(func.count(Order.id), func.coalesce(func.sum(Order.total_amount), 0)) \
        .join(TelegramOrder, TelegramOrder.order_id == Order.id).filter(*conds).one()
    revenue, goods_cost, dead_cost = int(revenue or 0), int(goods_cost or 0), int(dead_cost or 0)
    cost = goods_cost + dead_cost
    return dict(orders=int(n or 0), revenue=revenue, goods_cost=goods_cost, dead_n=int(dead_n or 0),
                dead_cost=dead_cost, cost=cost, profit=revenue - cost,
                tg_orders=int(tg_n or 0), tg_revenue=int(tg_revenue or 0))


def stats(period='today'):
    from routes.admin import _successful_order_filter
    start, end = _range(period)

    def rng(q, col):
        if start:
            q = q.filter(col >= start)
        if end:
            q = q.filter(col < end)
        return q

    ok = _successful_order_filter()
    fin = finance(period)
    deposits = rng(db.session.query(func.coalesce(func.sum(WalletTransaction.amount), 0))
                   .filter(WalletTransaction.status == 'completed'), WalletTransaction.updated_at).scalar()
    new_users = rng(db.session.query(func.count(User.id)), User.created_at).scalar()
    line = OrderItem.quantity * OrderItem.price_at_purchase
    top = rng(db.session.query(OrderItem.product_name, func.sum(OrderItem.quantity), func.sum(line))
              .join(Order, Order.id == OrderItem.order_id).filter(ok), Order.created_at) \
        .group_by(OrderItem.product_name).order_by(func.sum(line).desc()).limit(5).all()
    return dict(
        fin,
        deposits=float(deposits or 0), new_users=new_users,
        top=[(n, int(q or 0), float(r or 0)) for n, q, r in top],
        users=User.query.count(),
        stock=int(db.session.query(func.coalesce(func.sum(Product.stock), 0))
                  .filter(Product.is_deleted.is_(False)).scalar() or 0),
        pending_topups=WalletTransaction.query.filter(WalletTransaction.status == 'pending',
                                                      WalletTransaction.expired_at > utc_now()).count(),
        open_tickets=TelegramTicket.query.filter(TelegramTicket.status == 'open').count(),
    )


def export_csv(kind):
    buf = io.StringIO()
    w = csv.writer(buf)
    if kind == 'orders':
        w.writerow(['order', 'created_utc', 'user', 'status', 'total', 'discount', 'channel'])
        tg_ids = {oid for (oid,) in db.session.query(TelegramOrder.order_id).all()}
        for o in Order.query.order_by(Order.id.desc()).limit(5000).all():
            w.writerow([o.order_code, o.created_at, o.user.username if o.user else '', o.status,
                        int(o.total_amount), int(o.discount_amount or 0), 'telegram' if o.id in tg_ids else 'web'])
    else:
        w.writerow(['id', 'name', 'price', 'cost', 'stock', 'category'])
        for p in Product.query.filter_by(is_deleted=False).order_by(Product.id).all():
            w.writerow([p.id, p.name, int(p.price), int(p.cost_price or 0), p.stock, p.category or ''])
    return ('﻿' + buf.getvalue()).encode('utf-8')


# ------------------------------------------------------ web admin dashboard

def _parse_date(s):
    try:
        d = datetime.strptime((s or '').strip(), '%Y-%m-%d').date()
    except ValueError:
        return None
    return d if 2000 <= d.year <= 2100 else None


def dash_filters(args):
    """Bộ lọc trang admin bot trên web: ngày (giờ VN), kênh, danh mục, sản phẩm, khách, trạng thái đơn."""
    today = datetime.now(VN_TZ).date()
    presets = {'today': (today, today), '7d': (today - timedelta(days=6), today),
               '30d': (today - timedelta(days=29), today), 'month': (today.replace(day=1), today),
               'all': (None, None)}
    period = args.get('period')
    if period in presets:
        d1, d2 = presets[period]
    elif 'date_from' in args or 'date_to' in args:
        d1, d2 = _parse_date(args.get('date_from')), _parse_date(args.get('date_to'))
        if d1 and d2 and d1 > d2:
            d1, d2 = d2, d1
    else:
        d1, d2 = presets['today']
    start, end = vn_date_range_to_utc(d1, d2)

    def pick(key, allowed):
        return args.get(key) if args.get(key) in allowed else allowed[0]

    return dict(date_from=d1, date_to=d2, start=start, end=end,
                preset=period if period in presets else next((k for k, v in presets.items() if v == (d1, d2)), ''),
                channel=pick('channel', ('tg', 'web', 'all')), status=pick('status', ('all', 'ok', 'cancelled')),
                category_id=args.get('cat', type=int), product_id=args.get('product', type=int),
                q=(args.get('q') or '').strip()[:100], page=max(1, args.get('page', 1, type=int) or 1))


def _rng(col, f):
    return ([col >= f['start']] if f['start'] else []) + ([col < f['end']] if f['end'] else [])


def _user_match(q):
    """Subquery id user: '#ID' (chính xác) hoặc username, email, tên/@username/ID Telegram."""
    if q[:1] == '#' and q[1:].isdigit() and len(q) <= 10:
        sel = db.select(User.id).where(User.id == int(q[1:]))
    else:
        conds = [User.username.ilike(f'%{q}%'), User.email.ilike(f'%{q}%'), TelegramLink.first_name.ilike(f'%{q}%'),
                 TelegramLink.tg_username.ilike(f'%{q.lstrip("@")}%')]
        if q.isdigit() and len(q) < 19:
            conds += [User.id == int(q), TelegramLink.telegram_id == int(q)]
        sel = db.select(User.id).outerjoin(TelegramLink, TelegramLink.user_id == User.id).where(or_(*conds))
    return sel.correlate(None)


def _order_conds(f, channel=None):
    """Điều kiện lọc Order dùng chung cho KPI, biểu đồ, bảng và CSV."""
    c = _rng(Order.created_at, f)
    channel = channel or f['channel']
    tg = db.select(TelegramOrder.order_id)
    if channel == 'tg':
        c.append(Order.id.in_(tg))
    elif channel == 'web':
        c.append(~Order.id.in_(tg))
    if f['product_id']:
        c.append(Order.id.in_(db.select(OrderItem.order_id)
                              .where(OrderItem.product_id == f['product_id']).correlate(None)))
    if f['category_id']:
        c.append(Order.id.in_(db.select(OrderItem.order_id).join(Product, Product.id == OrderItem.product_id)
                              .where(Product.category_id == f['category_id']).correlate(None)))
    if f['q']:
        c.append(Order.user_id.in_(_user_match(f['q'])))
    return c


def _list_conds(f, ok):
    c = _order_conds(f)
    if f['status'] == 'ok':
        c.append(ok)
    elif f['status'] == 'cancelled':
        c.append(Order.status == 'cancelled')
    return c


def dashboard(f):
    """Số liệu trang admin bot trên web theo bộ lọc f (xem dash_filters)."""
    from routes.admin import _successful_order_filter
    ok, q = _successful_order_filter(), db.session.query
    conds = _order_conds(f)
    um = _user_match(f['q']) if f['q'] else None

    def total(col):
        return func.coalesce(func.sum(col), 0)

    def items_q(*cols):
        return q(*cols).select_from(OrderItem).join(Order, Order.id == OrderItem.order_id)

    cost_sum = total(case((OrderItem.cost_snapshot.is_(True), OrderItem.quantity * OrderItem.cost_price), else_=0))
    line = OrderItem.quantity * OrderItem.price_at_purchase

    # KPI
    n, revenue, discount, buyers = q(func.count(Order.id), total(Order.total_amount), total(Order.discount_amount),
                                     func.count(Order.user_id.distinct())).filter(ok, *conds).one()
    sold, cost = items_q(total(OrderItem.quantity), cost_sum).filter(ok, *conds).one()
    cancel_n, cancel_amt = q(func.count(Order.id), total(Order.total_amount)) \
        .filter(Order.status == 'cancelled', *conds).one()
    revenue, cost = float(revenue), float(cost)
    share = None
    if f['channel'] != 'all':
        shop = float(q(total(Order.total_amount)).filter(ok, *_order_conds(f, 'all')).scalar())
        share = revenue / shop * 100 if shop else None
    tx = []
    tg_tx = db.select(TelegramTopup.wallet_tx_id)
    if f['channel'] == 'tg':
        tx.append(WalletTransaction.id.in_(tg_tx))
    elif f['channel'] == 'web':
        tx.append(~WalletTransaction.id.in_(tg_tx))
    if um is not None:
        tx.append(WalletTransaction.user_id.in_(um))
    dep_n, dep_amt = q(func.count(WalletTransaction.id), total(WalletTransaction.amount)) \
        .filter(WalletTransaction.status == 'completed', *_rng(WalletTransaction.updated_at, f), *tx).one()
    if f['channel'] == 'tg':
        new_users = q(func.count(TelegramLink.id)).filter(
            *_rng(TelegramLink.created_at, f), *([TelegramLink.user_id.in_(um)] if um is not None else [])).scalar()
    else:
        nu = [*_rng(User.created_at, f), *([User.id.in_(um)] if um is not None else [])]
        if f['channel'] == 'web':
            nu.append(~User.email.like('%@telegram.local'))  # bỏ user bot tự tạo
        new_users = q(func.count(User.id)).filter(*nu).scalar()

    # Biểu đồ: theo giờ (1 ngày), theo ngày, hoặc theo tháng nếu > 92 ngày
    d1, d2 = f['date_from'], f['date_to'] or datetime.now(VN_TZ).date()
    if d1 is None:
        first = q(func.min(Order.created_at)).filter(ok, *conds).scalar()
        d1 = to_vietnam_time(first).date() if first else None
    chart = dict(labels=[], orders=[], revenue=[], cost=[], profit=[], mode='day')
    if d1 and d1 <= d2:
        hourly = d1 == d2
        b = sql_vn_bucket(Order.created_at, hourly)
        rev = {k: (c, float(s)) for k, c, s in
               q(b, func.count(Order.id), total(Order.total_amount)).filter(ok, *conds).group_by(b)}
        cst = {k: float(v) for k, v in items_q(b, cost_sum).filter(ok, *conds).group_by(b)}
        keys = ([f'{d1.isoformat()} {h:02d}:00' for h in range(24)] if hourly
                else [(d1 + timedelta(days=i)).isoformat() for i in range((d2 - d1).days + 1)])
        monthly = len(keys) > 92
        chart['mode'] = 'hour' if hourly else 'month' if monthly else 'day'
        agg = {}
        for k in keys:
            a = agg.setdefault(k[:7] if monthly else k, [0, 0.0, 0.0])
            c, s = rev.get(k, (0, 0.0))
            a[0] += c
            a[1] += s
            a[2] += cst.get(k, 0.0)
        for k, (c, s, co) in agg.items():
            chart['labels'].append(k[11:] if hourly else f'{k[5:7]}/{k[:4]}' if monthly else f'{k[8:10]}/{k[5:7]}')
            chart['orders'].append(c)
            chart['revenue'].append(round(s))
            chart['cost'].append(round(co))
            chart['profit'].append(round(s - co))

    # Bảng xếp hạng
    pc = [ok, *conds]
    if f['product_id']:
        pc.append(OrderItem.product_id == f['product_id'])
    if f['category_id']:
        pc.append(OrderItem.product_id.in_(db.select(Product.id).where(Product.category_id == f['category_id'])))
    top_products = items_q(OrderItem.product_id, func.max(OrderItem.product_name), total(OrderItem.quantity),
                           func.count(OrderItem.order_id.distinct()), total(line), cost_sum) \
        .filter(*pc).group_by(OrderItem.product_id).order_by(total(line).desc()).limit(15).all()
    top_users = q(Order.user_id, func.count(Order.id), total(Order.total_amount), func.max(Order.created_at)) \
        .filter(ok, *conds).group_by(Order.user_id).order_by(total(Order.total_amount).desc()).limit(15).all()

    # Danh sách
    orders = Order.query.options(selectinload(Order.items)).filter(*_list_conds(f, ok)) \
        .order_by(Order.id.desc()).paginate(page=f['page'], per_page=20, error_out=False)
    page_ids = [o.id for o in orders.items]
    tg_orders = {i for (i,) in q(TelegramOrder.order_id).filter(TelegramOrder.order_id.in_(page_ids))} if page_ids else set()
    ok_ids = {i for (i,) in q(Order.id).filter(ok, Order.id.in_(page_ids))} if page_ids else set()
    deposits = WalletTransaction.query.filter(*_rng(WalletTransaction.created_at, f), *tx) \
        .order_by(WalletTransaction.id.desc()).limit(20).all()
    tickets = TelegramTicket.query.filter(TelegramTicket.status != 'closed') \
        .order_by(TelegramTicket.updated_at.desc()).limit(10).all()
    uids = {o.user_id for o in orders.items} | {r[0] for r in top_users} | {t.user_id for t in deposits} \
        | {t.user_id for t in tickets}
    users = {u.id: u for u in User.query.filter(User.id.in_(uids))} if uids else {}
    links = {l.user_id: l for l in TelegramLink.query.filter(TelegramLink.user_id.in_(uids))} if uids else {}

    return dict(
        kpi=dict(orders=n, revenue=revenue, cost=cost, profit=revenue - cost, discount=float(discount), buyers=buyers,
                 sold=int(sold), aov=revenue / n if n else 0, share=share, cancelled=cancel_n,
                 cancelled_amount=float(cancel_amt), deposits=float(dep_amt), deposit_count=dep_n,
                 new_users=new_users),
        chart=chart, top_products=top_products, top_users=top_users, orders=orders, tg_orders=tg_orders,
        ok_ids=ok_ids, deposits=deposits, tickets=tickets, users=users, links=links,
        products=q(Product.id, Product.name, func.coalesce(Category.name, '').label('category'))
        .outerjoin(Category, Category.id == Product.category_id).filter(Product.is_deleted.is_(False))
        .order_by(Product.name).all(),
        categories=q(Category.id, Category.name).order_by(Category.name).all(),
        now=dict(linked=TelegramLink.query.count(),
                 stock=int(q(total(Product.stock)).filter(Product.is_deleted.is_(False)).scalar() or 0),
                 pending_topups=WalletTransaction.query.filter(WalletTransaction.status == 'pending',
                                                               WalletTransaction.expired_at > utc_now()).count(),
                 open_tickets=TelegramTicket.query.filter(TelegramTicket.status == 'open').count()),
    )


def dash_export_csv(f):
    """CSV đơn hàng theo đúng bộ lọc trang admin bot."""
    from routes.admin import _successful_order_filter
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(['order', 'time_vn', 'user', 'telegram', 'products', 'qty', 'total', 'discount', 'cost', 'profit',
                'channel', 'status'])
    tg_ids = {i for (i,) in db.session.query(TelegramOrder.order_id)}
    links = {l.user_id: l for l in TelegramLink.query}
    # ponytail: tối đa 20k đơn mới nhất; cần hơn thì stream theo lô (yield_per).
    for o in Order.query.options(selectinload(Order.items), selectinload(Order.user)) \
            .filter(*_list_conds(f, _successful_order_filter())).order_by(Order.id.desc()).limit(20000):
        link = links.get(o.user_id)
        snap = [i for i in o.items if i.cost_snapshot]  # giống KPI: chỉ tính vốn đã chốt lúc bán
        cost = sum((i.cost_price or 0) * (i.quantity or 0) for i in snap) if snap else None
        row = [o.order_code, format_vn_datetime(o.created_at, with_seconds=False),
               o.user.username if o.user else '', link.tg_username or '' if link else '',
               '; '.join(i.product_name for i in o.items), sum(i.quantity or 0 for i in o.items),
               int(o.total_amount or 0), int(o.discount_amount or 0),
               '' if cost is None else int(cost), '' if cost is None else int(o.total_amount - cost),
               'telegram' if o.id in tg_ids else 'web', o.status]
        # Chặn CSV injection khi mở bằng Excel: ô chữ bắt đầu bằng = + - @ bị hiểu là công thức.
        w.writerow(["'" + v if isinstance(v, str) and v[:1] in ('=', '+', '-', '@', '\t', '\r') else v for v in row])
    return ('﻿' + buf.getvalue()).encode('utf-8')


# ---------------------------------------------------------------- admin ops

def admin_audit(actor, action, label, target_type, target_id=None, target_label=None, **meta):
    write_audit_log(action=action, action_label=f'{label} (Telegram)', target_type=target_type,
                    target_id=target_id, target_label=target_label, status='success', metadata=meta, actor=actor)


def add_category(actor, name):
    name = name.strip()[:100]
    if not name:
        return None, 'Tên danh mục trống.'
    if Category.query.filter(func.lower(Category.name) == name.lower()).first():
        return None, 'Danh mục đã tồn tại.'
    c = Category(name=name)
    db.session.add(c)
    db.session.commit()
    admin_audit(actor, 'category.create', 'Tạo danh mục', 'category', c.id, c.name)
    return c, ''


def toggle_category(actor, cat_id):
    c = db.session.get(Category, cat_id)
    if not c:
        return None
    c.is_visible = not c.is_visible
    db.session.commit()
    admin_audit(actor, 'category.display_update', 'Ẩn/hiện danh mục', 'category', c.id, c.name,
                is_visible=c.is_visible)
    return c


def import_accounts(product_id, text):
    """Nhập kho giống web (lọc UID trùng, check live). Trả (added, dead, dup)."""
    from routes.admin import _import_product_accounts
    from api import check_accounts_live_and_classify, mark_die_accounts_deleted
    product = db.session.get(Product, product_id)
    if not product:
        return 0, 0, 0
    old_stock = int(product.stock or 0)
    stats, dup_infos = _import_product_accounts(product, text, product.cost_price or 0)
    accs = AccountItem.query.filter_by(product_id=product.id, is_deleted=False, is_sold=False) \
        .filter(AccountItem.live_status != 'die').all()
    cls = check_accounts_live_and_classify(accs)
    dead = mark_die_accounts_deleted(cls['die'])
    product.sync_stock()
    db.session.commit()
    added_net = max(0, int(product.stock or 0) - old_stock)
    if added_net > 0:
        notify_product_restocked(product, added_net)
    return len([a for a in accs if not a.is_deleted]), dead, len(dup_infos)


def add_product(actor, cat_id, name, price, cost, accounts_text=''):
    cat = db.session.get(Category, cat_id) if cat_id else None
    p = Product(name=name.strip()[:200], price=price, cost_price=cost, stock=0,
                category_id=cat.id if cat else None, category=cat.name if cat else None)
    db.session.add(p)
    db.session.commit()
    added = dead = dup = 0
    text = (accounts_text or '').strip()
    if text and text != '-':
        added, dead, dup = import_accounts(p.id, text)
    admin_audit(actor, 'product.create', 'Tạo sản phẩm', 'product', p.id, p.name, price=price, accounts_added=added)
    return p, added, dead, dup


def update_product(actor, pid, field, value):
    p = db.session.get(Product, pid)
    if not p:
        return None
    if field == 'name':
        p.name = value.strip()[:200]
    elif field == 'price':
        p.price = float(value)
    elif field == 'cost':
        p.cost_price = float(value)
    elif field == 'desc':
        p.description = value.strip()[:2000]
    db.session.commit()
    admin_audit(actor, 'product.update', 'Sửa sản phẩm', 'product', p.id, p.name, field=field)
    return p


def set_product_deleted(actor, pid, deleted):
    p = db.session.get(Product, pid)
    if not p:
        return None
    p.is_deleted = deleted
    p.deleted_at = datetime.utcnow() if deleted else None
    db.session.commit()
    admin_audit(actor, 'product.delete' if deleted else 'product.restore',
                'Xóa sản phẩm' if deleted else 'Khôi phục sản phẩm', 'product', p.id, p.name)
    return p


def refund_order(actor, order_id):
    o = db.session.get(Order, order_id)
    if not o:
        return False, 'Không thấy đơn.'
    if o.status == 'cancelled' or (o.is_preorder and o.preorder_status == 'refunded'):
        return False, 'Đơn đã hoàn/hủy trước đó.'
    if o.is_preorder:
        res = db.session.execute(
            db.text(
                "UPDATE orders SET status = 'cancelled', preorder_status = 'refunded' "
                "WHERE id = :i AND status <> 'cancelled' AND (preorder_status IS NULL OR preorder_status <> 'refunded')"
            ),
            {'i': o.id},
        )
    else:
        res = db.session.execute(
            db.text("UPDATE orders SET status = 'cancelled' WHERE id = :i AND status <> 'cancelled'"),
            {'i': o.id},
        )
    if res.rowcount != 1:
        db.session.rollback()
        return False, 'Đơn đã được xử lý.'
    bal = db.session.execute(
        db.text("UPDATE users SET balance = COALESCE(balance,0) + :a WHERE id = :u RETURNING balance"),
        {'a': o.total_amount, 'u': o.user_id}).scalar()
    db.session.commit()
    db.session.expire_all()
    admin_audit(actor, 'order.update_status', 'Hoàn tiền đơn', 'order', o.id, o.order_code,
                new_status='cancelled', refunded=o.total_amount, balance_after=bal)
    return True, money(o.total_amount)


def adjust_balance(actor, user_id, delta, reason=''):
    import math
    try:
        delta_f = float(delta)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(delta_f) or abs(delta_f) > 10_000_000_000:
        return None
    u = db.session.get(User, user_id)
    if not u:
        return None
    bal = db.session.execute(
        db.text(
            "UPDATE users SET balance = CASE "
            "WHEN COALESCE(balance,0) + :d < 0 THEN 0 "
            "WHEN COALESCE(balance,0) + :d > 10000000000 THEN 10000000000 "
            "ELSE COALESCE(balance,0) + :d END "
            "WHERE id = :u RETURNING balance"
        ),
        {'d': delta_f, 'u': u.id},
    ).scalar()
    db.session.commit()
    admin_audit(actor, 'user.update', 'Chỉnh số dư', 'user', u.id, u.username,
                balance_delta=delta_f, balance_after=bal, reason=reason)
    return bal


def find_users(text, limit=8):
    t = text.strip()
    q = User.query
    if t.lstrip('-').isdigit():
        link = TelegramLink.query.filter_by(telegram_id=int(t)).first()
        if link:
            return [db.session.get(User, link.user_id)]
        q = q.filter(or_(User.id == int(t), User.username.ilike(f'%{t}%')))
    else:
        q = q.filter(or_(User.username.ilike(f'%{t}%'), User.email.ilike(f'%{t}%')))
    return q.order_by(User.id.desc()).limit(limit).all()


def approve_topup(actor, tx_id):
    from routes.wallet import complete_wallet_transaction, find_matching_bank_ref_for_manual_approval
    tx = db.session.get(WalletTransaction, tx_id)
    if not tx:
        return None, 'Không thấy giao dịch.'
    if tx.status not in ('pending', 'expired') or tx.credited:
        return None, 'Chỉ có thể duyệt giao dịch đang chờ hoặc đã hết hạn.'
    matched_ref, ref_conflict = find_matching_bank_ref_for_manual_approval(tx)
    if ref_conflict:
        return None, f'Giao dịch ngân hàng ({matched_ref}) đã dùng cho đơn nạp khác.'
    done = complete_wallet_transaction(tx, source='manual', transaction_ref=matched_ref)
    if not done:
        db.session.rollback()
        return None, 'Giao dịch đã được xử lý.'
    db.session.commit()
    admin_audit(actor, 'wallet.deposit_approve', 'Duyệt nạp tiền', 'wallet', tx.id, tx.transaction_code,
                total_credited=done['total_credited'], balance_after=done['balance_after'],
                bank_ref=done['transaction_ref'])
    return done, ''


def create_coupon(actor, code, kind, value, limit=None):
    code = code.strip().upper()[:50]
    if not code or DiscountCode.query.filter_by(code=code).first():
        return None, 'Mã trống hoặc đã tồn tại.'
    c = DiscountCode(code=code, discount_type=kind, discount_value=float(value), usage_limit=limit,
                     per_user_limit=1, is_active=True, scope_type='all', created_by=actor.id)
    db.session.add(c)
    db.session.commit()
    admin_audit(actor, 'discount.create', 'Tạo mã giảm giá', 'discount', c.id, c.code)
    return c, ''


def toggle_coupon(actor, cid):
    c = db.session.get(DiscountCode, cid)
    if not c:
        return None
    c.is_active = not c.is_active
    db.session.commit()
    admin_audit(actor, 'discount.update', 'Bật/tắt mã giảm giá', 'discount', c.id, c.code, is_active=c.is_active)
    return c


def broadcast_targets():
    return [cid for (cid,) in db.session.query(TelegramLink.chat_id).filter(TelegramLink.chat_id.isnot(None)).all()]


def admin_notify_targets():
    """Chat ID chỉ của admin (TELEGRAM_ADMIN_IDS + tài khoản web role='admin' đã liên kết bot)."""
    linked_admins = [
        cid for (cid,) in db.session.query(TelegramLink.chat_id)
        .join(User, User.id == TelegramLink.user_id)
        .filter(User.role == 'admin', TelegramLink.chat_id.isnot(None))
        .all()
    ]
    return list(dict.fromkeys([*sorted(admin_ids()), *linked_admins]))


# ------------------------------------------------- thông báo hằng ngày 7:30

DAILY_ENABLED_KEY = 'telegram_daily_enabled'
DAILY_TIME_KEY = 'telegram_daily_time'
DAILY_TEXT_KEY = 'telegram_daily_text'
DAILY_PIDS_KEY = 'telegram_daily_pids'
DAILY_LAST_SENT_KEY = 'telegram_daily_last_sent'
DAILY_DEFAULT_TIME = '07:30'


def _clean_daily_time(raw):
    raw = (raw or '').strip()[:5]
    try:
        hh, mm = raw.split(':')
        hh, mm = int(hh), int(mm)
        if 0 <= hh <= 23 and 0 <= mm <= 59:
            return f'{hh:02d}:{mm:02d}'
    except (ValueError, AttributeError):
        pass
    return DAILY_DEFAULT_TIME


def get_daily_broadcast():
    """Cấu hình thông báo hằng ngày giờ VN: bật/tắt, giờ gửi, nội dung, danh sách id sản phẩm."""
    try:
        pids = json.loads(Setting.get_value(DAILY_PIDS_KEY, '[]') or '[]')
    except (TypeError, ValueError):
        pids = []
    pids = [int(x) for x in pids if str(x).isdigit()]
    return dict(enabled=Setting.get_value(DAILY_ENABLED_KEY, '0') == '1',
                send_time=_clean_daily_time(Setting.get_value(DAILY_TIME_KEY, DAILY_DEFAULT_TIME)),
                text=Setting.get_value(DAILY_TEXT_KEY, '') or '',
                pids=pids,
                last_sent=Setting.get_value(DAILY_LAST_SENT_KEY, '') or '')


def save_daily_broadcast(enabled, send_time, text, pids):
    """Lưu cấu hình lịch gửi hằng ngày. Trả (giờ chuẩn hóa, danh sách id sản phẩm hợp lệ)."""
    valid = {p.id for p in Product.query.filter(Product.is_deleted.is_(False)).all()}
    clean = [int(x) for x in dict.fromkeys(pids or []) if int(x) in valid]
    send_time = _clean_daily_time(send_time)
    Setting.set_value(DAILY_ENABLED_KEY, '1' if enabled else '0')
    Setting.set_value(DAILY_TIME_KEY, send_time)
    Setting.set_value(DAILY_TEXT_KEY, (text or '').strip()[:2000])
    Setting.set_value(DAILY_PIDS_KEY, json.dumps(clean))
    db.session.commit()
    return send_time, clean


def daily_due(today_vn, now_hhmm, send_time, last_sent):
    """Đến giờ gửi hôm nay chưa (so sánh chuỗi HH:MM, chống gửi trùng trong ngày)."""
    return bool(today_vn and now_hhmm and now_hhmm >= (send_time or DAILY_DEFAULT_TIME)
                and today_vn != (last_sent or ''))


def format_product_added_notice(product_id, product_name, added_count):
    """Tạo nội dung 'Vừa thêm x sản phẩm y' kèm nút '🛒 Mua ngay'."""
    text = f'Vừa thêm {int(added_count)} sản phẩm {html.escape(str(product_name or ""))}'
    reply_markup = {
        'inline_keyboard': [[
            {'text': '🛒 Mua ngay', 'callback_data': f'prod:{int(product_id)}'},
        ]]
    }
    return text, reply_markup


def _send_product_added_broadcast(bot, targets, text, reply_markup, delay=0.05):
    from .client import TelegramError
    for idx, cid in enumerate(targets):
        if bot._stop:
            break
        try:
            bot.client.call(
                'sendMessage', chat_id=cid, text=text, parse_mode='HTML',
                disable_web_page_preview=True, reply_markup=reply_markup,
            )
        except TelegramError as exc:
            log.warning('Gửi thông báo thêm sản phẩm tới %s lỗi: %s', cid, exc)
        if delay and idx + 1 < len(targets):
            time.sleep(delay)


def notify_product_restocked(product, added_count, admin_only=False):
    """Gửi thông báo nền 'Vừa thêm x sản phẩm y' + nút Mua ngay tới khách Telegram (hoặc chỉ admin khi test)."""
    import telegram_bot
    count = int(added_count or 0)
    if count <= 0 or product is None or product.is_deleted or product.is_vip_tool_product:
        return None
    bot = telegram_bot.get_bot()
    if bot is None:
        return None
    if product.id not in catalog()['prods']:
        return None
    if admin_only:
        targets = admin_notify_targets()
    else:
        targets = list(dict.fromkeys([*broadcast_targets(), *sorted(admin_ids())]))
    if not targets:
        return None
    text, reply_markup = format_product_added_notice(product.id, product.name, count)
    delay = 0.0 if bot.app.config.get('TESTING') else 0.05
    return bot.pool.submit(_send_product_added_broadcast, bot, targets, text, reply_markup, delay)


def send_daily_broadcast_test_to_admins(text, pids):
    """Gửi thử thông báo hằng ngày CHỈ tới admin (không ghi nhận last_sent, không gửi khách)."""
    import telegram_bot
    from .bot import broadcast_keyboard, esc
    bot = telegram_bot.get_bot()
    if bot is None:
        return False, 'Bot Telegram chưa chạy hoặc chưa cấu hình token.'
    targets = admin_notify_targets()
    if not targets:
        return False, 'Chưa có Telegram ID admin nào (kiểm tra TELEGRAM_ADMIN_IDS hoặc liên kết tài khoản admin với bot).'
    clean_text = (text or '').strip()[:2000]
    snap = catalog()['prods']
    valid_pids = [int(pid) for pid in (pids or []) if str(pid).isdigit() and int(pid) in snap]
    if not (clean_text or valid_pids):
        return False, 'Vui lòng nhập nội dung hoặc chọn ít nhất 1 sản phẩm để gửi thử.'

    def _run():
        from .client import TelegramError
        for cid in targets:
            if bot._stop:
                break
            try:
                if clean_text:
                    bot.client.call('sendMessage', chat_id=cid, text=clean_text, parse_mode='HTML')
                for pid in valid_pids:
                    p = snap[pid]
                    bot.client.call(
                        'sendMessage', chat_id=cid, parse_mode='HTML',
                        text=f'📦 <b>{esc(p["name"])}</b>\n💵 Giá: <b>{money(p["price"])}</b>',
                        reply_markup=broadcast_keyboard(pid),
                    )
            except TelegramError as exc:
                log.warning('Gửi thử thông báo hằng ngày tới admin %s lỗi: %s', cid, exc)

    bot.pool.submit(_run)
    return True, f'Đã gửi thử thông báo tới {len(targets)} admin (không gửi cho khách).'


def send_accounts_export_to_admins(product, account_lines):
    """Gửi file .txt danh sách tài khoản CHỈ tới Telegram Admin (đồng bộ để đảm bảo gửi xong mới xóa).

    Trả về (ok: bool, sent_admins: int, total_admins: int, error_message: str).
    """
    import telegram_bot
    bot = telegram_bot.get_bot()
    if bot is None:
        return False, 0, 0, 'Bot Telegram chưa chạy hoặc chưa cấu hình token.'
    targets = admin_notify_targets()
    if not targets:
        return False, 0, 0, 'Chưa có Telegram ID admin nào (kiểm tra TELEGRAM_ADMIN_IDS hoặc liên kết tài khoản admin với bot).'
    lines = [str(line) for line in (account_lines or []) if str(line).strip()]
    if not lines:
        return False, 0, len(targets), 'Không có tài khoản nào để gửi.'

    # Tách nhiều file nếu vượt 45 MB (giới hạn Telegram sendDocument là 50 MB)
    max_bytes = 45 * 1024 * 1024
    parts = []
    cur = []
    cur_bytes = 0
    for line in lines:
        lb = len(line.encode('utf-8')) + 1
        if cur and cur_bytes + lb > max_bytes:
            parts.append('\n'.join(cur).encode('utf-8'))
            cur = [line]
            cur_bytes = lb
        else:
            cur.append(line)
            cur_bytes += lb
    if cur:
        parts.append('\n'.join(cur).encode('utf-8'))

    stamp = datetime.now(VN_TZ).strftime('%Y%m%d_%H%M%S')
    sent_admins = 0
    for cid in targets:
        all_parts_ok = True
        for idx, payload in enumerate(parts, start=1):
            suffix = f'_p{idx}' if len(parts) > 1 else ''
            filename = f'export_sp{product.id}_{len(lines)}acc_{stamp}{suffix}.txt'
            part_note = f' (phần {idx}/{len(parts)})' if len(parts) > 1 else ''
            caption = (
                f'📤 <b>Xuất kho & xóa trên web{part_note}</b>\n'
                f'📦 Sản phẩm: <b>{html.escape(str(product.name or ""))}</b> (#{product.id})\n'
                f'🔢 Tổng số lượng: <b>{len(lines)}</b> tài khoản'
            )
            if not bot.client.send_document(cid, filename, payload, caption=caption):
                all_parts_ok = False
                break
        if all_parts_ok:
            sent_admins += 1

    if sent_admins <= 0:
        return False, 0, len(targets), 'Gửi file về Telegram Admin thất bại. Chưa xóa dữ liệu trên web.'
    return True, sent_admins, len(targets), ''
