# ============================================================
# ROUTE: SẢN PHẨM (PRODUCTS)
# ============================================================
# Chứa các route: danh sách, chi tiết, mua hàng
# ============================================================

from datetime import datetime
from app.utils.datetime_utils import utc_now, format_vn_datetime
from flask import Blueprint, render_template, redirect, url_for, flash, request
from sqlalchemy import update as sql_update
from flask_login import login_required, current_user
from models import (
    db, Product, Order, OrderItem, Category, DiscountCode, DiscountUsage,
    PrivateAccountDelivery, User, Setting, WalletTransaction, UserProductPrice,
    UserToolVip, VIP_TOOL_ALL_KEY,
)
from sqlalchemy import func
from forms import BuyProductForm
from utils.audit import write_audit_log
from utils.order_limits import MAX_ORDER_QUANTITY, parse_order_quantity
from api import (
    format_sold_account_data, get_accounts_for_sale,
    persist_live_check_inventory,
    fulfill_preorders_for_product, get_preorder_config,
    preorder_reserved_qty, count_waiting_preorders,
    claim_accounts_for_order_item, AccountsAlreadySold,
)

products_bp = Blueprint('products', __name__, url_prefix='/products')


@products_bp.route('/')
def index():
    return redirect(url_for('main.home'))


@products_bp.route('/<int:product_id>')
def detail(product_id):
    """Chi tiết sản phẩm"""
    product = Product.catalog_query().filter_by(id=product_id).first_or_404()
    form = BuyProductForm()
    user_id = current_user.id if current_user.is_authenticated else None
    display_stock = product.available_stock_for_user(user_id)
    admin_top_buyers = []

    if (
        current_user.is_authenticated
        and current_user.is_admin()
        and product.private_user_stock_enabled
    ):
        private_top_rows = db.session.query(
            PrivateAccountDelivery.user_id.label('user_id'),
            User.username.label('username'),
            db.func.count(PrivateAccountDelivery.id).label('total_bought'),
            db.func.max(PrivateAccountDelivery.created_at).label('last_bought_at'),
        ).outerjoin(
            User, User.id == PrivateAccountDelivery.user_id
        ).filter(
            PrivateAccountDelivery.product_id == product.id
        ).group_by(
            PrivateAccountDelivery.user_id,
            User.username,
        ).all()

        legacy_top_rows = db.session.query(
            Order.user_id.label('user_id'),
            User.username.label('username'),
            db.func.coalesce(db.func.sum(OrderItem.quantity), 0).label('total_bought'),
            db.func.max(Order.created_at).label('last_bought_at'),
        ).join(
            OrderItem, OrderItem.order_id == Order.id
        ).outerjoin(
            User, User.id == Order.user_id
        ).filter(
            OrderItem.product_id == product.id
        ).group_by(
            Order.user_id,
            User.username,
        ).all()

        buyer_totals = {}
        for row in legacy_top_rows:
            buyer_totals[row.user_id] = {
                'user_id': row.user_id,
                'username': row.username,
                'total_bought': int(row.total_bought or 0),
                'last_bought_at': row.last_bought_at,
            }

        for row in private_top_rows:
            buyer_totals[row.user_id] = {
                'user_id': row.user_id,
                'username': row.username or buyer_totals.get(row.user_id, {}).get('username'),
                'total_bought': int(row.total_bought or 0),
                'last_bought_at': row.last_bought_at,
            }

        buyer_rows = [
            {
                'user_id': row['user_id'],
                'username': row['username'] or f"User #{row['user_id']}",
                'total_bought': row['total_bought'],
                'last_bought_at': row['last_bought_at'],
                'remaining_stock': product.available_stock_for_user(row['user_id']),
            }
            for row in buyer_totals.values()
        ]

        if product.id == 7:
            top_buyer_rows = sorted(
                buyer_rows,
                key=lambda row: (
                    row['remaining_stock'],
                    -row['total_bought'],
                    row['last_bought_at'] is None,
                    -(row['last_bought_at'].timestamp() if row['last_bought_at'] else 0),
                    row['user_id'],
                ),
            )[:10]
        else:
            top_buyer_rows = sorted(
                buyer_rows,
                key=lambda row: (
                    -row['total_bought'],
                    row['last_bought_at'] is None,
                    -(row['last_bought_at'].timestamp() if row['last_bought_at'] else 0),
                    row['user_id'],
                ),
            )[:10]

        admin_top_buyers = [
            {
                'rank': index,
                'user_id': row['user_id'],
                'username': row['username'],
                'total_bought': row['total_bought'],
                'remaining_stock': row['remaining_stock'],
            }
            for index, row in enumerate(top_buyer_rows, start=1)
        ]

    # Sản phẩm VIP tool: hiện trạng thái VIP hiện tại của user để biết hạn cũ.
    # '__all__' được helper tự mở rộng ra toàn bộ tool trong catalog.
    vip_status = None
    if product.is_vip_tool_product and user_id:
        from routes.tools import _get_user_vip_status
        vip_status = _get_user_vip_status(current_user, product.vip_tool_key)

    from routes.discounts import (
        get_active_quantity_discounts_for_product,
        build_product_pricing_meta,
    )
    quantity_discounts = get_active_quantity_discounts_for_product(
        product.id, category_id=product.category_id
    )
    pricing_meta = build_product_pricing_meta(
        product, user_id=user_id, quantity_rules=quantity_discounts
    )

    return render_template(
        'products/detail.html',
        product=product,
        form=form,
        display_stock=display_stock,
        admin_top_buyers=admin_top_buyers,
        vip_status=vip_status,
        display_price=pricing_meta['disp'],
        quantity_discounts=quantity_discounts,
        quantity_tiers=pricing_meta['tiers'],
        pricing_meta=pricing_meta,
    )


def _can_afford(user_id, total):
    """Kiểm tra số dư thực tế trong DB có đủ để mua không."""
    return db.session.execute(
        db.text("SELECT 1 FROM users WHERE id = :uid AND balance >= :total"),
        {'uid': user_id, 'total': total}
    ).scalar() is not None


def _vip_tool_label(vip_tool_key):
    """Tên tool hiển thị cho sản phẩm VIP ('__all__' = tất cả tools)."""
    from routes.tools import TOOL_CATALOG_BY_KEY
    if vip_tool_key == VIP_TOOL_ALL_KEY:
        return 'tất cả tools'
    return (TOOL_CATALOG_BY_KEY.get(vip_tool_key) or {}).get('title') or vip_tool_key


def _buy_vip_tool_product(product, quantity, total, unit_price,
                          total_before_discount, discount_amount,
                          discount_code_str, discount_obj,
                          admin_infinite_balance):
    """Mua VIP tool: trừ tiền, tạo đơn và cấp/gia hạn quyền VIP ngay.

    quantity = số đơn vị thời hạn (mặc định 1 đơn vị = 7 ngày), không phải số
    tài khoản. Toàn bộ nằm trong 1 transaction để tiền và quyền VIP đi cùng nhau.
    """
    days_total = product.vip_days_per_unit * quantity

    order = Order(
        user_id=current_user.id,
        total_amount=total,
        total_before_discount=total_before_discount if discount_amount > 0 else None,
        discount_code=discount_code_str,
        discount_amount=discount_amount,
        status='pending',
    )
    db.session.add(order)
    db.session.flush()

    order_item = OrderItem(
        order_id=order.id,
        product_id=product.id,
        product_name=product.name,
        quantity=quantity,
        price_at_purchase=unit_price,
        cost_price=product.cost_price or 0,
        cost_snapshot=True,
    )
    db.session.add(order_item)

    if not admin_infinite_balance:
        result = db.session.execute(
            db.text("UPDATE users SET balance = balance - :total WHERE id = :uid AND balance >= :total"),
            {'uid': current_user.id, 'total': total}
        )
        if result.rowcount == 0:
            db.session.rollback()
            flash('Số dư không đủ cần nạp thêm', 'warning')
            return redirect(url_for('products.detail', product_id=product.id))

    # Kho giới hạn tổng (nếu admin bật) -> trừ nguyên tử; vô hạn thì luôn qua.
    if not product.consume_vip_stock(quantity):
        db.session.rollback()
        flash('Gói tool này đã hết số lượng mở bán.', 'warning')
        return redirect(url_for('products.detail', product_id=product.id))
    product.sync_stock()

    # Cấp/gia hạn quyền VIP (cộng dồn vào hạn còn lại nếu đang còn VIP)
    vip_rows = UserToolVip.grant_or_extend(
        current_user.id, product.vip_tool_key, days_total
    )

    if discount_obj and discount_amount > 0:
        discount_obj.used_count = (discount_obj.used_count or 0) + 1
        db.session.add(DiscountUsage(
            discount_id=discount_obj.id,
            user_id=current_user.id,
            order_id=order.id,
            code=discount_obj.code,
            discount_amount=discount_amount,
            order_total_before=total_before_discount,
            order_total_after=total,
        ))

    try:
        db.session.commit()
    except Exception as e:
        db.session.rollback()
        write_audit_log(
            action='order.purchase',
            action_label='Mua VIP tool thất bại',
            target_type='product',
            target_id=product.id,
            target_label=product.name,
            status='failed',
            message=str(e)[:200],
            metadata={'quantity': quantity, 'total': total, 'vip_tool_key': product.vip_tool_key},
        )
        flash('Đã xảy ra lỗi khi đặt hàng. Vui lòng thử lại.', 'danger')
        return redirect(url_for('products.detail', product_id=product.id))

    expires_list = [row.expires_at for row in vip_rows if row.expires_at]
    expires_at = min(expires_list) if expires_list else None
    expires_text = f' Hạn dùng đến {format_vn_datetime(expires_at, with_seconds=False)}.' if expires_at else ''
    flash(
        f'Đã kích hoạt VIP {_vip_tool_label(product.vip_tool_key)} '
        f'thêm {days_total} ngày.{expires_text}',
        'success'
    )

    write_audit_log(
        action='order.purchase',
        action_label='Mua VIP tool',
        target_type='order',
        target_id=order.id,
        target_label=order.order_code,
        status='success',
        metadata={
            'order_id': order.id,
            'order_code': order.order_code,
            'product_id': product.id,
            'product_name': product.name,
            'vip_tool_key': product.vip_tool_key,
            'quantity': quantity,
            'days_granted': days_total,
            'total_amount': total,
            'expires_at': expires_at.isoformat() if expires_at else None,
        },
    )
    write_audit_log(
        action='wallet.purchase_deduct',
        action_label='Trừ tiền mua VIP tool',
        target_type='wallet',
        target_id=current_user.id,
        target_label=current_user.username,
        status='success',
        metadata={
            'order_id': order.id,
            'order_code': order.order_code,
            'amount': total,
            'balance_after': current_user.balance,
        },
    )
    return redirect(url_for('tools.index'))


def _buy_contact_admin_product(product, quantity, total, unit_price,
                               total_before_discount, discount_amount,
                               discount_code_str, discount_obj,
                               admin_infinite_balance):
    """Sản phẩm "Liên hệ admin nhận đơn hàng": trừ ví + tạo đơn chờ giao (dùng trạng thái đặt trước
    'waiting'); khách liên hệ Telegram admin, admin bấm Hoàn thành (hoặc nhập tài khoản để tự giao)."""
    order = Order(
        user_id=current_user.id,
        total_amount=total,
        total_before_discount=total_before_discount if discount_amount > 0 else None,
        discount_code=discount_code_str,
        discount_amount=discount_amount,
        status='pending',
        is_preorder=True,
        preorder_status='waiting',
    )
    db.session.add(order)
    db.session.flush()
    db.session.add(OrderItem(
        order_id=order.id, product_id=product.id, product_name=product.name, quantity=quantity,
        price_at_purchase=unit_price, cost_price=0, cost_snapshot=False,
    ))

    if not admin_infinite_balance:
        result = db.session.execute(
            db.text("UPDATE users SET balance = balance - :total WHERE id = :uid AND balance >= :total"),
            {'uid': current_user.id, 'total': total}
        )
        if result.rowcount == 0:
            db.session.rollback()
            flash('Số dư không đủ cần nạp thêm', 'warning')
            return redirect(url_for('products.detail', product_id=product.id))

    if discount_obj and discount_amount > 0:
        discount_obj.used_count = (discount_obj.used_count or 0) + 1
        db.session.add(DiscountUsage(
            discount_id=discount_obj.id, user_id=current_user.id, order_id=order.id, code=discount_obj.code,
            discount_amount=discount_amount, order_total_before=total_before_discount, order_total_after=total,
        ))

    try:
        db.session.commit()
    except Exception as e:
        db.session.rollback()
        write_audit_log(
            action='order.purchase', action_label='Mua sản phẩm liên hệ admin thất bại', target_type='product',
            target_id=product.id, target_label=product.name, status='failed', message=str(e)[:200],
            metadata={'quantity': quantity, 'total': total},
        )
        flash('Đã xảy ra lỗi khi đặt hàng. Vui lòng thử lại.', 'danger')
        return redirect(url_for('products.detail', product_id=product.id))

    flash(f'Đặt hàng thành công! Mã đơn: {order.order_code}. Liên hệ admin qua Telegram để nhận hàng.', 'success')
    write_audit_log(
        action='order.purchase', action_label='Mua sản phẩm liên hệ admin', target_type='order',
        target_id=order.id, target_label=order.order_code, status='success',
        metadata={'order_id': order.id, 'order_code': order.order_code, 'product_id': product.id,
                  'product_name': product.name, 'quantity': quantity, 'total_amount': total},
    )
    return redirect(url_for('orders.order_detail', order_id=order.id))


@products_bp.route('/<int:product_id>/buy', methods=['POST'])
@login_required
def buy(product_id):
    """Mua sản phẩm"""
    product = Product.catalog_query().filter_by(id=product_id).first_or_404()
    form = BuyProductForm()

    if form.validate_on_submit():
        quantity = form.quantity.data

        # Giá đơn vị: giá riêng user/product + ưu đãi active tốt nhất (mã giảm / mức SL) + mã nhập tay
        from routes.discounts import calculate_product_order_pricing
        code_input = request.form.get('discount_code', '').strip()
        pricing = calculate_product_order_pricing(
            product, user_id=current_user.id, quantity=quantity, manual_code=code_input or None
        )
        if code_input and not pricing['manual_valid']:
            flash(pricing['manual_message'], 'warning')
            return redirect(url_for('products.detail', product_id=product_id))

        total = pricing['total_after_discount']
        total_before_discount = pricing['total_before_discount']
        discount_amount = pricing['discount_amount']
        discount_code_str = pricing['discount_code_label']
        discount_obj = pricing['discount_code_obj']
        unit_price = pricing['unit_price_after_discount']
        admin_infinite_balance = current_user.is_admin()
        if not admin_infinite_balance and not _can_afford(current_user.id, total):
            flash('Số dư không đủ cần nạp thêm', 'warning')
            return redirect(url_for('products.detail', product_id=product_id))

        # Sản phẩm VIP tool là hàng số: không có kho AccountItem nên rẽ nhánh
        # trước mọi logic kho / đặt trước bên dưới.
        if product.is_vip_tool_product:
            return _buy_vip_tool_product(
                product, quantity, total, unit_price,
                total_before_discount, discount_amount, discount_code_str, discount_obj,
                admin_infinite_balance,
            )

        if product.contact_admin:
            return _buy_contact_admin_product(
                product, quantity, total, unit_price,
                total_before_discount, discount_amount, discount_code_str, discount_obj,
                admin_infinite_balance,
            )

        # Atomic check: trừ tiền ngay với điều kiện balance >= total để tránh
        # race condition khi 2 request đồng thời cùng pass check ở trên.
        _balance_deducted = False

        # Ưu tiên đơn đặt trước: kho phải để dành đủ cho các đơn đặt trước đang
        # chờ (FIFO). Khách mua mới chỉ được lấy phần dư ngoài số đã đặt trước.
        reserved = preorder_reserved_qty(product) if not product.private_user_stock_enabled else 0
        if reserved > 0 and not admin_infinite_balance:
            sellable_now = max(0, product.available_stock_for_user(current_user.id) - reserved)
            if quantity > sellable_now:
                flash(
                    'Hàng về đang được ưu tiên giao cho các đơn đặt trước. '
                    'Vui lòng thử lại sau hoặc đặt trước để giữ chỗ.',
                    'warning'
                )
                return redirect(url_for('products.detail', product_id=product_id))

        sale_result = get_accounts_for_sale(product, quantity, user_id=current_user.id)
        if not sale_result['success']:
            persist_live_check_inventory(product)
            flash(sale_result['message'], 'danger')
            return redirect(url_for('products.detail', product_id=product_id))

        available_accounts = sale_result['accounts']
        delivered_n = len(available_accounts)
        if delivered_n != quantity and delivered_n > 0:
            quantity = delivered_n
            pricing = calculate_product_order_pricing(
                product, user_id=current_user.id, quantity=quantity, manual_code=code_input or None
            )
            if code_input and not pricing['manual_valid']:
                pricing = calculate_product_order_pricing(
                    product, user_id=current_user.id, quantity=quantity
                )
            total = pricing['total_after_discount']
            total_before_discount = pricing['total_before_discount']
            discount_amount = pricing['discount_amount']
            discount_code_str = pricing['discount_code_label']
            discount_obj = pricing['discount_code_obj']
            unit_price = pricing['unit_price_after_discount']

        # Tạo đơn hàng
        order = Order(
            user_id=current_user.id,
            total_amount=total,
            total_before_discount=total_before_discount if discount_amount > 0 else None,
            discount_code=discount_code_str,
            discount_amount=discount_amount,
            status='pending'
        )
        db.session.add(order)
        db.session.flush()  # Lấy ID của order

        delivered_cost_total = sum((acc.cost_price if acc.cost_price is not None else product.cost_price or 0) for acc in available_accounts)
        delivered_unit_cost = delivered_cost_total / quantity if quantity else 0

        # Tạo chi tiết đơn hàng - snapshot chi phí theo đúng tài khoản được giao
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
        if not product.private_user_stock_enabled:
            try:
                claim_accounts_for_order_item(available_accounts, order_item.id)
            except AccountsAlreadySold:
                db.session.rollback()
                flash('Kho vừa thay đổi do có đơn mua cùng lúc. Vui lòng thử lại.', 'warning')
                return redirect(url_for('products.detail', product_id=product_id))
        for acc in available_accounts:
            if product.private_user_stock_enabled:
                db.session.add(PrivateAccountDelivery(
                    user_id=current_user.id,
                    order_item_id=order_item.id,
                    product_id=product.id,
                    account_item_id=acc.id,
                    account_data=format_sold_account_data(product, acc.account_data),
                ))

        # Đơn hàng đã giao tài khoản cho khách -> mặc định là thành công
        order.status = 'pending'

        # Cập nhật stock và số dư
        product.sync_stock()
        if not admin_infinite_balance:
            # Atomic deduct: đọc balance trực tiếp từ DB (không qua ORM cache).
            # balance >= :total đảm bảo an toàn race condition, không bị ảnh hưởng
            # bởi bonus nạp hoặc admin điều chỉnh (vì deposited-subquery không tính bonus).
            result = db.session.execute(
                db.text("UPDATE users SET balance = balance - :total WHERE id = :uid AND balance >= :total"),
                {'uid': current_user.id, 'total': total}
            )
            if result.rowcount == 0:
                db.session.rollback()
                flash('Số dư không đủ cần nạp thêm', 'warning')
                return redirect(url_for('products.detail', product_id=product_id))

        # Ghi nhận sử dụng mã giảm giá
        if discount_obj and discount_amount > 0:
            discount_obj.used_count = (discount_obj.used_count or 0) + 1
            usage = DiscountUsage(
                discount_id=discount_obj.id,
                user_id=current_user.id,
                order_id=order.id,
                code=discount_obj.code,
                discount_amount=discount_amount,
                order_total_before=total_before_discount,
                order_total_after=total,
            )
            db.session.add(usage)

        try:
            db.session.commit()
            flash(f'Đặt hàng thành công! Mã đơn: {order.order_code}', 'success')
            # Log purchase - KHÔNG log full account
            write_audit_log(
                action='order.purchase',
                action_label='Mua hàng',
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
                    'unit_price': product.price,
                    'total_amount': total,
                    'cost_price': product.cost_price or 0,
                    'accounts_delivered': len(available_accounts),
                    'balance_after': current_user.balance,
                },
            )
            # Log trừ tiền ví
            write_audit_log(
                action='wallet.purchase_deduct',
                action_label='Trừ tiền mua hàng',
                target_type='wallet',
                target_id=current_user.id,
                target_label=current_user.username,
                status='success',
                metadata={
                    'order_id': order.id,
                    'order_code': order.order_code,
                    'amount': total,
                    'balance_after': current_user.balance,
                },
            )
            return redirect(url_for('orders.my_orders'))
        except Exception as e:
            db.session.rollback()
            write_audit_log(
                action='order.purchase',
                action_label='Mua hàng thất bại',
                target_type='product',
                target_id=product.id,
                target_label=product.name,
                status='failed',
                message=str(e)[:200],
                metadata={'quantity': quantity, 'total': total},
            )
            flash('Đã xảy ra lỗi khi đặt hàng. Vui lòng thử lại.', 'danger')

    # Nếu form không hợp lệ
    for field, errors in form.errors.items():
        for error in errors:
            flash(f'{getattr(form, field).label.text}: {error}', 'danger')

    return redirect(url_for('products.detail', product_id=product_id))


@products_bp.route('/<int:product_id>/preorder', methods=['POST'])
@login_required
def preorder(product_id):
    """Đặt trước sản phẩm (thường dùng khi hết hàng): trừ tiền ngay, tạo đơn
    is_preorder=waiting, hệ thống tự giao dần khi admin nhập hàng về."""
    product = Product.catalog_query().filter_by(id=product_id, is_deleted=False).first_or_404()
    config = get_preorder_config()

    # VIP tool là hàng số luôn có sẵn: đặt trước không có nghĩa và cơ chế giao
    # dần (fulfill_preorders_for_product) không biết cấp quyền VIP -> chặn hẳn.
    if product.is_vip_tool_product:
        flash('Sản phẩm VIP tool được kích hoạt ngay, không cần đặt trước.', 'warning')
        return redirect(url_for('products.detail', product_id=product_id))

    if not config['enabled']:
        flash('Tính năng đặt trước đang tạm tắt.', 'warning')
        return redirect(url_for('products.detail', product_id=product_id))

    quantity = parse_order_quantity(request.form.get('quantity'))
    if quantity is None:
        flash('Số lượng không hợp lệ.', 'warning')
        return redirect(url_for('products.detail', product_id=product_id))

    if quantity < config['min_qty'] or quantity > config['max_qty']:
        flash(
            f'Số lượng đặt trước phải từ {config["min_qty"]} đến {config["max_qty"]}.',
            'warning'
        )
        return redirect(url_for('products.detail', product_id=product_id))

    from routes.discounts import calculate_product_order_pricing
    pricing = calculate_product_order_pricing(product, user_id=current_user.id, quantity=quantity)
    total = pricing['total_after_discount']
    discount_obj = pricing['discount_code_obj']
    discount_code_label = pricing['discount_code_label']
    discount_amount = pricing['discount_amount']
    total_before_discount = pricing['total_before_discount']
    unit_price = pricing['unit_price_after_discount']

    admin_infinite_balance = current_user.is_admin()

    # Giới hạn số đơn đặt trước đang hoạt động (chưa giao xong) trên mỗi user.
    # Admin không bị giới hạn. Đơn đã fulfilled/refunded không tính.
    if not admin_infinite_balance:
        max_per_user = config.get('max_per_user', 1)
        active_preorders = Order.query.filter(
            Order.user_id == current_user.id,
            Order.is_preorder.is_(True),
            Order.preorder_status == 'waiting',
        ).count()
        if active_preorders >= max_per_user:
            flash(
                f'Bạn chỉ được đặt trước tối đa {max_per_user} đơn cùng lúc. '
                'Vui lòng chờ đơn hiện tại được giao xong.',
                'warning'
            )
            return redirect(url_for('products.detail', product_id=product_id))

    # Giới hạn TỔNG đơn đặt trước đang chờ toàn hệ thống - 2 chế độ độc lập,
    # bật 1 / 2 / cả hai. Admin không bị chặn. Đạt ngưỡng -> ngừng nhận đặt trước.
    if not admin_infinite_balance and (
        config.get('limit_orders_enabled') or config.get('limit_accounts_enabled')
    ):
        waiting = count_waiting_preorders()
        if config.get('limit_orders_enabled') and waiting['orders'] >= config['max_waiting_orders']:
            flash(
                'Hệ thống đang tạm ngừng nhận đặt trước do đã đạt số đơn tối đa. '
                'Vui lòng quay lại sau.',
                'warning'
            )
            return redirect(url_for('products.detail', product_id=product_id))
        if config.get('limit_accounts_enabled') and (waiting['accounts'] + quantity) > config['max_waiting_accounts']:
            flash(
                'Hệ thống đang tạm ngừng nhận đặt trước do đã đạt số lượng tối đa. '
                'Vui lòng giảm số lượng hoặc quay lại sau.',
                'warning'
            )
            return redirect(url_for('products.detail', product_id=product_id))

    if not admin_infinite_balance and not _can_afford(current_user.id, total):
        flash('Số dư không đủ cần nạp thêm', 'warning')
        return redirect(url_for('products.detail', product_id=product_id))

    # Tạo đơn đặt trước - trừ tiền ngay
    order = Order(
        user_id=current_user.id,
        total_amount=total,
        total_before_discount=total_before_discount if discount_amount > 0 else None,
        discount_code=discount_code_label if discount_amount > 0 else None,
        discount_amount=discount_amount,
        status='pending',
        is_preorder=True,
        preorder_status='waiting',
    )
    db.session.add(order)
    db.session.flush()

    order_item = OrderItem(
        order_id=order.id,
        product_id=product.id,
        product_name=product.name,
        quantity=quantity,
        price_at_purchase=unit_price,
        cost_price=0,
        cost_snapshot=False,
    )
    db.session.add(order_item)
    db.session.flush()

    if discount_obj and discount_amount > 0:
        discount_obj.used_count = (discount_obj.used_count or 0) + 1
        db.session.add(DiscountUsage(
            discount_id=discount_obj.id,
            user_id=current_user.id,
            order_id=order.id,
            code=discount_obj.code,
            discount_amount=discount_amount,
            order_total_before=total_before_discount,
            order_total_after=total,
        ))

    if not admin_infinite_balance:
        # Atomic deduct: đọc balance trực tiếp từ DB (không qua ORM cache).
        result = db.session.execute(
            db.text("UPDATE users SET balance = balance - :total WHERE id = :uid AND balance >= :total"),
            {'uid': current_user.id, 'total': total}
        )
        if result.rowcount == 0:
            db.session.rollback()
            flash('Số dư không đủ cần nạp thêm', 'warning')
            return redirect(url_for('products.detail', product_id=product_id))

    try:
        # Nếu vô tình còn hàng, giao luôn phần có thể (không commit riêng).
        fulfill_preorders_for_product(product, commit=False)
        db.session.commit()
        delivered = order.preorder_delivered_qty
        if delivered >= quantity:
            flash(f'Đặt trước thành công và đã giao đủ! Mã đơn: {order.order_code}', 'success')
        elif delivered > 0:
            flash(
                f'Đặt trước thành công! Đã giao {delivered}/{quantity}, phần còn lại sẽ giao khi có hàng. Mã đơn: {order.order_code}',
                'success'
            )
        else:
            flash(
                f'Đặt trước thành công! Đơn sẽ được giao tự động khi có hàng. Mã đơn: {order.order_code}',
                'success'
            )
        write_audit_log(
            action='order.preorder_create',
            action_label='Đặt trước',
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
                'total_amount': total,
                'delivered_now': delivered,
            },
        )
    except Exception as e:
        db.session.rollback()
        write_audit_log(
            action='order.preorder_create',
            action_label='Đặt trước thất bại',
            target_type='product',
            target_id=product.id,
            target_label=product.name,
            status='failed',
            message=str(e)[:200],
            metadata={'quantity': quantity, 'total': total},
        )
        flash('Đã xảy ra lỗi khi đặt trước. Vui lòng thử lại.', 'danger')

    return redirect(url_for('orders.my_orders'))
