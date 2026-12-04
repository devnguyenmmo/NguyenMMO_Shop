# ============================================================
# ROUTE: ĐƠN HÀNG (ORDERS)
# ============================================================
# Chứa các route: lịch sử mua hàng của user
# ============================================================

from flask import Blueprint, render_template, redirect, url_for, flash, request
from flask_login import login_required, current_user
from models import db, Order
from utils.audit import write_audit_log

orders_bp = Blueprint('orders', __name__, url_prefix='/orders')


@orders_bp.route('/my-orders')
@login_required
def my_orders():
    """Lịch sử mua hàng của user hiện tại"""
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 25, type=int)

    # Giới hạn per_page trong khoảng 25-200
    if per_page not in [25, 50, 100, 200]:
        per_page = 25

    base_q = Order.query.filter_by(user_id=current_user.id)
    orders = base_q.order_by(
        Order.created_at.desc()
    ).paginate(page=page, per_page=per_page, error_out=False)

    order_stats = {
        'total': orders.total,
        'success': base_q.filter(Order.status.in_(['pending', 'delivered', 'completed', 'paid', 'success'])).count(),
        'processing': base_q.filter(Order.status.in_(['confirmed', 'shipped'])).count(),
        'spent': db.session.query(
            db.func.coalesce(db.func.sum(Order.total_amount), 0)
        ).filter(
            Order.user_id == current_user.id,
            Order.status != 'cancelled',
        ).scalar() or 0,
    }

    return render_template('orders/my_orders.html', orders=orders, per_page=per_page, order_stats=order_stats)


@orders_bp.route('/my-preorders')
@login_required
def my_preorders():
    """Lịch sử đơn đặt trước của user hiện tại, kèm tiến độ giao (đã fill)."""
    from sqlalchemy.orm import joinedload

    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 10, type=int)
    if per_page not in [10, 25, 50, 100]:
        per_page = 10

    preorders = Order.query.options(
        joinedload(Order.items)
    ).filter_by(
        user_id=current_user.id, is_preorder=True
    ).order_by(Order.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    rows = []
    total_qty_all = 0
    delivered_qty_all = 0
    waiting_count = 0
    for po in preorders.items:
        total_qty = po.preorder_total_qty
        delivered_qty = po.preorder_delivered_qty
        remaining_qty = po.preorder_remaining_qty
        total_qty_all += total_qty
        delivered_qty_all += delivered_qty
        status = po.preorder_status or 'waiting'
        if status == 'waiting' and remaining_qty > 0:
            waiting_count += 1
        rows.append({
            'order': po,
            'product_name': po.items[0].product_name if po.items else '—',
            'total_qty': total_qty,
            'delivered_qty': delivered_qty,
            'remaining_qty': remaining_qty,
            'status': status,
            'amount': int(po.total_amount or 0),
        })

    return render_template(
        'orders/my_preorders.html',
        preorders=preorders,
        rows=rows,
        per_page=per_page,
        total_qty_all=total_qty_all,
        delivered_qty_all=delivered_qty_all,
        waiting_count=waiting_count,
    )


@orders_bp.route('/<int:order_id>')
@login_required
def order_detail(order_id):
    """Chi tiết đơn hàng"""
    query = Order.query.filter_by(id=order_id)

    if not current_user.is_admin():
        query = query.filter_by(user_id=current_user.id)

    order = query.first_or_404()

    # Item nào là gói VIP tool -> kèm hạn VIP hiện tại của chủ đơn để hiển thị.
    vip_by_item = {}
    for item in order.items:
        product = item.product
        if not product or not product.is_vip_tool_product:
            continue
        from routes.products import _vip_tool_label
        from routes.tools import _get_user_vip_status
        status = _get_user_vip_status(order.user, product.vip_tool_key) if order.user else None
        vip_by_item[item.id] = {
            'label': _vip_tool_label(product.vip_tool_key),
            'days': product.vip_days_per_unit * (item.quantity or 1),
            'expires_at': status['expires_at'] if status else None,
        }

    write_audit_log(
        action='order.view',
        action_label='Xem chi tiết đơn hàng',
        target_type='order',
        target_id=order.id,
        target_label=order.order_code,
        status='info',
        metadata={'order_id': order.id, 'order_code': order.order_code, 'is_admin_view': current_user.is_admin()},
    )

    return render_template('orders/order_detail.html', order=order, vip_by_item=vip_by_item)
