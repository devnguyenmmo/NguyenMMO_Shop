# ============================================================
# MÔ HÌNH CƠ SỞ DỮ LIỆU
# ============================================================
# File này chứa định nghĩa tất cả các bảng trong database
# Bao gồm: User, Product, Order, OrderItem
# ============================================================

import hashlib
import hmac
import json
import os
import secrets
import time
from datetime import datetime, timezone, timedelta
from flask import current_app, has_app_context
from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash
from sqlalchemy.ext.hybrid import hybrid_property
from sqlalchemy import event
from sqlalchemy.orm import Session, object_session


def _utc_now():
    """Trả về datetime UTC naive (tương thích SQLite). Dùng cho default/onupdate."""
    return datetime.utcnow()


db = SQLAlchemy()

# Sản phẩm VIP tool là hàng số: không có kho AccountItem nên dùng tồn kho ảo
# (52 = tối đa 1 năm nếu mỗi đơn vị là 1 tuần).
VIP_TOOL_VIRTUAL_STOCK = 52
VIP_TOOL_DEFAULT_DAYS = 7
VIP_TOOL_ALL_KEY = '__all__'
# Sản phẩm "Liên hệ admin nhận đơn hàng": tồn kho luôn hiện số này, mua xong admin giao tay.
CONTACT_ADMIN_STOCK = 999
ADMIN_CONTACT_URL = 'https://t.me/devnguyen_mmo'


class Category(db.Model):
    """Bảng danh mục sản phẩm"""
    __tablename__ = 'categories'

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), unique=True, nullable=False, index=True)
    icon = db.Column(db.String(255), nullable=True)  # URL icon/ảnh đại diện
    description = db.Column(db.Text, nullable=True)
    check_live_enabled = db.Column(db.Boolean, default=False, nullable=False)
    check_oauth2_enabled = db.Column(db.Boolean, default=False, nullable=False)
    check_oauth2_daily_enabled = db.Column(db.Boolean, default=False, nullable=False, server_default=db.false())
    check_oauth2_daily_next_at = db.Column(db.DateTime, nullable=True)
    private_user_enabled = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime, default=_utc_now)

    products = db.relationship('Product', backref='cat', lazy=True)
    email_check_runs = db.relationship('CategoryEmailCheckRun', backref='category', cascade='all, delete-orphan')

    @hybrid_property
    def is_visible(self):
        return Setting.get_value(f'category_visible:{self.id}', '1') != '0'

    @is_visible.setter
    def is_visible(self, value):
        Setting.set_value(f'category_visible:{self.id}', '1' if value else '0')

    @is_visible.expression
    def is_visible(cls):
        return ~db.exists().where(
            Setting.key == db.literal('category_visible:') + db.cast(cls.id, db.String),
            Setting.value == '0',
        )

    @classmethod
    def catalog_order(cls, include_hidden=True):
        """Thứ tự danh mục dùng chung cho admin, cửa hàng và API."""
        query = cls.query
        if not include_hidden:
            query = query.filter(cls.is_visible)
        rows = query.add_columns(cls.is_visible.label('visible')).order_by(cls.name, cls.id).all()
        try:
            order = json.loads(Setting.get_value('catalog_category_order', '[]'))
        except (TypeError, ValueError):
            order = []
        positions = {cat_id: index for index, cat_id in enumerate(order) if type(cat_id) is int} if isinstance(order, list) else {}
        categories = []
        for category, visible in rows:
            category.catalog_visible = bool(visible)
            categories.append(category)
        categories.sort(key=lambda category: positions.get(category.id, len(positions)))
        return categories

    def __repr__(self):
        return f'<Category {self.name}>'


class CategoryEmailCheckRun(db.Model):
    """One durable inventory-check claim per category and Vietnam calendar day."""
    __tablename__ = 'category_email_check_runs'
    __table_args__ = (db.UniqueConstraint('category_id', 'run_date', name='uq_category_email_check_day'),)

    id = db.Column(db.Integer, primary_key=True)
    category_id = db.Column(db.Integer, db.ForeignKey('categories.id'), nullable=False)
    run_date = db.Column(db.Date, nullable=False)
    status = db.Column(db.String(20), nullable=False, default='running')
    checked_count = db.Column(db.Integer, nullable=False, default=0)
    live_count = db.Column(db.Integer, nullable=False, default=0)
    die_count = db.Column(db.Integer, nullable=False, default=0)
    unknown_count = db.Column(db.Integer, nullable=False, default=0)
    skipped_count = db.Column(db.Integer, nullable=False, default=0)
    started_at = db.Column(db.DateTime, nullable=False, default=_utc_now)
    finished_at = db.Column(db.DateTime)


class User(UserMixin, db.Model):
    """Bảng người dùng - lưu thông tin tài khoản"""
    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default='user')  # 'user' hoặc 'admin'
    is_active = db.Column(db.Boolean, default=True)  # True = hoạt động, False = bị khóa
    session_version = db.Column(db.Integer, nullable=False, default=1, server_default='1')
    comment_token_concurrency_limit = db.Column(db.Integer, nullable=False, default=3)
    discount_percent = db.Column(db.Float, nullable=False, default=0)  # % giảm giá cố định cho user này (mua mọi sản phẩm)
    created_at = db.Column(db.DateTime, default=_utc_now)
    updated_at = db.Column(db.DateTime, default=_utc_now, onupdate=_utc_now)

    # Liên kết với đơn hàng
    balance = db.Column(db.Float, default=0)  # Số dư ví (VND)
    orders = db.relationship('Order', backref='user', lazy=True, cascade='all, delete-orphan')
    wallet_transactions = db.relationship('WalletTransaction', backref='user', lazy=True, cascade='all, delete-orphan')
    api_keys = db.relationship('ApiKey', backref='user', lazy=True, cascade='all, delete-orphan')
    login_histories = db.relationship('LoginHistory', backref='user', lazy=True, cascade='all, delete-orphan')
    check_comment_histories = db.relationship('CheckCommentHistory', backref='user', lazy=True, cascade='all, delete-orphan')
    comment_console_runs = db.relationship('CommentConsoleRun', backref='user', lazy=True, cascade='all, delete-orphan')
    product_prices = db.relationship('UserProductPrice', backref='user', lazy=True, cascade='all, delete-orphan')
    tool_vips = db.relationship('UserToolVip', backref='user', lazy=True, cascade='all, delete-orphan')

    def set_password(self, password):
        """Mã hóa mật khẩu bằng hash (không lưu plain text)"""
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        """Kiểm tra mật khẩu"""
        return check_password_hash(self.password_hash, password)

    def is_admin(self):
        """Kiểm tra có phải admin không"""
        return self.role == 'admin'

    def get_id(self):
        """Encode user id and session_version for Flask-Login session validation."""
        ver = int(self.session_version) if self.session_version is not None else 1
        return f"{self.id}:{ver}"

    def rotate_session(self):
        """Increment session_version to invalidate all previously issued sessions."""
        current = int(self.session_version) if self.session_version is not None else 1
        self.session_version = current + 1

    def __repr__(self):
        return f'<User {self.username}>'


class Product(db.Model):
    """Bảng sản phẩm - lưu thông tin hàng hóa"""
    __tablename__ = 'products'

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(200), nullable=False, index=True)
    description = db.Column(db.Text, nullable=True)
    price = db.Column(db.Float, nullable=False)  # Đơn vị: VND
    original_price = db.Column(db.Float, nullable=True)
    sale_duration_hours = db.Column(db.Integer, nullable=True)
    sale_repeat = db.Column(db.Boolean, nullable=False, default=False, server_default=db.false())
    sale_started_at = db.Column(db.DateTime, nullable=True)
    cost_price = db.Column(db.Float, nullable=False, default=0)  # Chi phí / giá vốn: VND
    stock = db.Column(db.Integer, nullable=False, default=0)  # Số lượng tồn kho
    image = db.Column(db.String(255), nullable=True)  # Đường dẫn ảnh
    category = db.Column(db.String(100), nullable=True, index=True)  # Legacy
    category_id = db.Column(db.Integer, db.ForeignKey('categories.id'), nullable=True)
    check_live_when_selling = db.Column(db.Boolean, default=False, nullable=False)
    # Sản phẩm VIP tool: hàng số, không có AccountItem. Mua xong cấp/gia hạn
    # UserToolVip. tool_key = key trong TOOL_CATALOG hoặc '__all__' (tất cả tools).
    vip_tool_key = db.Column(db.String(64), nullable=True, index=True)
    vip_duration_days = db.Column(db.Integer, nullable=True, default=7)
    # "Liên hệ admin nhận đơn hàng": tồn kho luôn 999, mua xong trừ ví + tạo đơn chờ admin giao tay.
    contact_admin = db.Column(db.Boolean, default=False, nullable=False, server_default=db.false())
    is_deleted = db.Column(db.Boolean, default=False, nullable=False, index=True)  # Soft delete
    deleted_at = db.Column(db.DateTime, nullable=True)  # Thời gian xóa
    created_at = db.Column(db.DateTime, default=_utc_now)
    updated_at = db.Column(db.DateTime, default=_utc_now, onupdate=_utc_now)

    # Liên kết với chi tiết đơn hàng
    order_items = db.relationship('OrderItem', backref='product', lazy=True)
    accounts = db.relationship('AccountItem', backref='product', lazy=True, cascade='all, delete-orphan')

    @property
    def sale_state(self):
        now = _utc_now()
        duration = (self.sale_duration_hours or 0) * 3600
        if not self.original_price or self.original_price <= self.price or not duration or not self.sale_started_at:
            return None
        elapsed = max(0, (now - self.sale_started_at).total_seconds())
        remaining = duration - (elapsed % duration if self.sale_repeat else elapsed)
        if remaining <= 0:
            return None
        return {
            'now': now.replace(tzinfo=timezone.utc).timestamp(),
            'ends_at': (now + timedelta(seconds=remaining)).replace(tzinfo=timezone.utc).timestamp(),
            'duration': duration,
            'remaining': remaining,
            'repeat': bool(self.sale_repeat),
        }

    @property
    def effective_price(self):
        if self.original_price and self.original_price > self.price and self.sale_started_at and self.sale_duration_hours and not self.sale_state:
            return self.original_price
        return self.price

    @classmethod
    def catalog_query(cls):
        """Ẩn toàn bộ sản phẩm thuộc danh mục đã tắt, giữ sản phẩm chưa phân loại."""
        return cls.query.filter(~cls.cat.has(~Category.is_visible))

    @property
    def private_user_stock_enabled(self):
        """Danh mục dùng kho độc lập cho từng user."""
        # Sản phẩm VIP không dùng kho AccountItem nên không bao giờ là kho riêng.
        if self.is_vip_tool_product:
            return False
        return bool(self.cat and self.cat.private_user_enabled)

    @property
    def category_check_live_enabled(self):
        """Danh mục đang bật check live chung cho toàn bộ sản phẩm."""
        if self.is_vip_tool_product:
            return False
        return bool(self.cat and self.cat.check_live_enabled)

    @property
    def category_check_oauth2_enabled(self):
        """Danh mục đang bật check OAuth2 Hotmail/Outlook chung cho toàn bộ sản phẩm."""
        if self.is_vip_tool_product:
            return False
        return bool(self.cat and self.cat.check_oauth2_enabled)

    @property
    def is_outlook_hotmail_inventory(self):
        if self.is_vip_tool_product:
            return False
        names = (self.category or '', self.cat.name if self.cat else '')
        return bool(self.category_check_oauth2_enabled or any(
            marker in name.lower() for name in names for marker in ('outlook', 'hotmail')))

    @property
    def effective_check_live_when_selling(self):
        """Bật check live/OAuth2 khi bán nếu danh mục hoặc sản phẩm đang bật."""
        if self.is_vip_tool_product:
            return False
        return bool(self.category_check_live_enabled or self.category_check_oauth2_enabled or self.check_live_when_selling)

    @property
    def is_vip_tool_product(self):
        """Sản phẩm bán quyền VIP tool (hàng số, không có kho tài khoản)."""
        return bool(self.vip_tool_key)

    @property
    def vip_days_per_unit(self):
        """Số ngày VIP mỗi đơn vị mua (mặc định 7 = 1 tuần)."""
        days = self.vip_duration_days
        try:
            days = int(days)
        except (TypeError, ValueError):
            days = 0
        return days if days > 0 else VIP_TOOL_DEFAULT_DAYS

    def is_in_stock(self, user_id=None):
        """Kiểm tra còn hàng, có xét kho riêng của user nếu được bật."""
        return self.available_stock_for_user(user_id) > 0

    def available_accounts_query(self, user_id=None):
        """Query account user còn có thể mua.

        Với kho riêng, một account đã giao cho user hiện tại sẽ bị loại nhưng
        vẫn còn khả dụng cho user khác. Các đơn hàng tạo trước khi có cơ chế
        kho riêng được đối chiếu qua account_items.order_item_id.
        """
        query = AccountItem.query.filter_by(
            product_id=self.id,
            is_deleted=False,
        )

        if self.private_user_stock_enabled:
            if user_id is not None:
                private_delivered_query = PrivateAccountDelivery.query.with_entities(
                    PrivateAccountDelivery.account_item_id
                ).filter(
                    PrivateAccountDelivery.product_id == self.id,
                    PrivateAccountDelivery.user_id == int(user_id)
                )

                legacy_delivered_query = db.session.query(AccountItem.id).join(
                    OrderItem, AccountItem.order_item_id == OrderItem.id
                ).join(
                    Order, OrderItem.order_id == Order.id
                ).filter(
                    AccountItem.product_id == self.id,
                    Order.user_id == int(user_id),
                )

                query = query.filter(
                    ~AccountItem.id.in_(private_delivered_query),
                    ~AccountItem.id.in_(legacy_delivered_query),
                )
        else:
            delivered_query = PrivateAccountDelivery.query.with_entities(
                PrivateAccountDelivery.account_item_id
            ).filter(PrivateAccountDelivery.product_id == self.id)
            query = query.filter(~AccountItem.id.in_(delivered_query))

            # Kho thường tiếp tục dùng trạng thái bán toàn hệ thống.
            query = query.filter(AccountItem.is_sold.is_(False))

        return query

    def available_stock_for_user(self, user_id=None):
        """Số account user còn có thể mua.

        Sản phẩm VIP tool là hàng số: mặc định vô hạn (trả số lượng ảo để các
        nơi kiểm tra "còn hàng" hoạt động bình thường); nếu admin đặt giới hạn
        tổng số lượng thì trả số còn lại.
        """
        if self.is_vip_tool_product:
            remaining = self.vip_stock_remaining
            return VIP_TOOL_VIRTUAL_STOCK if remaining is None else remaining
        if self.contact_admin:
            return CONTACT_ADMIN_STOCK
        return self.available_accounts_query(user_id).count()

    # ----- Kho của sản phẩm tool (VIP): Vô hạn hoặc giới hạn tổng số lượng -----
    # Lưu trong bảng settings (key vip_stock_limit:<product_id>) để không phải
    # đổi schema DB: không có key / rỗng = vô hạn, số nguyên = số đơn vị còn lại.

    @property
    def vip_stock_setting_key(self):
        return f'vip_stock_limit:{self.id}'

    @property
    def vip_stock_remaining(self):
        """None = vô hạn; int >= 0 = số đơn vị còn có thể bán."""
        if not self.is_vip_tool_product or not self.id:
            return None
        raw = Setting.get_value(self.vip_stock_setting_key)
        if raw is None or str(raw).strip() == '':
            return None
        try:
            return max(0, int(str(raw).strip()))
        except ValueError:
            return None

    @property
    def vip_stock_unlimited(self):
        return self.vip_stock_remaining is None

    def set_vip_stock_limit(self, limit):
        """limit=None -> vô hạn; số nguyên >= 0 -> giới hạn tổng số lượng còn lại. Không commit."""
        Setting.set_value(self.vip_stock_setting_key, '' if limit is None else str(max(0, int(limit))))

    def consume_vip_stock(self, quantity):
        """Trừ kho giới hạn NGUYÊN TỬ khi bán; True nếu đủ (hoặc vô hạn). Không commit."""
        if self.vip_stock_unlimited:
            return True
        result = db.session.execute(
            db.text(
                "UPDATE settings SET value = CAST(CAST(value AS INTEGER) - :q AS TEXT) "
                "WHERE key = :k AND value <> '' AND CAST(value AS INTEGER) >= :q"
            ),
            {'q': int(quantity), 'k': self.vip_stock_setting_key},
        )
        # Làm mới object Setting đang cache trong session (UPDATE SQL không cập nhật identity map).
        cached = Setting.query.filter_by(key=self.vip_stock_setting_key).first()
        if cached is not None:
            db.session.refresh(cached)
        return result.rowcount == 1

    @property
    def available_stock(self):
        """Tồn kho tổng; không gắn với một user cụ thể."""
        return self.available_stock_for_user()

    def sync_stock(self):
        """Đồng bộ stock với số tài khoản chưa bán"""
        # VIP tool không có kho thật -> số ảo (vô hạn) hoặc số còn lại nếu admin đặt giới hạn.
        self.stock = self.available_stock_for_user() if self.is_vip_tool_product else self.available_stock

    def __repr__(self):
        return f'<Product {self.name}>'


class Order(db.Model):
    """Bảng đơn hàng - lưu thông tin mỗi lần mua hàng"""
    __tablename__ = 'orders'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    total_amount = db.Column(db.Float, nullable=False)  # Tổng tiền
    status = db.Column(db.String(50), nullable=False, default='pending')  # pending, confirmed, shipped, delivered, cancelled
    discount_code = db.Column(db.String(50), nullable=True)  # Mã giảm giá đã áp dụng
    discount_amount = db.Column(db.Float, nullable=True, default=0)  # Số tiền đã giảm
    total_before_discount = db.Column(db.Float, nullable=True)  # Tổng trước giảm
    is_preorder = db.Column(db.Boolean, nullable=False, default=False, index=True)  # Đơn đặt trước
    preorder_status = db.Column(db.String(20), nullable=True)  # waiting -> fulfilled / refunded
    created_at = db.Column(db.DateTime, default=_utc_now)
    updated_at = db.Column(db.DateTime, default=_utc_now, onupdate=_utc_now)

    # Liên kết với chi tiết đơn hàng
    items = db.relationship('OrderItem', backref='order', lazy=True, cascade='all, delete-orphan')

    @property
    def order_code(self):
        """Mã đơn hàng dạng đẹp: ORD-00001"""
        return f'ORD-{self.id:05d}'

    @property
    def order_cost(self):
        """Tổng chi phí của đơn hàng - CHỈ tính các item có snapshot chi phí"""
        total = 0
        has_snapshot = False
        for item in self.items:
            tc = item.total_cost()
            if tc is not None:
                total += tc
                has_snapshot = True
        return total if has_snapshot else None

    @property
    def order_profit(self):
        """Lợi nhuận của đơn hàng - CHỈ tính các item có snapshot chi phí"""
        tc = self.order_cost
        if tc is None:
            return None
        return self.total_amount - tc

    @property
    def preorder_total_qty(self):
        """Tổng số lượng đã đặt (dùng cho đơn đặt trước)."""
        return sum((item.quantity or 0) for item in self.items)

    @property
    def preorder_delivered_qty(self):
        """Số lượng đã giao thực tế trên toàn đơn."""
        return sum(item.delivered_qty for item in self.items)

    @property
    def preorder_remaining_qty(self):
        """Số lượng còn chờ giao trên toàn đơn."""
        return sum(item.remaining_qty for item in self.items)

    def __repr__(self):
        return f'<Order {self.order_code}>'


class OrderItem(db.Model):
    """Bảng chi tiết đơn hàng - lưu từng sản phẩm trong một đơn hàng"""
    __tablename__ = 'order_items'

    id = db.Column(db.Integer, primary_key=True)
    order_id = db.Column(db.Integer, db.ForeignKey('orders.id'), nullable=False)
    product_id = db.Column(db.Integer, db.ForeignKey('products.id'), nullable=True)
    product_name = db.Column(db.String(200), nullable=False)  # Lưu tên tại thời điểm mua
    quantity = db.Column(db.Integer, nullable=False)
    price_at_purchase = db.Column(db.Float, nullable=False)  # Giá bán tại thời điểm mua
    cost_price = db.Column(db.Float, nullable=False, default=0)  # Chi phí tại thời điểm mua
    cost_snapshot = db.Column(db.Boolean, nullable=False, default=False)  # True nếu đã chốt snapshot chi phí lúc bán
    created_at = db.Column(db.DateTime, default=_utc_now)

    # Liên kết với tài khoản đã giao
    accounts = db.relationship('AccountItem', backref='order_item', lazy=True)
    private_account_deliveries = db.relationship(
        'PrivateAccountDelivery',
        backref='order_item',
        lazy=True,
        cascade='all, delete-orphan',
    )

    @property
    def delivered_accounts(self):
        """Danh sách account đã giao cho đơn, hỗ trợ cả kho thường và kho riêng."""
        delivered = []
        seen_account_ids = set()
        for account in list(self.accounts) + list(self.private_account_deliveries):
            account_id = getattr(account, 'account_item_id', None) or getattr(account, 'id', None)
            if account_id is not None and account_id in seen_account_ids:
                continue
            if account_id is not None:
                seen_account_ids.add(account_id)
            delivered.append(account)
        return delivered

    @property
    def delivered_account_lines(self):
        from utils.account_data import without_oauth_timestamp
        return [without_oauth_timestamp(account.account_data) for account in self.delivered_accounts]

    @property
    def delivered_qty(self):
        """Số tài khoản đã thực giao cho item này (dùng cho đơn đặt trước giao dần)."""
        return len(self.delivered_accounts)

    @property
    def remaining_qty(self):
        """Số lượng còn phải giao = số đặt - số đã giao (không âm)."""
        return max(0, (self.quantity or 0) - self.delivered_qty)

    @property
    def unit_cost(self):
        """Chi phí đơn vị - dùng snapshot nếu có, fallback product hiện tại cho đơn cũ"""
        if self.cost_snapshot:
            return self.cost_price
        if self.product_id and self.product:
            return self.product.cost_price
        return None

    def subtotal(self):
        """Thành tiền (doanh thu) của sản phẩm này"""
        return self.quantity * self.price_at_purchase

    def total_cost(self):
        """Tổng chi phí = chi phí đơn vị x số lượng. Trả về None nếu chưa có snapshot."""
        uc = self.unit_cost
        if uc is None:
            return None
        return self.quantity * uc

    def profit(self):
        """Lợi nhuận = doanh thu - chi phí. Trả về None nếu chưa có snapshot."""
        tc = self.total_cost()
        if tc is None:
            return None
        return self.subtotal() - tc

    def __repr__(self):
        return f'<OrderItem {self.product_name} x {self.quantity}>'


class Setting(db.Model):
    """Bảng cấu hình hệ thống dạng key-value"""
    __tablename__ = 'settings'

    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(100), unique=True, nullable=False, index=True)
    value = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=_utc_now)
    updated_at = db.Column(db.DateTime, default=_utc_now, onupdate=_utc_now)

    # Cache toàn bộ bảng settings trong bộ nhớ (TTL ngắn): một trang admin từng đọc settings
    # ~20 lần = 20 vòng truy vấn tới DB. Xóa ngay khi có ghi/rollback trong tiến trình này;
    # TTL là lớp an toàn khi tiến trình khác (vd. app local cùng DB) đổi cấu hình.
    _cache = {'exp': 0.0, 'data': None}
    _CACHE_TTL = 5.0
    _NO_CACHE_PREFIXES = ('vip_stock_limit:',)  # bị UPDATE SQL trực tiếp (trừ kho nguyên tử)

    @classmethod
    def _all_values(cls):
        cache = cls._cache
        data = cache['data']
        if data is not None and cache['exp'] > time.monotonic():
            return data
        data = {key: value for key, value in db.session.query(cls.key, cls.value).all()}
        cache['data'], cache['exp'] = data, time.monotonic() + cls._CACHE_TTL
        return data

    @classmethod
    def clear_cache(cls):
        cls._cache['data'] = None

    @classmethod
    def get_value(cls, key, default=None):
        if key.startswith(cls._NO_CACHE_PREFIXES):
            setting = cls.query.filter_by(key=key).first()
            value = setting.value if setting else None
        else:
            value = cls._all_values().get(key)
        return value if value is not None else default

    @classmethod
    def get_int_value(cls, key, default=0):
        raw_value = cls.get_value(key, default)
        try:
            return max(0, int(raw_value))
        except (TypeError, ValueError):
            return default

    @classmethod
    def set_value(cls, key, value):
        setting = cls.query.filter_by(key=key).first()
        if setting is None:
            setting = cls(key=key)
            db.session.add(setting)
        setting.value = value
        return setting

    def __repr__(self):
        return f'<Setting {self.key}>'


def _setting_changed(mapper, connection, target):
    Setting.clear_cache()
    session = object_session(target)
    if session is not None:
        session.info['settings_dirty'] = True


for _evt in ('after_insert', 'after_update', 'after_delete'):
    event.listen(Setting, _evt, _setting_changed)


@event.listens_for(Session, 'after_commit')
def _settings_after_commit(session):
    if session.info.pop('settings_dirty', False):
        Setting.clear_cache()  # tiến trình/luồng khác có thể đã cache giá trị cũ trước khi commit


@event.listens_for(Session, 'after_rollback')
def _settings_after_rollback(session):
    session.info.pop('settings_dirty', None)
    Setting.clear_cache()


class CheckCommentHistory(db.Model):
    """Lịch sử kiểm tra comment Facebook trong tool Check CMT"""
    __tablename__ = 'check_comment_histories'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    session_id = db.Column(db.String(50), nullable=True, index=True)
    url = db.Column(db.Text, nullable=False)
    result_text = db.Column(db.Text, nullable=True)
    status = db.Column(db.String(20), nullable=True, index=True)
    comment_time = db.Column(db.String(30), nullable=True)
    checked_at = db.Column(db.DateTime, default=_utc_now, nullable=False, index=True)

    def __repr__(self):
        return f'<CheckCommentHistory {self.session_id or self.id}>'


class CommentConsoleRun(db.Model):
    __tablename__ = 'comment_console_runs'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    session_id = db.Column(db.String(50), nullable=False, unique=True, index=True)
    status = db.Column(db.String(20), nullable=False, default='running', index=True)
    tokens_count = db.Column(db.Integer, nullable=False, default=0)
    post_ids_count = db.Column(db.Integer, nullable=False, default=0)
    token_concurrency = db.Column(db.Integer, nullable=False, default=3)
    use_proxy = db.Column(db.Boolean, nullable=False, default=True)
    use_image = db.Column(db.Boolean, nullable=False, default=False)
    image_path = db.Column(db.Text, nullable=True)
    fixed_text = db.Column(db.Text, nullable=True)
    random_text = db.Column(db.Text, nullable=True)
    proxy_keys_count = db.Column(db.Integer, nullable=False, default=0)
    count_min = db.Column(db.Integer, nullable=False, default=0)
    count_max = db.Column(db.Integer, nullable=False, default=0)
    delay_min = db.Column(db.Integer, nullable=False, default=0)
    delay_max = db.Column(db.Integer, nullable=False, default=0)
    post_use_min = db.Column(db.Integer, nullable=False, default=0)
    post_use_max = db.Column(db.Integer, nullable=False, default=0)
    success_count = db.Column(db.Integer, nullable=False, default=0)
    failed_count = db.Column(db.Integer, nullable=False, default=0)
    total_count = db.Column(db.Integer, nullable=False, default=0)
    started_at = db.Column(db.DateTime, default=_utc_now, nullable=False, index=True)
    updated_at = db.Column(db.DateTime, default=_utc_now, onupdate=_utc_now, nullable=False)
    finished_at = db.Column(db.DateTime, nullable=True)

    items = db.relationship('CommentConsoleRunItem', backref='run', lazy=True, cascade='all, delete-orphan')

    def __repr__(self):
        return f'<CommentConsoleRun {self.session_id}>'


class CommentConsoleRunItem(db.Model):
    __tablename__ = 'comment_console_run_items'

    id = db.Column(db.Integer, primary_key=True)
    run_id = db.Column(db.Integer, db.ForeignKey('comment_console_runs.id'), nullable=False, index=True)
    uid = db.Column(db.String(100), nullable=True, index=True)
    url = db.Column(db.Text, nullable=True)
    text = db.Column(db.Text, nullable=True)
    token_comment = db.Column(db.Text, nullable=True)
    status = db.Column(db.String(50), nullable=True, index=True)
    created_at = db.Column(db.DateTime, default=_utc_now, nullable=False, index=True)

    def __repr__(self):
        return f'<CommentConsoleRunItem {self.id}>'


class GetCookieTokenRun(db.Model):
    __tablename__ = 'get_cookie_token_runs'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    mode = db.Column(db.String(20), nullable=False, default='single', index=True)
    total_count = db.Column(db.Integer, nullable=False, default=0)
    success_count = db.Column(db.Integer, nullable=False, default=0)
    failed_count = db.Column(db.Integer, nullable=False, default=0)
    status = db.Column(db.String(20), nullable=False, default='completed', index=True)
    created_at = db.Column(db.DateTime, default=_utc_now, nullable=False, index=True)

    items = db.relationship('GetCookieTokenRunItem', backref='run', lazy=True, cascade='all, delete-orphan')

    def __repr__(self):
        return f'<GetCookieTokenRun {self.id}>'


class GetCookieTokenRunItem(db.Model):
    __tablename__ = 'get_cookie_token_run_items'

    id = db.Column(db.Integer, primary_key=True)
    run_id = db.Column(db.Integer, db.ForeignKey('get_cookie_token_runs.id'), nullable=False, index=True)
    account_label = db.Column(db.String(255), nullable=True)
    status = db.Column(db.String(20), nullable=False, default='failed', index=True)
    message = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=_utc_now, nullable=False, index=True)

    def __repr__(self):
        return f'<GetCookieTokenRunItem {self.id}>'


class SiteNotification(db.Model):
    __tablename__ = 'site_notifications'

    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(255), nullable=False)
    body = db.Column(db.Text, nullable=False)
    link_url = db.Column(db.String(1000), nullable=True)
    link_label = db.Column(db.String(255), nullable=True)
    dismiss_label = db.Column(db.String(255), nullable=False, default='Không hiện lại trong 3 tiếng.')
    snooze_hours = db.Column(db.Integer, nullable=False, default=3)
    is_active = db.Column(db.Boolean, nullable=False, default=False, index=True)
    show_on_every_load = db.Column(db.Boolean, nullable=False, default=True)
    starts_at = db.Column(db.DateTime, nullable=True, index=True)
    ends_at = db.Column(db.DateTime, nullable=True, index=True)
    created_at = db.Column(db.DateTime, default=_utc_now, nullable=False)
    updated_at = db.Column(db.DateTime, default=_utc_now, onupdate=_utc_now, nullable=False)

    def __repr__(self):
        return f'<SiteNotification {self.id}>'


class WalletTransaction(db.Model):
    """Bảng giao dịch ví - lưu lịch sử nạp tiền"""
    __tablename__ = 'wallet_transactions'
    __table_args__ = (
        db.Index(
            'uq_wallet_tx_credited_ref',
            'transaction_ref',
            unique=True,
            sqlite_where=db.text('credited = 1 AND transaction_ref IS NOT NULL'),
            postgresql_where=db.text('credited IS TRUE AND transaction_ref IS NOT NULL'),
        ),
        db.Index('ix_wallet_user_created', 'user_id', 'created_at'),
        db.Index('ix_wallet_status_credited_created', 'status', 'credited', 'created_at'),
        db.Index('ix_wallet_description', 'description'),
    )

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    amount = db.Column(db.Float, nullable=False)  # Số tiền nạp (VND)
    description = db.Column(db.String(50), nullable=False)  # Nội dung chuyển khoản (random 10 ký tự)
    qr_url = db.Column(db.String(500), nullable=True)  # URL ảnh QR VietQR
    qr_data = db.Column(db.String(1000), nullable=True)  # Dữ liệu QR (base64 hoặc URL)
    status = db.Column(db.String(20), nullable=False, default='pending')  # pending, completed, cancelled, expired
    source = db.Column(db.String(20), nullable=True)  # auto, manual
    credited = db.Column(db.Boolean, nullable=False, default=False)
    transaction_ref = db.Column(db.String(100), nullable=True)  # Mã tham chiếu giao dịch
    expired_at = db.Column(db.DateTime, nullable=True)  # Thời gian hết hạn (5 phút)
    created_at = db.Column(db.DateTime, default=_utc_now)
    updated_at = db.Column(db.DateTime, default=_utc_now, onupdate=_utc_now)

    @property
    def transaction_code(self):
        """Mã giao dịch dạng đẹp: DEP-00001"""
        return f'DEP-{self.id:05d}'

    @property
    def is_expired(self):
        """Kiểm tra đã hết hạn chưa (dùng UTC chuẩn)"""
        if self.status not in ('pending', 'cho_xu_ly', 'Chờ xử lý'):
            return False
        if not self.expired_at:
            return False
        return _utc_now() >= self.expired_at

    @property
    def time_remaining(self):
        """Thời gian còn lại (giây) - dùng UTC chuẩn"""
        if not self.expired_at:
            return 0
        remaining = (self.expired_at - _utc_now()).total_seconds()
        return max(0, int(remaining))

    @classmethod
    def completed_total_for_user(cls, user_id):
        return db.session.query(db.func.sum(cls.amount)).filter(
            cls.user_id == user_id,
            cls.status == 'completed'
        ).scalar() or 0

    def __repr__(self):
        return f'<WalletTransaction {self.transaction_code}>'


class UserProductPrice(db.Model):
    """Giá riêng theo % cho từng cặp user-product. Ghi đè discount_percent chung."""
    __tablename__ = 'user_product_prices'
    __table_args__ = (db.UniqueConstraint('user_id', 'product_id', name='uq_user_product'),)

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    product_id = db.Column(db.Integer, db.ForeignKey('products.id'), nullable=False, index=True)
    discount_percent = db.Column(db.Float, nullable=False, default=0)  # % giảm, dương = giảm giá
    created_at = db.Column(db.DateTime, default=_utc_now)
    updated_at = db.Column(db.DateTime, default=_utc_now, onupdate=_utc_now)

    product = db.relationship('Product', backref='user_prices')

    @classmethod
    def get_price(cls, product, user_id):
        """Trả về giá thực tế sau % điều chỉnh riêng (ưu tiên) hoặc % chung của user."""
        row = cls.query.filter_by(user_id=user_id, product_id=product.id).first()
        if row is not None:
            pct = float(row.discount_percent or 0)
        else:
            user = db.session.get(User, user_id)
            pct = float(getattr(user, 'discount_percent', 0) or 0)
        price = product.effective_price
        if pct == 0:
            return price
        return round(price * (1 - pct / 100))

    def __repr__(self):
        return f'<UserProductPrice user={self.user_id} product={self.product_id} {self.discount_percent}%>'


class UserToolVip(db.Model):
    """Danh sách VIP theo từng tool — VIP được bỏ qua mọi điều kiện đơn hàng."""
    __tablename__ = 'user_tool_vips'
    __table_args__ = (db.UniqueConstraint('user_id', 'tool_key', name='uq_user_tool_vip'),)

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    tool_key = db.Column(db.String(64), nullable=False, index=True)
    expires_at = db.Column(db.DateTime, nullable=True, index=True)
    created_at = db.Column(db.DateTime, default=_utc_now)

    @property
    def is_active(self):
        """Còn hạn khi expires_at trống (vĩnh viễn) hoặc chưa tới hạn."""
        if not self.expires_at:
            return True
        return self.expires_at > _utc_now()

    @staticmethod
    def resolve_tool_keys(tool_key):
        """'__all__' -> toàn bộ key trong TOOL_CATALOG; còn lại -> [tool_key].

        Phải mở rộng vì routes/tools.py tra quyền theo đúng tool_key, không
        hiểu giá trị '__all__' nằm trong bảng.
        """
        if tool_key != VIP_TOOL_ALL_KEY:
            return [tool_key] if tool_key else []
        # Import cục bộ: routes/tools.py import models nên không thể import ở đầu file.
        from routes.tools import TOOL_CATALOG
        return [t['key'] for t in TOOL_CATALOG]

    @classmethod
    def grant_or_extend(cls, user_id, tool_key, days, commit=False):
        """Cấp mới hoặc GIA HẠN CỘNG DỒN quyền VIP cho user.

        Khác add_tool_vip của admin (ghi đè hạn): ở đây hạn mới được nối tiếp
        phần còn lại, nên user mua thêm trước khi hết hạn không bị mất ngày.
        VIP vĩnh viễn (expires_at=None) được giữ nguyên vĩnh viễn.
        """
        days = int(days or 0)
        if days <= 0:
            return []

        now = _utc_now()
        rows = []
        for key in cls.resolve_tool_keys(tool_key):
            row = cls.query.filter_by(user_id=user_id, tool_key=key).first()
            if row is None:
                row = cls(user_id=user_id, tool_key=key, expires_at=now + timedelta(days=days))
                db.session.add(row)
            elif row.expires_at is None:
                pass  # Đang vĩnh viễn -> không hạ xuống có hạn.
            else:
                base = row.expires_at if row.expires_at > now else now
                row.expires_at = base + timedelta(days=days)
            rows.append(row)

        if commit:
            db.session.commit()
        return rows

    def __repr__(self):
        return f'<UserToolVip user={self.user_id} tool={self.tool_key}>'


class ApiKey(db.Model):
    """Bảng API key của người dùng"""
    __tablename__ = 'api_keys'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    key_hash = db.Column(db.String(255), nullable=False)
    key_prefix = db.Column(db.String(16), nullable=False, index=True)
    key_value = db.Column(db.String(255), nullable=True)  # Lưu token đầy đủ để hiển thị lại
    name = db.Column(db.String(100), nullable=False)
    last_used_at = db.Column(db.DateTime, nullable=True)
    expires_at = db.Column(db.DateTime, nullable=True)
    scopes = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, default=_utc_now)
    is_active = db.Column(db.Boolean, default=True)

    @staticmethod
    def _get_hmac_pepper():
        pepper = os.environ.get('API_KEY_PEPPER')
        if not pepper and has_app_context():
            pepper = current_app.config.get('SECRET_KEY')
        if not pepper:
            pepper = os.environ.get('SECRET_KEY')
        if not pepper:
            return None
        if isinstance(pepper, bytes):
            return pepper
        return str(pepper).encode('utf-8')

    @property
    def is_expired(self):
        return bool(self.expires_at and _utc_now() >= self.expires_at)

    @staticmethod
    def generate_key():
        return f"sk_live_{secrets.token_urlsafe(32)}"

    @staticmethod
    def hash_key(key):
        raw = str(key or '').encode('utf-8')
        pepper = ApiKey._get_hmac_pepper()
        if pepper:
            digest = hmac.new(pepper, raw, hashlib.sha256).hexdigest()
            return f'hmac_sha256${digest}'
        digest = hashlib.sha256(raw).hexdigest()
        return f'sha256${digest}'

    def verify_key(self, key):
        if not key or not self.is_active or self.is_expired or not self.key_hash:
            return False
        stored = str(self.key_hash)
        raw = str(key).encode('utf-8')
        if stored.startswith('hmac_sha256$'):
            pepper = self._get_hmac_pepper()
            if not pepper:
                return False
            expected = 'hmac_sha256$' + hmac.new(pepper, raw, hashlib.sha256).hexdigest()
            return hmac.compare_digest(stored, expected)
        if stored.startswith('sha256$'):
            expected = 'sha256$' + hashlib.sha256(raw).hexdigest()
            return hmac.compare_digest(stored, expected)
        return check_password_hash(stored, str(key))

    def __repr__(self):
        return f'<ApiKey {self.name}>'


class CreationMachineStat(db.Model):
    """Thống kê tạo acc do tool desktop gửi lên theo từng máy/slot."""
    __tablename__ = 'creation_machine_stats'
    __table_args__ = (
        db.UniqueConstraint('machine_name', 'slot_name', name='uq_creation_machine_slot'),
        db.Index('ix_creation_machine_last_seen', 'last_seen_at'),
    )

    id = db.Column(db.Integer, primary_key=True)
    machine_name = db.Column(db.String(120), nullable=False, index=True)
    machine_id = db.Column(db.String(64), nullable=False, index=True)
    slot_name = db.Column(db.String(50), nullable=False)
    total = db.Column(db.Integer, nullable=False, default=0)
    live = db.Column(db.Integer, nullable=False, default=0)
    die = db.Column(db.Integer, nullable=False, default=0)
    fail = db.Column(db.Integer, nullable=False, default=0)
    elapsed_seconds = db.Column(db.Float, nullable=False, default=0)
    avg_loop_seconds = db.Column(db.Float, nullable=True)
    last_seen_at = db.Column(db.DateTime, nullable=False, default=_utc_now, index=True)
    created_at = db.Column(db.DateTime, default=_utc_now)
    updated_at = db.Column(db.DateTime, default=_utc_now, onupdate=_utc_now)

    def __repr__(self):
        return f'<CreationMachineStat {self.machine_name}/{self.slot_name}>'


class IpQualityRecord(db.Model):
    """Lưu lịch sử kết quả LIVE/DIE theo IP (thay cho checkip.txt của tool desktop).

    Dùng để phân loại IP GOOD/BAD/TRIAL theo đúng logic classify_ip() cũ."""
    __tablename__ = 'ip_quality_records'
    __table_args__ = (
        db.Index('ix_ip_quality_ip', 'ip'),
        db.Index('ix_ip_quality_recorded_at', 'recorded_at'),
    )

    id = db.Column(db.Integer, primary_key=True)
    ip = db.Column(db.String(45), nullable=False)          # IPv4 / IPv6
    uid = db.Column(db.String(64), nullable=True)          # FB uid hoặc attempt id
    status = db.Column(db.String(4), nullable=False)       # 'LIVE' | 'DIE'
    machine_name = db.Column(db.String(120), nullable=True)
    machine_id = db.Column(db.String(64), nullable=True)
    slot_name = db.Column(db.String(50), nullable=True)
    recorded_at = db.Column(db.DateTime, default=_utc_now, nullable=False, index=True)

    def __repr__(self):
        return f'<IpQualityRecord {self.ip} {self.status}>'


class LoginHistory(db.Model):
    """Bảng lưu lịch sử đăng nhập"""
    __tablename__ = 'login_history'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    ip_address = db.Column(db.String(45), nullable=True)
    user_agent = db.Column(db.Text, nullable=True)
    login_at = db.Column(db.DateTime, default=_utc_now, index=True)

    def __repr__(self):
        return f'<LoginHistory user_id={self.user_id}>'


class AccountItem(db.Model):
    """Bảng tài khoản số - lưu thông tin tài khoản để bán"""
    __tablename__ = 'account_items'

    id = db.Column(db.Integer, primary_key=True)
    product_id = db.Column(db.Integer, db.ForeignKey('products.id'), nullable=False)
    account_data = db.Column(db.Text, nullable=False)  # Nội dung tài khoản (email|pass|token...)
    cost_price = db.Column(db.Float, nullable=False, default=0)
    is_sold = db.Column(db.Boolean, default=False, index=True)
    is_deleted = db.Column(db.Boolean, default=False, index=True)
    order_item_id = db.Column(db.Integer, db.ForeignKey('order_items.id'), nullable=True)
    sold_at = db.Column(db.DateTime, nullable=True)
    deleted_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=_utc_now)
    live_status = db.Column(db.String(20), default='pending')  # pending, live, die
    live_checked_at = db.Column(db.DateTime, nullable=True)

    @classmethod
    def has_delivery_evidence(cls):
        return db.or_(
            cls.is_sold.is_(True),
            cls.order_item_id.isnot(None),
            cls.sold_at.isnot(None),
            cls.id.in_(db.select(PrivateAccountDelivery.account_item_id)),
        )

    @classmethod
    def deletable_trash_query(cls):
        return cls.query.filter(
            cls.is_deleted.is_(True), cls.is_sold.is_(False), ~cls.has_delivery_evidence(),
        )

    def __repr__(self):
        return f'<AccountItem product_id={self.product_id} sold={self.is_sold} deleted={self.is_deleted}>'


class PrivateAccountDelivery(db.Model):
    """Snapshot account đã giao trong chế độ tồn kho độc lập theo user."""
    __tablename__ = 'private_account_deliveries'
    __table_args__ = (
        db.UniqueConstraint(
            'user_id', 'product_id', 'account_item_id',
            name='uq_private_delivery_user_product_account',
        ),
        db.Index('ix_private_delivery_user_product', 'user_id', 'product_id'),
    )

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    order_item_id = db.Column(db.Integer, db.ForeignKey('order_items.id'), nullable=False)
    product_id = db.Column(db.Integer, nullable=False)
    account_item_id = db.Column(db.Integer, nullable=False)
    account_data = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=_utc_now, nullable=False)

    def __repr__(self):
        return f'<PrivateAccountDelivery user_id={self.user_id} product_id={self.product_id}>'


class EmailVerification(db.Model):
    """Bảng lưu mã OTP xác thực email"""
    __tablename__ = 'email_verifications'

    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), nullable=False, index=True)
    otp_code = db.Column(db.String(6), nullable=False)
    otp_hash = db.Column(db.String(128), nullable=True)
    reset_token_hash = db.Column(db.String(128), nullable=True)
    attempts = db.Column(db.Integer, nullable=False, default=0, server_default='0')
    purpose = db.Column(db.String(20), nullable=False)  # register, reset_password
    is_verified = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=_utc_now, index=True)
    expires_at = db.Column(db.DateTime, nullable=False, index=True)

    def __repr__(self):
        return f'<EmailVerification email={self.email} purpose={self.purpose}>'

    @staticmethod
    def hash_value(raw_value):
        raw = str(raw_value or '').encode('utf-8')
        secret = None
        if has_app_context():
            secret = current_app.config.get('SECRET_KEY')
        if not secret:
            secret = os.environ.get('SECRET_KEY')
        if secret:
            key_bytes = secret if isinstance(secret, bytes) else str(secret).encode('utf-8')
            return hmac.new(key_bytes, raw, hashlib.sha256).hexdigest()
        return hashlib.sha256(raw).hexdigest()

    def set_otp(self, code):
        code_str = str(code or '').strip()
        self.otp_hash = self.hash_value(code_str)
        self.otp_code = '******'
        self.attempts = 0

    def issue_reset_token(self):
        token = secrets.token_urlsafe(32)
        self.reset_token_hash = self.hash_value(token)
        return token

    def verify_reset_token(self, token):
        if not token or not self.reset_token_hash:
            return False
        return hmac.compare_digest(str(self.reset_token_hash), self.hash_value(str(token)))

    def is_expired(self):
        """Kiểm tra mã OTP đã hết hạn chưa"""
        return datetime.utcnow() > self.expires_at

    def verify(self, input_code, max_attempts=5):
        """Xác thực mã OTP (chống brute-force & timing attack)"""
        if self.is_expired():
            return False, "Mã xác thực đã hết hạn"

        if self.is_verified:
            return False, "Mã xác thực đã được sử dụng"

        current_attempts = int(self.attempts or 0)
        if current_attempts >= max_attempts:
            return False, "Bạn đã nhập sai mã xác thực quá nhiều lần. Vui lòng yêu cầu mã mới"

        candidate = str(input_code or '').strip()
        if not candidate:
            self.attempts = current_attempts + 1
            return False, "Mã xác thực không đúng"

        if self.otp_hash:
            matched = hmac.compare_digest(str(self.otp_hash), self.hash_value(candidate))
        else:
            stored_code = str(self.otp_code or '')
            matched = bool(stored_code) and stored_code != '******' and hmac.compare_digest(stored_code, candidate)

        if not matched:
            self.attempts = current_attempts + 1
            if self.attempts >= max_attempts:
                return False, "Bạn đã nhập sai mã xác thực quá nhiều lần. Vui lòng yêu cầu mã mới"
            return False, "Mã xác thực không đúng"

        self.is_verified = True
        return True, "Xác thực thành công"


class AuditLog(db.Model):
    """Bảng nhật ký hoạt động - ghi lại thao tác của admin và người dùng"""
    __tablename__ = 'audit_logs'

    id = db.Column(db.Integer, primary_key=True)

    actor_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True, index=True)
    actor_username = db.Column(db.String(120), nullable=True)
    actor_email = db.Column(db.String(255), nullable=True)
    actor_role = db.Column(db.String(50), nullable=True, index=True)

    action = db.Column(db.String(100), nullable=False, index=True)
    action_label = db.Column(db.String(255), nullable=True)

    target_type = db.Column(db.String(80), nullable=True, index=True)
    target_id = db.Column(db.String(80), nullable=True)
    target_label = db.Column(db.String(255), nullable=True)

    method = db.Column(db.String(20), nullable=True)
    path = db.Column(db.String(500), nullable=True)
    endpoint = db.Column(db.String(255), nullable=True)

    ip_address = db.Column(db.String(80), nullable=True)
    user_agent = db.Column(db.Text, nullable=True)

    status = db.Column(db.String(30), nullable=True, index=True)
    message = db.Column(db.Text, nullable=True)

    metadata_json = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_utc_now, index=True)

    actor = db.relationship('User', foreign_keys=[actor_id], backref='audit_logs')

    def to_metadata_dict(self):
        if not self.metadata_json:
            return {}
        try:
            import json
            return json.loads(self.metadata_json)
        except Exception:
            return {}

    def __repr__(self):
        return f'<AuditLog {self.action} actor={self.actor_username} status={self.status}>'


# ==================== MÃ GIẢM GIÁ ====================

class DiscountCode(db.Model):
    """Bảng mã giảm giá"""
    __tablename__ = 'discount_codes'

    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(50), unique=True, nullable=False, index=True)
    description = db.Column(db.Text, nullable=True)
    discount_type = db.Column(db.String(20), nullable=False)  # percentage / fixed
    discount_value = db.Column(db.Float, nullable=False)
    min_order_value = db.Column(db.Float, default=0)
    max_discount_amount = db.Column(db.Float, nullable=True)
    usage_limit = db.Column(db.Integer, nullable=True)  # None = không giới hạn
    used_count = db.Column(db.Integer, default=0)
    per_user_limit = db.Column(db.Integer, default=1)  # 0 = không giới hạn
    start_date = db.Column(db.DateTime, nullable=True)
    end_date = db.Column(db.DateTime, nullable=True)
    is_active = db.Column(db.Boolean, default=True)
    scope_type = db.Column(db.String(20), default='all')  # all / category / product
    scope_value = db.Column(db.Text, nullable=True)  # JSON: list of ids
    internal_note = db.Column(db.Text, nullable=True)
    created_by = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    created_at = db.Column(db.DateTime, default=_utc_now)
    updated_at = db.Column(db.DateTime, default=_utc_now, onupdate=_utc_now)
    deleted_at = db.Column(db.DateTime, nullable=True)  # Soft delete

    usages = db.relationship('DiscountUsage', backref='discount', lazy=True)

    @property
    def status_label(self):
        """Xác định trạng thái thực tế của mã giảm giá"""
        from datetime import datetime as dt
        now = dt.utcnow()
        if self.deleted_at:
            return 'deleted'
        if not self.is_active:
            return 'inactive'
        if self.start_date and self.start_date > now:
            return 'scheduled'
        if self.end_date and self.end_date < now:
            return 'expired'
        if self.usage_limit is not None and self.used_count >= self.usage_limit:
            return 'exhausted'
        return 'active'

    def __repr__(self):
        return f'<DiscountCode {self.code}>'


class DiscountUsage(db.Model):
    """Bảng lịch sử sử dụng mã giảm giá"""
    __tablename__ = 'discount_usages'

    id = db.Column(db.Integer, primary_key=True)
    discount_id = db.Column(db.Integer, db.ForeignKey('discount_codes.id'), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    order_id = db.Column(db.Integer, db.ForeignKey('orders.id'), nullable=True)
    code = db.Column(db.String(50), nullable=False)
    discount_amount = db.Column(db.Float, default=0)
    order_total_before = db.Column(db.Float, default=0)
    order_total_after = db.Column(db.Float, default=0)
    used_at = db.Column(db.DateTime, default=_utc_now)

    user = db.relationship('User', backref='discount_usages')

    def __repr__(self):
        return f'<DiscountUsage code={self.code} user_id={self.user_id}>'


class ProductQuantityDiscount(db.Model):
    """Bảng giảm giá theo số lượng trong 1 lần mua cho từng sản phẩm hoặc toàn bộ danh mục."""
    __tablename__ = 'product_quantity_discounts'
    __table_args__ = (
        db.Index('ix_pqd_product_active', 'product_id', 'is_active'),
        db.Index('ix_pqd_category_active', 'category_id', 'is_active'),
    )

    id = db.Column(db.Integer, primary_key=True)
    product_id = db.Column(db.Integer, db.ForeignKey('products.id'), nullable=True, index=True)
    category_id = db.Column(db.Integer, db.ForeignKey('categories.id'), nullable=True, index=True)
    min_quantity = db.Column(db.Integer, nullable=False)  # >= 1 (mua từ SL này trở lên trong 1 lần mua)
    max_quantity = db.Column(db.Integer, nullable=True)   # None = không giới hạn trên; nếu có thì >= min_quantity
    discount_type = db.Column(db.String(20), nullable=False)  # 'percentage' | 'unit_price'
    discount_value = db.Column(db.Float, nullable=False)  # % (0 < v <= 100) hoặc đơn giá cố định (đ/SP)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    note = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, default=_utc_now)
    updated_at = db.Column(db.DateTime, default=_utc_now, onupdate=_utc_now)

    product = db.relationship(
        'Product',
        backref=db.backref('quantity_discounts', lazy=True, cascade='all, delete-orphan'),
    )
    category = db.relationship(
        'Category',
        backref=db.backref('quantity_discounts', lazy=True, cascade='all, delete-orphan'),
    )

    @property
    def is_category_scope(self):
        return bool(self.category_id is not None and self.product_id is None)

    @property
    def scope_type(self):
        return 'category' if self.is_category_scope else 'product'

    @property
    def target_label(self):
        if self.is_category_scope:
            name = self.category.name if self.category else f'#{self.category_id}'
            return f'Danh mục: {name}'
        return self.product.name if self.product else f'SP #{self.product_id}'

    def matches_quantity(self, quantity):
        qty = int(quantity or 0)
        if qty < int(self.min_quantity or 1):
            return False
        if self.max_quantity is not None and qty > int(self.max_quantity):
            return False
        return True

    @property
    def quantity_range_label(self):
        min_q = int(self.min_quantity or 1)
        if self.max_quantity is None:
            return f'Từ {min_q} SP trở lên'
        max_q = int(self.max_quantity)
        if max_q == min_q:
            return f'Đúng {min_q} SP'
        return f'Từ {min_q} – {max_q} SP'

    @property
    def short_code_label(self):
        min_q = int(self.min_quantity or 1)
        if self.max_quantity is None:
            return f'SL>={min_q}'
        max_q = int(self.max_quantity)
        if max_q == min_q:
            return f'SL={min_q}'
        return f'SL {min_q}-{max_q}'

    def to_public_dict(self):
        return {
            'id': self.id,
            'min': int(self.min_quantity),
            'max': int(self.max_quantity) if self.max_quantity is not None else None,
            'type': self.discount_type,
            'value': float(self.discount_value),
            'note': self.note or '',
            'label': self.short_code_label,
            'scope': self.scope_type,
        }

    def __repr__(self):
        target = f'category={self.category_id}' if self.is_category_scope else f'product={self.product_id}'
        return (
            f'<ProductQuantityDiscount {target} '
            f'qty={self.min_quantity}..{self.max_quantity} '
            f'{self.discount_type}={self.discount_value}>'
        )
