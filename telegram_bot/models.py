"""Bảng phụ cho bot Telegram. Dữ liệu bán hàng dùng chung model của shop."""

from models import db, _utc_now


class TelegramCheckoutSession(db.Model):
    """Short-lived checkout context, shared across bot restarts/workers."""
    __tablename__ = 'telegram_checkout_sessions'
    telegram_id = db.Column(db.BigInteger, primary_key=True)
    state = db.Column(db.String(16), nullable=False)
    product_id = db.Column(db.Integer, nullable=False)
    quantity = db.Column(db.Integer)
    coupon = db.Column(db.String(100))
    expires_at = db.Column(db.DateTime, nullable=False, index=True)


class TelegramLink(db.Model):
    """Một tài khoản Telegram <-> một User của web."""
    __tablename__ = 'telegram_links'

    id = db.Column(db.Integer, primary_key=True)
    telegram_id = db.Column(db.BigInteger, unique=True, nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    chat_id = db.Column(db.BigInteger, nullable=True)
    tg_username = db.Column(db.String(80), nullable=True)
    first_name = db.Column(db.String(120), nullable=True)
    created_at = db.Column(db.DateTime, default=_utc_now)
    last_seen = db.Column(db.DateTime, default=_utc_now)


class TelegramOrder(db.Model):
    """Đánh dấu đơn được mua qua bot (để thống kê theo kênh)."""
    __tablename__ = 'telegram_orders'

    id = db.Column(db.Integer, primary_key=True)
    order_id = db.Column(db.Integer, db.ForeignKey('orders.id'), unique=True, nullable=False)
    telegram_id = db.Column(db.BigInteger, nullable=True)
    created_at = db.Column(db.DateTime, default=_utc_now)


class TelegramTopup(db.Model):
    """Theo dõi lệnh nạp tạo từ bot để báo kết quả cho khách."""
    __tablename__ = 'telegram_topups'

    id = db.Column(db.Integer, primary_key=True)
    wallet_tx_id = db.Column(db.Integer, db.ForeignKey('wallet_transactions.id', ondelete='CASCADE'), unique=True, nullable=False)
    chat_id = db.Column(db.BigInteger, nullable=False)
    notified = db.Column(db.Boolean, default=False, nullable=False, index=True)
    notified_status = db.Column(db.String(20), nullable=True)  # completed / expired / cancelled (cho phép báo tiếp khi expired -> completed)
    qr_message_id = db.Column(db.BigInteger, nullable=True)  # tin QR, xóa khi nạp xong/hết hạn/hủy
    created_at = db.Column(db.DateTime, default=_utc_now)


class TelegramTicket(db.Model):
    __tablename__ = 'telegram_tickets'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    chat_id = db.Column(db.BigInteger, nullable=False)
    subject = db.Column(db.String(200), nullable=False)
    status = db.Column(db.String(20), nullable=False, default='open', index=True)
    created_at = db.Column(db.DateTime, default=_utc_now)
    updated_at = db.Column(db.DateTime, default=_utc_now, onupdate=_utc_now)
    messages = db.relationship('TelegramTicketMessage', backref='ticket', lazy=True,
                               order_by='TelegramTicketMessage.id', cascade='all, delete-orphan')


class TelegramTicketMessage(db.Model):
    __tablename__ = 'telegram_ticket_messages'

    id = db.Column(db.Integer, primary_key=True)
    ticket_id = db.Column(db.Integer, db.ForeignKey('telegram_tickets.id'), nullable=False, index=True)
    sender = db.Column(db.String(10), nullable=False)  # user / admin
    text = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=_utc_now)
