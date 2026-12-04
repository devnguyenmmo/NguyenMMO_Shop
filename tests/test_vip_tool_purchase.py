"""Test luồng mua VIP tool: seed sản phẩm, trừ tiền, cấp/gia hạn quyền dùng tool."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault('SECRET_KEY', 'test-secret')
# An toàn: Flask-SQLAlchemy 3.x tạo engine ngay trong create_app() theo
# DATABASE_URL (đọc từ .env). Ép sang SQLite tạm TRƯỚC khi import app để
# drop_all()/create_all() không bao giờ chạy trên database production.
_SAFE_DB_FD, _SAFE_DB_PATH = tempfile.mkstemp(suffix='.db')
os.close(_SAFE_DB_FD)
os.environ['DATABASE_URL'] = f'sqlite:///{_SAFE_DB_PATH}'


def load_app_module():
    """app/ là package nên phải load app.py theo đường dẫn."""
    import importlib.util
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    spec = importlib.util.spec_from_file_location('shop_app_main', os.path.join(root, 'app.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class VipToolPurchaseTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db_fd, cls.db_path = tempfile.mkstemp(suffix='.db')
        os.close(cls.db_fd)

        app_module = load_app_module()
        cls.app_module = app_module
        from models import db

        cls.app = app_module.create_app()
        cls.app.config.update(
            TESTING=True,
            WTF_CSRF_ENABLED=False,
            RATE_LIMIT_ENABLED=False,
            SQLALCHEMY_DATABASE_URI=f'sqlite:///{cls.db_path}',
        )
        cls.db = db
        with cls.app.app_context():
            db.drop_all()
            db.create_all()
            app_module.seed_vip_tool_products()

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            cls.db.session.remove()
            cls.db.engine.dispose()
        try:
            os.unlink(cls.db_path)
        except OSError:
            pass

    def _make_user(self, username, balance=200000):
        from models import User
        user = User(username=username, email=f'{username}@test.local', role='user',
                    is_active=True, balance=balance)
        user.set_password('pass12345')
        self.db.session.add(user)
        self.db.session.commit()
        return user.id

    def _login(self, client, username):
        return client.post('/auth/login', data={'username': username, 'password': 'pass12345'},
                           follow_redirects=True)

    def test_seed_creates_vip_products(self):
        from models import Product, VIP_TOOL_ALL_KEY
        from routes.tools import TOOL_CATALOG, _get_vip_product
        with self.app.app_context():
            # Chỉ bán 1 gói duy nhất: mua gói all mở quyền mọi tool (fallback).
            product = Product.query.filter_by(vip_tool_key=VIP_TOOL_ALL_KEY).first()
            self.assertIsNotNone(product, 'thiếu sản phẩm VIP gói tất cả tools')
            self.assertEqual(product.price, 50000)
            self.assertEqual(product.vip_days_per_unit, 7)
            for tool in TOOL_CATALOG:
                legacy = Product.query.filter_by(
                    vip_tool_key=tool['key'], is_deleted=False).first()
                self.assertIsNone(legacy, f"sản phẩm VIP lẻ {tool['key']} phải bị ẩn")
                self.assertIsNotNone(_get_vip_product(tool['key']))

    def test_seed_is_idempotent(self):
        from models import Product, VIP_TOOL_ALL_KEY
        with self.app.app_context():
            before = Product.query.filter(Product.vip_tool_key.isnot(None)).count()
            self.app_module.seed_vip_tool_products()
            after = Product.query.filter(Product.vip_tool_key.isnot(None)).count()
            self.assertEqual(before, after)

    def test_vip_product_shows_in_stock(self):
        from models import Product, VIP_TOOL_VIRTUAL_STOCK, VIP_TOOL_ALL_KEY
        with self.app.app_context():
            product = Product.query.filter_by(vip_tool_key=VIP_TOOL_ALL_KEY).first()
            self.assertEqual(product.available_stock_for_user(None), VIP_TOOL_VIRTUAL_STOCK)
            self.assertTrue(product.is_in_stock())
            self.assertFalse(product.private_user_stock_enabled)
            product.sync_stock()
            self.assertEqual(product.stock, VIP_TOOL_VIRTUAL_STOCK)

    def test_buy_grants_vip_and_deducts_balance(self):
        from models import Product, User, UserToolVip, Order, VIP_TOOL_ALL_KEY
        from app.utils.datetime_utils import utc_now

        with self.app.app_context():
            user_id = self._make_user('vipbuyer')
            product_id = Product.query.filter_by(vip_tool_key=VIP_TOOL_ALL_KEY).first().id

        client = self.app.test_client()
        self._login(client, 'vipbuyer')
        resp = client.post(f'/products/{product_id}/buy', data={'quantity': 1}, follow_redirects=False)
        self.assertEqual(resp.status_code, 302)

        with self.app.app_context():
            user = self.db.session.get(User, user_id)
            self.assertEqual(user.balance, 150000)

            vip = UserToolVip.query.filter_by(user_id=user_id, tool_key='get_cookie_token').first()
            self.assertIsNotNone(vip)
            delta_days = (vip.expires_at - utc_now()).days
            self.assertEqual(delta_days, 6)  # 7 ngày, trừ phần giờ đã trôi

            order = Order.query.filter_by(user_id=user_id).first()
            self.assertIsNotNone(order)
            self.assertEqual(order.total_amount, 50000)
            self.assertEqual(order.items[0].quantity, 1)
            self.assertEqual(order.items[0].delivered_accounts, [])

    def test_buy_multiple_weeks_and_extends_cumulatively(self):
        from models import Product, UserToolVip, User, VIP_TOOL_ALL_KEY
        from app.utils.datetime_utils import utc_now

        with self.app.app_context():
            user_id = self._make_user('vipextend')
            product_id = Product.query.filter_by(vip_tool_key=VIP_TOOL_ALL_KEY).first().id

        client = self.app.test_client()
        self._login(client, 'vipextend')

        client.post(f'/products/{product_id}/buy', data={'quantity': 2})
        with self.app.app_context():
            vip = UserToolVip.query.filter_by(user_id=user_id, tool_key='check_cmt').first()
            first_expiry = vip.expires_at
            self.assertEqual((first_expiry - utc_now()).days, 13)  # 14 ngày
            self.assertEqual(self.db.session.get(User, user_id).balance, 100000)

        client.post(f'/products/{product_id}/buy', data={'quantity': 1})
        with self.app.app_context():
            vip = UserToolVip.query.filter_by(user_id=user_id, tool_key='check_cmt').first()
            # Cộng dồn: hạn cũ + 7 ngày, không ghi đè
            self.assertEqual((vip.expires_at - first_expiry).days, 7)
            self.assertEqual(self.db.session.get(User, user_id).balance, 50000)

    def test_buy_all_tools_expands_to_every_tool(self):
        from models import Product, UserToolVip, VIP_TOOL_ALL_KEY
        from routes.tools import TOOL_CATALOG, _is_user_tool_vip

        with self.app.app_context():
            user_id = self._make_user('vipall')
            product_id = Product.query.filter_by(vip_tool_key=VIP_TOOL_ALL_KEY).first().id

        client = self.app.test_client()
        self._login(client, 'vipall')
        client.post(f'/products/{product_id}/buy', data={'quantity': 1})

        with self.app.app_context():
            keys = {v.tool_key for v in UserToolVip.query.filter_by(user_id=user_id).all()}
            self.assertEqual(keys, {t['key'] for t in TOOL_CATALOG})
            self.assertNotIn(VIP_TOOL_ALL_KEY, keys)
            for tool in TOOL_CATALOG:
                self.assertTrue(_is_user_tool_vip(user_id, tool['key']))

    def test_buy_rejected_when_balance_insufficient(self):
        from models import Product, UserToolVip, Order, User, VIP_TOOL_ALL_KEY

        with self.app.app_context():
            user_id = self._make_user('vippoor', balance=1000)
            product_id = Product.query.filter_by(vip_tool_key=VIP_TOOL_ALL_KEY).first().id

        client = self.app.test_client()
        self._login(client, 'vippoor')
        client.post(f'/products/{product_id}/buy', data={'quantity': 1})

        with self.app.app_context():
            self.assertEqual(self.db.session.get(User, user_id).balance, 1000)
            self.assertIsNone(UserToolVip.query.filter_by(user_id=user_id).first())
            self.assertIsNone(Order.query.filter_by(user_id=user_id).first())

    def test_preorder_blocked_for_vip_product(self):
        from models import Product, Order, User, VIP_TOOL_ALL_KEY

        with self.app.app_context():
            user_id = self._make_user('vipnopreorder')
            product_id = Product.query.filter_by(vip_tool_key=VIP_TOOL_ALL_KEY).first().id

        client = self.app.test_client()
        self._login(client, 'vipnopreorder')
        client.post(f'/products/{product_id}/preorder', data={'quantity': 1})

        with self.app.app_context():
            self.assertEqual(self.db.session.get(User, user_id).balance, 200000)
            self.assertIsNone(Order.query.filter_by(user_id=user_id).first())

    def test_tools_access_blocked_then_allowed_after_buy(self):
        from models import Product, Setting, VIP_TOOL_ALL_KEY

        with self.app.app_context():
            self._make_user('vipaccess')
            Setting.set_value('tool_min_order_enabled_get_cookie_token', '0')
            self.db.session.commit()
            product_id = Product.query.filter_by(vip_tool_key=VIP_TOOL_ALL_KEY).first().id

        client = self.app.test_client()
        self._login(client, 'vipaccess')

        blocked = client.get('/tools/get-cookie-token', follow_redirects=False)
        self.assertEqual(blocked.status_code, 302)

        client.post(f'/products/{product_id}/buy', data={'quantity': 1})

        allowed = client.get('/tools/get-cookie-token', follow_redirects=False)
        self.assertEqual(allowed.status_code, 200)

        with self.app.app_context():
            Setting.set_value('tool_min_order_enabled_get_cookie_token', '1')
            self.db.session.commit()

    def test_blocked_message_mentions_vip_product(self):
        from models import Setting
        from routes.tools import _get_tools_access_state

        with self.app.app_context():
            from models import User
            self._make_user('vipmessage')
            Setting.set_value('tool_min_order_enabled_check_cmt', '0')
            self.db.session.commit()
            user = User.query.filter_by(username='vipmessage').first()
            state = _get_tools_access_state(user, tool_key='check_cmt')
            self.assertFalse(state['allowed'])
            self.assertIn('50,000đ', state['message'])
            self.assertIsNotNone(state['vip_product_id'])
            Setting.set_value('tool_min_order_enabled_check_cmt', '1')
            self.db.session.commit()

    def test_product_detail_and_tools_page_render(self):
        from models import Product, VIP_TOOL_ALL_KEY

        with self.app.app_context():
            self._make_user('viprender')
            product_id = Product.query.filter_by(vip_tool_key=VIP_TOOL_ALL_KEY).first().id

        client = self.app.test_client()
        self._login(client, 'viprender')

        detail = client.get(f'/products/{product_id}')
        self.assertEqual(detail.status_code, 200)
        self.assertIn('VIP 7 ngày', detail.get_data(as_text=True))
        self.assertIn('Số tuần', detail.get_data(as_text=True))

        tools_page = client.get('/tools/')
        self.assertEqual(tools_page.status_code, 200)

    def test_order_detail_shows_vip_activation(self):
        from models import Product, VIP_TOOL_ALL_KEY

        with self.app.app_context():
            self._make_user('viporder')
            product_id = Product.query.filter_by(vip_tool_key=VIP_TOOL_ALL_KEY).first().id

        client = self.app.test_client()
        self._login(client, 'viporder')
        client.post(f'/products/{product_id}/buy', data={'quantity': 1})

        with self.app.app_context():
            from models import Order, User
            user = User.query.filter_by(username='viporder').first()
            order_id = Order.query.filter_by(user_id=user.id).first().id

        page = client.get(f'/orders/{order_id}')
        self.assertEqual(page.status_code, 200)
        self.assertIn('Đã kích hoạt VIP', page.get_data(as_text=True))

    def test_grant_keeps_permanent_vip(self):
        from models import UserToolVip

        with self.app.app_context():
            user_id = self._make_user('vipforever')
            self.db.session.add(UserToolVip(user_id=user_id, tool_key='check_cmt', expires_at=None))
            self.db.session.commit()

            UserToolVip.grant_or_extend(user_id, 'check_cmt', 7, commit=True)
            vip = UserToolVip.query.filter_by(user_id=user_id, tool_key='check_cmt').first()
            self.assertIsNone(vip.expires_at)  # vĩnh viễn không bị hạ thành có hạn

    def test_grant_restarts_from_now_when_expired(self):
        from datetime import timedelta
        from models import UserToolVip
        from app.utils.datetime_utils import utc_now

        with self.app.app_context():
            user_id = self._make_user('vipexpired')
            self.db.session.add(UserToolVip(
                user_id=user_id, tool_key='check_cmt',
                expires_at=utc_now() - timedelta(days=30),
            ))
            self.db.session.commit()

            UserToolVip.grant_or_extend(user_id, 'check_cmt', 7, commit=True)
            vip = UserToolVip.query.filter_by(user_id=user_id, tool_key='check_cmt').first()
            self.assertEqual((vip.expires_at - utc_now()).days, 6)  # tính từ hiện tại


if __name__ == '__main__':
    unittest.main(verbosity=2)
