"""Run: python -B -m unittest discover -s tests -p test_product_sale.py"""
import importlib.util
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


class ProductSaleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.env = patch.dict(os.environ, {
            'DATABASE_URL': 'sqlite:///' + os.path.join(cls.tmp.name, 'sale.db'),
            'SECRET_KEY': 'product-sale-tests',
        })
        cls.env.start()
        spec = importlib.util.spec_from_file_location('shop_sale_test', os.path.join(ROOT, 'app.py'))
        cls.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.module)
        cls.app = cls.module.create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, RATE_LIMIT_ENABLED=False)
        from models import db
        cls.db = db
        with cls.app.app_context():
            db.create_all()

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            cls.db.session.remove()
            cls.db.engine.dispose()
        cls.env.stop()
        cls.tmp.cleanup()

    def setUp(self):
        from models import Product, Category, User
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        suffix = self._testMethodName
        cat = Category(name=suffix)
        self.user = User(username=suffix, email=suffix + '@test.local', role='admin', balance=1000)
        self.user.set_password('SaleTest123!')
        self.db.session.add_all([cat, self.user])
        self.db.session.flush()
        self.product = Product(name=suffix, price=80, original_price=100,
                               sale_duration_hours=12, sale_repeat=False,
                               sale_started_at=datetime(2030, 1, 1), category_id=cat.id,
                               contact_admin=True)
        self.db.session.add(self.product)
        self.db.session.commit()
        self.client = self.app.test_client()
        with self.client.session_transaction() as session:
            session['_user_id'] = str(self.user.id)
            session['_fresh'] = True

    def test_boundary_and_repeating_cycles(self):
        start = self.product.sale_started_at
        for seconds, expected in [(0, 80), (43199, 80), (43200, 100), (90000, 100)]:
            with patch('models._utc_now', return_value=start + timedelta(seconds=seconds)):
                self.assertEqual(self.product.effective_price, expected)
        self.product.sale_repeat = True
        for seconds in (43200, 86400, 432000):
            with patch('models._utc_now', return_value=start + timedelta(seconds=seconds)):
                self.assertEqual(self.product.effective_price, 80)
                self.assertEqual(self.product.sale_state['remaining'], 43200)

    def test_cached_catalog_and_checkout_expire_together(self):
        from routes.main import _snapshot_categories_and_products, _resolve_user_stocks_and_prices
        from routes.discounts import get_discounted_order_total
        start = self.product.sale_started_at
        with self.app.test_request_context('/'), patch('models._utc_now', return_value=start):
            snapshot = _snapshot_categories_and_products()
            cached = next(p for p in snapshot['products'] if p.id == self.product.id)
            self.assertEqual(cached.effective_price, 80)
        with self.app.test_request_context('/'), patch('models._utc_now', return_value=start + timedelta(hours=12)):
            self.assertEqual(cached.effective_price, 100)
            self.assertEqual(_resolve_user_stocks_and_prices(snapshot, [cached])[1][cached.id], 100)
            self.assertEqual(get_discounted_order_total(self.product, quantity=2)[0], 200)
            self.user.discount_percent = 10
            self.assertEqual(get_discounted_order_total(self.product, self.user.id, quantity=2)[0], 180)
        self.db.session.rollback()

    def test_admin_save_validation_and_restart(self):
        from models import Product
        url = f'/admin/products/edit/{self.product.id}'
        data = dict(name=self.product.name, price='80', category_id=str(self.product.category_id),
                    original_price='100', sale_duration_hours='12', contact_admin='1')
        started = self.product.sale_started_at
        self.assertEqual(self.client.post(url, data=data).status_code, 302)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(Product, self.product.id).sale_started_at, started)
        for invalid in ({'original_price': 'nan'}, {'original_price': '70'},
                        {'sale_duration_hours': '0'}, {'sale_duration_hours': ''},
                        {'original_price': ''}, {'price': 'inf'}):
            self.assertEqual(self.client.post(url, data={**data, **invalid}).status_code, 200)
            self.db.session.expire_all()
            self.assertEqual(self.product.original_price, 100)
        now = datetime(2031, 1, 1)
        # Không cho chọn đồng thời cả 2 tùy chọn (sale_repeat và sale_restart)
        with patch('models._utc_now', return_value=now):
            both_resp = self.client.post(url, data={**data, 'sale_restart': '1', 'sale_repeat': '1'})
        self.assertEqual(both_resp.status_code, 200)
        self.db.session.expire_all()
        self.assertEqual(self.product.sale_started_at, started)
        self.assertFalse(self.product.sale_repeat)

        # Chỉ chọn sale_restart: bắt đầu lại đếm ngược, không bật sale_repeat
        with patch('models._utc_now', return_value=now):
            self.assertEqual(self.client.post(url, data={**data, 'sale_restart': '1'}).status_code, 302)
        self.db.session.expire_all()
        self.assertEqual(self.product.sale_started_at, now)
        self.assertFalse(self.product.sale_repeat)

        # Chỉ chọn sale_repeat: bật lặp đếm ngược và cập nhật sale_started_at
        later = datetime(2031, 2, 1)
        with patch('models._utc_now', return_value=later):
            self.assertEqual(self.client.post(url, data={**data, 'sale_repeat': '1'}).status_code, 302)
        self.db.session.expire_all()
        self.assertEqual(self.product.sale_started_at, later)
        self.assertTrue(self.product.sale_repeat)

    def test_render_and_api_purchase_after_expiry(self):
        from models import Order, User, AccountItem
        self.product.contact_admin = False
        self.user.role = 'user'
        self.db.session.add_all([
            AccountItem(product_id=self.product.id, account_data='sale-account-1|password'),
            AccountItem(product_id=self.product.id, account_data='sale-account-2|password'),
        ])
        self.db.session.commit()
        start = self.product.sale_started_at
        with patch('models._utc_now', return_value=start):
            html = self.client.get('/').get_data(as_text=True)
            self.assertIn('data-sale-duration="43200"', html)
            self.assertIn('12:00:00', html)
            self.assertIn('aria-label="Giá gốc">100đ</del>', html)
            self.assertIn('data-sale-end=', self.client.get(f'/products/{self.product.id}').get_data(as_text=True))
        with patch('models._utc_now', return_value=start + timedelta(hours=12)):
            html = self.client.get(f'/products/{self.product.id}').get_data(as_text=True)
            self.assertNotIn('data-sale-end=', html)
            response = self.client.post('/api/orders', json={'product_id': self.product.id, 'quantity': 2})
            self.assertEqual(response.status_code, 201, response.get_json())
            self.db.session.expire_all()
            order = Order.query.filter_by(user_id=self.user.id).one()
            self.assertEqual(order.total_amount, 200)
            self.assertEqual(self.db.session.get(User, self.user.id).balance, 800)


if __name__ == '__main__':
    unittest.main()
