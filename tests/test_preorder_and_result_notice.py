"""Tests: Đặt trước mặc định số lượng tối thiểu = 1 (không bị nhân 10 giá) & thông báo sau mua theo loại sản phẩm."""
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

_DB_FD, _DB_PATH = tempfile.mkstemp(suffix='.db')
os.close(_DB_FD)
os.environ['DATABASE_URL'] = f'sqlite:///{_DB_PATH}'
os.environ.setdefault('SECRET_KEY', 'test-secret')


class PreorderAndResultNoticeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_file_location('shop_app_preorder_notice', os.path.join(ROOT, 'app.py'))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        from models import db, User
        cls.app = module.create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, RATE_LIMIT_ENABLED=False)
        with cls.app.app_context():
            db.create_all()
            if not User.query.filter_by(username='buyer_preorder').first():
                buyer = User(
                    username='buyer_preorder',
                    email='buyer_preorder@test.local',
                    role='user',
                    is_active=True,
                    balance=10000,
                )
                buyer.set_password('pass12345')
                db.session.add(buyer)
                db.session.commit()

    def test_preorder_min_qty_is_one_and_charges_exact_unit_price(self):
        from models import db, Category, Product, Order
        from api import get_preorder_config

        with self.app.app_context():
            self.app.jinja_env.get_template('products/index.html')
            cfg = get_preorder_config()
            self.assertEqual(cfg['min_qty'], 1)

            cat_fb = Category.query.filter_by(name='Facebook').first() or Category(name='Facebook')
            cat_mail = Category.query.filter_by(name='Hotmail - Outlook').first() or Category(name='Hotmail - Outlook')
            db.session.add_all([cat_fb, cat_mail])
            db.session.flush()

            prod_fb = Product(
                name='Clone Facebook LIVE 30P',
                price=506,
                cost_price=0,
                stock=0,
                category=cat_fb.name,
                category_id=cat_fb.id,
            )
            prod_mail = Product(
                name='OUTLOOK TRUSTED THÊM KHÔI PHỤC FVIAINBOXES.COM',
                price=99,
                cost_price=25,
                stock=0,
                category=cat_mail.name,
                category_id=cat_mail.id,
            )
            db.session.add_all([prod_fb, prod_mail])
            db.session.commit()
            mail_id = prod_mail.id

        with self.app.test_client() as c:
            c.post('/auth/login', data={'username': 'buyer_preorder', 'password': 'pass12345'})
            home_html = c.get('/').get_data(as_text=True)

            # Popup Đặt trước hiển thị dòng Đơn giá và mặc định min=1, value=1
            self.assertIn('id="preorderUnitPrice"', home_html)
            self.assertIn('min="1"', home_html)
            self.assertIn('value="1"', home_html)
            self.assertIn('Tối thiểu 1,', home_html)

            # Popup Kết quả thanh toán có thông báo động cho Mail (/tools/read-mail) và Facebook (/tools/get-cookie-token)
            self.assertIn('id="resultHelperNotice"', home_html)
            self.assertIn('/tools/read-mail', home_html)
            self.assertIn('để đọc thư nhanh', home_html)
            self.assertIn('/tools/get-cookie-token', home_html)
            self.assertIn('Nếu tài khoản bị out cookie|token', home_html)

            # Đặt trước 1 sản phẩm giá 99đ -> trừ đúng 99đ (không bị thành 990đ)
            resp = c.post(f'/products/{mail_id}/preorder', data={'quantity': '1'}, follow_redirects=False)
            self.assertIn(resp.status_code, (302, 303))

        with self.app.app_context():
            order = Order.query.order_by(Order.id.desc()).first()
            self.assertIsNotNone(order)
            self.assertTrue(order.is_preorder)
            self.assertEqual(order.total_amount, 99)


if __name__ == '__main__':
    unittest.main()
