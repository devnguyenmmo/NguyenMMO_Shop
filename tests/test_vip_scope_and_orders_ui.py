"""Tests:
1. Chỉ sản phẩm danh mục Facebook mới hiện thông báo cookie|token và nút Sao chép Token.
2. Thông báo Checkpoint 649 ở Get Cookie|Token có đầy đủ dấu tiếng Việt.
3. Admin có thể thêm/gỡ tool khỏi phạm vi Tool VIP & đồng bộ quyền truy cập tool.
4. Trang Đơn hàng của tôi render cụm KPI .order-kpi-card mới chính xác.
"""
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


class VipScopeAndOrderUiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_file_location('shop_app_vip_scope_orders', os.path.join(ROOT, 'app.py'))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        from models import db, User
        cls.app = module.create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, RATE_LIMIT_ENABLED=False)
        with cls.app.app_context():
            db.create_all()
            if not User.query.filter_by(username='admin_vip_test').first():
                admin = User(
                    username='admin_vip_test',
                    email='admin_vip_test@test.local',
                    role='admin',
                    is_active=True,
                    balance=500000,
                )
                admin.set_password('pass12345')
                buyer = User(
                    username='buyer_vip_test',
                    email='buyer_vip_test@test.local',
                    role='user',
                    is_active=True,
                    balance=100000,
                )
                buyer.set_password('pass12345')
                db.session.add_all([admin, buyer])
                db.session.commit()

    def test_checkpoint_649_notice_has_full_vietnamese_diacritics(self):
        path = os.path.join(ROOT, 'templates', 'tools', 'get_cookie_token.html')
        with open(path, 'r', encoding='utf-8') as f:
            content = f.read()
        self.assertNotIn('Checkpoint 649 da bi dismiss', content)
        self.assertNotIn('dimiss', content)
        self.assertEqual(
            content.count('Checkpoint 649 đã bị dismiss. Token và Cookie đã được cập nhật.'),
            2,
        )
        self.assertIn('Đã unlock dismiss thành công.', content)
        self.assertIn('Tài khoản bị checkpoint. Không thể giải phóng tự động.', content)

    def test_facebook_only_token_copy_in_result_modal_and_order_detail(self):
        from models import db, User, Category, Product, AccountItem, Order, OrderItem

        with self.app.app_context():
            buyer = User.query.filter_by(username='buyer_vip_test').first()
            cat_fb = Category.query.filter_by(name='Facebook').first() or Category(name='Facebook')
            cat_mail = Category.query.filter_by(name='Hotmail - Outlook').first() or Category(name='Hotmail - Outlook')
            cat_tiktok = Category.query.filter_by(name='TikTok').first() or Category(name='TikTok')
            db.session.add_all([cat_fb, cat_mail, cat_tiktok])
            db.session.flush()

            prod_fb = Product(name='Via Facebook Cổ', price=1000, stock=1, category=cat_fb.name, category_id=cat_fb.id)
            prod_mail = Product(name='Outlook Trusted', price=99, stock=1, category=cat_mail.name, category_id=cat_mail.id)
            prod_tt = Product(name='TikTok Ads', price=500, stock=1, category=cat_tiktok.name, category_id=cat_tiktok.id)
            db.session.add_all([prod_fb, prod_mail, prod_tt])
            db.session.flush()

            ord_fb = Order(user_id=buyer.id, total_amount=1000, status='delivered')
            ord_mail = Order(user_id=buyer.id, total_amount=99, status='delivered')
            db.session.add_all([ord_fb, ord_mail])
            db.session.flush()

            item_fb = OrderItem(order_id=ord_fb.id, product_id=prod_fb.id, product_name=prod_fb.name, quantity=1, price_at_purchase=1000)
            item_mail = OrderItem(order_id=ord_mail.id, product_id=prod_mail.id, product_name=prod_mail.name, quantity=1, price_at_purchase=99)
            db.session.add_all([item_fb, item_mail])
            db.session.flush()

            acc_fb = AccountItem(product_id=prod_fb.id, account_data='10001|pass|2fa|c_user=1|EAAGtoken123', is_sold=True, order_item_id=item_fb.id)
            acc_mail = AccountItem(product_id=prod_mail.id, account_data='a@outlook.com|pass|rt|cid', is_sold=True, order_item_id=item_mail.id)
            db.session.add_all([acc_fb, acc_mail])
            db.session.commit()
            fb_order_id = ord_fb.id
            mail_order_id = ord_mail.id

        with self.app.test_request_context('/products/'):
            from flask import render_template
            prod_index_src = render_template(
                'products/index.html',
                products=[],
                categories=[],
                selected_category='',
                search='',
            )
            self.assertIn('function isFacebookProduct(product)', prod_index_src)
            self.assertIn("tokenBtn.classList.toggle('d-none', !isFb)", prod_index_src)

        with self.app.test_client() as c:
            c.post('/auth/login', data={'username': 'buyer_vip_test', 'password': 'pass12345'})

            html = c.get('/').get_data(as_text=True)
            self.assertIn('function isFacebookProduct(product)', html)
            self.assertIn("tokenBtn.classList.toggle('d-none', !isFb)", html)
            self.assertIn("el.classList.add('d-none')", html)

            fb_detail = c.get(f'/orders/{fb_order_id}').get_data(as_text=True)
            self.assertIn('copyAccountTokenFromButton(this)', fb_detail)
            self.assertIn('copyAllAccountTokens(this)', fb_detail)

            mail_detail = c.get(f'/orders/{mail_order_id}').get_data(as_text=True)
            self.assertNotIn('copyAccountTokenFromButton(this)', mail_detail)
            self.assertNotIn('copyAllAccountTokens(this)', mail_detail)

            # Kiểm tra trang Đơn hàng của tôi hiển thị cụm KPI .order-kpi-card mới
            my_orders_html = c.get('/orders/my-orders').get_data(as_text=True)
            self.assertIn('order-kpi-card kpi-primary', my_orders_html)
            self.assertIn('order-kpi-card kpi-success', my_orders_html)
            self.assertIn('order-kpi-card kpi-warning', my_orders_html)
            self.assertIn('order-kpi-card kpi-info', my_orders_html)
            self.assertIn('1.099', my_orders_html)

    def test_admin_can_add_and_remove_tools_in_vip_scope(self):
        from models import db, Setting, User
        from routes.tools import get_vip_managed_tool_keys, _get_tools_access_state

        with self.app.app_context():
            Setting.set_value('tools_vip_only', '1')
            Setting.set_value('tools_min_order_amount_vnd', '500000')
            db.session.commit()
            buyer = User.query.filter_by(username='buyer_vip_test').first()

            # Mặc định read_mail chưa nằm trong Tool VIP -> user thường đăng nhập dùng được ngay cả khi tools_vip_only = 1
            self.assertNotIn('read_mail', get_vip_managed_tool_keys())
            self.assertTrue(_get_tools_access_state(buyer, 'read_mail')['allowed'])
            self.assertFalse(_get_tools_access_state(buyer, 'check_cmt')['allowed'])

        with self.app.test_client() as admin_client:
            admin_client.post('/auth/login', data={'username': 'admin_vip_test', 'password': 'pass12345'})

            page = admin_client.get('/admin/tools-management').get_data(as_text=True)
            self.assertIn('Thêm vào Tool VIP', page)
            self.assertIn('value="read_mail"', page)

            # Thêm read_mail vào Tool VIP -> bị khóa với user thường khi tools_vip_only = 1
            resp_add = admin_client.post(
                '/admin/settings/tools-vip-scope',
                data={'action': 'add', 'tool_key': 'read_mail'},
                follow_redirects=True,
            )
            self.assertEqual(resp_add.status_code, 200)
            self.assertIn('Đã thêm', resp_add.get_data(as_text=True))

            with self.app.app_context():
                buyer = User.query.filter_by(username='buyer_vip_test').first()
                self.assertIn('read_mail', get_vip_managed_tool_keys())
                self.assertFalse(_get_tools_access_state(buyer, 'read_mail')['allowed'])

            # Gỡ check_cmt khỏi Tool VIP -> user thường dùng tự do không cần VIP / đơn hàng
            resp_rm = admin_client.post(
                '/admin/settings/tools-vip-scope',
                data={'action': 'remove', 'tool_key': 'check_cmt'},
                follow_redirects=True,
            )
            self.assertEqual(resp_rm.status_code, 200)
            self.assertIn('Đã gỡ', resp_rm.get_data(as_text=True))

            with self.app.app_context():
                buyer = User.query.filter_by(username='buyer_vip_test').first()
                self.assertNotIn('check_cmt', get_vip_managed_tool_keys())
                self.assertTrue(_get_tools_access_state(buyer, 'check_cmt')['allowed'])


if __name__ == '__main__':
    unittest.main()
