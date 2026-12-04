"""Tests for per-product quantity discounts (single purchase thresholds/ranges, % or fixed unit price)."""

import importlib.util
import json
import os
import re
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def _extract_csrf(html):
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    if m:
        return m.group(1)
    m = re.search(r'name="csrf-token"\s+content="([^"]+)"', html)
    return m.group(1) if m else ''


class ProductQuantityDiscountTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.env = patch.dict(os.environ, {
            'DATABASE_URL': 'sqlite:///' + os.path.join(cls.tmp.name, 'qty_disc.db'),
            'SECRET_KEY': 'qty-discount-test-secret',
            'TELEGRAM_BOT_TOKEN': '',
        })
        cls.env.start()
        spec = importlib.util.spec_from_file_location('shop_qty_disc_test', os.path.join(ROOT, 'app.py'))
        cls.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.module)
        cls.app = cls.module.create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=True, RATE_LIMIT_ENABLED=False)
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
        from models import (
            db, User, Category, Product, AccountItem, Setting,
        )
        from routes.main import invalidate_home_cache
        from telegram_bot import cache as tg_cache

        with self.app.app_context():
            for table in reversed(db.metadata.sorted_tables):
                db.session.execute(table.delete())
            db.session.commit()
            invalidate_home_cache()
            tg_cache.clear()

            admin = User(username='admin_qty', email='admin_qty@test.local', role='admin', is_active=True, balance=0)
            admin.set_password('AdminPass123!')
            user = User(username='buyer_qty', email='buyer_qty@test.local', role='user', is_active=True, balance=500000)
            user.set_password('BuyerPass123!')
            db.session.add_all([admin, user])
            db.session.flush()

            cat = Category(name='Facebook')
            db.session.add(cat)
            db.session.flush()

            prod_a = Product(name='Clone FB 2FA', price=10000, category_id=cat.id, cost_price=3000)
            prod_b = Product(name='Hotmail OAuth2', price=5000, category_id=cat.id, cost_price=1000)
            prod_vip = Product(
                name='VIP Check CMT', price=50000, category_id=cat.id,
                vip_tool_key='check_cmt', vip_duration_days=7,
            )
            db.session.add_all([prod_a, prod_b, prod_vip])
            db.session.flush()

            for i in range(60):
                db.session.add(AccountItem(product_id=prod_a.id, account_data=f'uid_a_{i}|pass|2fa'))
            for i in range(30):
                db.session.add(AccountItem(product_id=prod_b.id, account_data=f'mail_b_{i}|pass'))
            prod_a.sync_stock()
            prod_b.sync_stock()
            prod_vip.sync_stock()
            Setting.set_value('preorder_enabled', '1')
            Setting.set_value('preorder_min_qty', '1')
            Setting.set_value('preorder_max_qty', '100')
            db.session.commit()

            self.ids = {
                'admin': admin.id,
                'user': user.id,
                'cat': cat.id,
                'prod_a': prod_a.id,
                'prod_b': prod_b.id,
                'prod_vip': prod_vip.id,
            }

    def _login(self, client, username, password):
        html = client.get('/auth/login').get_data(as_text=True)
        csrf = _extract_csrf(html)
        resp = client.post('/auth/login', data={
            'username': username,
            'password': password,
            'csrf_token': csrf,
        }, follow_redirects=False)
        self.assertEqual(resp.status_code, 302)
        return client

    def test_pricing_engine_ranges_thresholds_and_unit_price(self):
        from models import db, Product, ProductQuantityDiscount
        from routes.discounts import calculate_product_order_pricing, get_discounted_order_total

        with self.app.app_context():
            prod_a = db.session.get(Product, self.ids['prod_a'])
            prod_b = db.session.get(Product, self.ids['prod_b'])

            # Product A (10.000đ):
            # - 5..9 SP: giảm 10% (9.000đ/SP)
            # - 10..19 SP: giá 8.000đ/SP
            # - >= 20 SP: giảm 30% (7.000đ/SP)
            db.session.add_all([
                ProductQuantityDiscount(
                    product_id=prod_a.id, min_quantity=5, max_quantity=9,
                    discount_type='percentage', discount_value=10, is_active=True,
                ),
                ProductQuantityDiscount(
                    product_id=prod_a.id, min_quantity=10, max_quantity=19,
                    discount_type='unit_price', discount_value=8000, is_active=True,
                ),
                ProductQuantityDiscount(
                    product_id=prod_a.id, min_quantity=20, max_quantity=None,
                    discount_type='percentage', discount_value=30, is_active=True,
                ),
                # Inactive rule that would be huge must be ignored
                ProductQuantityDiscount(
                    product_id=prod_a.id, min_quantity=1, max_quantity=None,
                    discount_type='percentage', discount_value=90, is_active=False,
                ),
            ])
            db.session.commit()

            # qty=4 -> no tier
            p4 = calculate_product_order_pricing(prod_a, user_id=self.ids['user'], quantity=4)
            self.assertEqual(p4['total_after_discount'], 40000)
            self.assertEqual(p4['discount_amount'], 0)
            self.assertIsNone(p4['discount_code_label'])
            self.assertIsNone(p4['discount_code_obj'])

            # qty=5 & qty=9 -> 5..9 tier (-10%)
            p5 = calculate_product_order_pricing(prod_a, user_id=self.ids['user'], quantity=5)
            self.assertEqual(p5['total_after_discount'], 45000)
            self.assertEqual(p5['discount_amount'], 5000)
            self.assertEqual(p5['discount_code_label'], 'SL 5-9')
            self.assertIsNone(p5['discount_code_obj'])

            p9 = calculate_product_order_pricing(prod_a, user_id=self.ids['user'], quantity=9)
            self.assertEqual(p9['total_after_discount'], 81000)
            self.assertEqual(p9['discount_code_label'], 'SL 5-9')

            # qty=10 & qty=19 -> 10..19 tier (fixed 8.000đ/SP)
            p10 = calculate_product_order_pricing(prod_a, user_id=self.ids['user'], quantity=10)
            self.assertEqual(p10['total_after_discount'], 80000)
            self.assertEqual(p10['discount_amount'], 20000)
            self.assertEqual(p10['unit_price_after_discount'], 8000)
            self.assertEqual(p10['discount_code_label'], 'SL 10-19')

            # qty=20 & qty=35 -> >=20 tier (-30%)
            p20 = calculate_product_order_pricing(prod_a, user_id=self.ids['user'], quantity=20)
            self.assertEqual(p20['total_after_discount'], 140000)
            self.assertEqual(p20['discount_amount'], 60000)
            self.assertEqual(p20['discount_code_label'], 'SL>=20')

            # Backwards-compatible 5-tuple helper agrees
            total, code_obj, disc_amt, before, base_u = get_discounted_order_total(
                prod_a, user_id=self.ids['user'], quantity=20
            )
            self.assertEqual((total, code_obj, disc_amt, before, base_u), (140000, None, 60000, 200000, 10000))

            # Product B is completely unaffected by Product A's rules
            pb = calculate_product_order_pricing(prod_b, user_id=self.ids['user'], quantity=20)
            self.assertEqual(pb['total_after_discount'], 100000)
            self.assertEqual(pb['discount_amount'], 0)

    def test_unit_price_never_overcharges_and_cascading_picks_best(self):
        from models import db, Product, ProductQuantityDiscount, DiscountCode
        from routes.discounts import calculate_product_order_pricing

        with self.app.app_context():
            prod_b = db.session.get(Product, self.ids['prod_b'])

            # Cascading open-ended rules + unit_price higher than current price
            db.session.add_all([
                ProductQuantityDiscount(
                    product_id=prod_b.id, min_quantity=5, max_quantity=None,
                    discount_type='unit_price', discount_value=7000, is_active=True,  # > 5000đ -> must NOT overcharge
                ),
                ProductQuantityDiscount(
                    product_id=prod_b.id, min_quantity=10, max_quantity=None,
                    discount_type='percentage', discount_value=10, is_active=True,
                ),
                ProductQuantityDiscount(
                    product_id=prod_b.id, min_quantity=20, max_quantity=None,
                    discount_type='unit_price', discount_value=3500, is_active=True,  # 30% off
                ),
            ])
            db.session.commit()

            # qty=5 -> unit_price=7000 > 5000 => 0 discount, never charges 7000
            p5 = calculate_product_order_pricing(prod_b, user_id=self.ids['user'], quantity=5)
            self.assertEqual(p5['total_after_discount'], 25000)
            self.assertEqual(p5['discount_amount'], 0)

            # qty=25 matches both >=10 (-10% = 4500/sp) and >=20 (3500/sp) -> picks 3500/sp
            p25 = calculate_product_order_pricing(prod_b, user_id=self.ids['user'], quantity=25)
            self.assertEqual(p25['total_after_discount'], 87500)
            self.assertEqual(p25['discount_code_label'], 'SL>=20')

            # Active DiscountCode (20%) vs Quantity tier (10%) at qty=10 -> DiscountCode wins
            code20 = DiscountCode(
                code='AUTO20', discount_type='percentage', discount_value=20,
                is_active=True, scope_type='all', per_user_limit=5,
            )
            db.session.add(code20)
            db.session.commit()

            p10 = calculate_product_order_pricing(prod_b, user_id=self.ids['user'], quantity=10)
            self.assertEqual(p10['total_after_discount'], 40000)
            self.assertEqual(p10['discount_code_obj'].id, code20.id)
            self.assertEqual(p10['discount_code_label'], 'AUTO20')

            # At qty=20, Quantity tier (30% -> 3500/sp) beats AUTO20 (20%) and does NOT consume code
            p20 = calculate_product_order_pricing(prod_b, user_id=self.ids['user'], quantity=20)
            self.assertEqual(p20['total_after_discount'], 70000)
            self.assertIsNone(p20['discount_code_obj'])
            self.assertEqual(p20['discount_code_label'], 'SL>=20')

    def test_admin_crud_validation_rbac_and_xss(self):
        from models import db, ProductQuantityDiscount
        prod_a_id = self.ids['prod_a']

        # 1. Non-admin cannot create
        with self.app.test_client() as user_client:
            self._login(user_client, 'buyer_qty', 'BuyerPass123!')
            user_csrf = _extract_csrf(user_client.get('/account/').get_data(as_text=True))
            r_unauth = user_client.post('/admin/discounts/quantity/create', data={
                'csrf_token': user_csrf,
                'product_id': str(prod_a_id),
                'qty_mode': 'from_up',
                'min_quantity': '5',
                'discount_type': 'percentage',
                'discount_value': '50',
                'is_active': 'on',
            }, follow_redirects=False)
            self.assertEqual(r_unauth.status_code, 302)
        with self.app.app_context():
            self.assertEqual(ProductQuantityDiscount.query.count(), 0)

        # 2. Admin validation & create
        with self.app.test_client() as admin_client:
            self._login(admin_client, 'admin_qty', 'AdminPass123!')
            csrf = _extract_csrf(admin_client.get('/admin/discounts/').get_data(as_text=True))

            invalid_payloads = [
                {'product_id': '999999', 'qty_mode': 'from_up', 'min_quantity': '5', 'discount_type': 'percentage', 'discount_value': '10'},
                {'product_id': str(prod_a_id), 'qty_mode': 'from_up', 'min_quantity': '0', 'discount_type': 'percentage', 'discount_value': '10'},
                {'product_id': str(prod_a_id), 'qty_mode': 'range', 'min_quantity': '20', 'max_quantity': '10', 'discount_type': 'percentage', 'discount_value': '10'},
                {'product_id': str(prod_a_id), 'qty_mode': 'range', 'min_quantity': '10', 'max_quantity': '', 'discount_type': 'percentage', 'discount_value': '10'},
                {'product_id': str(prod_a_id), 'qty_mode': 'from_up', 'min_quantity': '10', 'discount_type': 'percentage', 'discount_value': '101'},
                {'product_id': str(prod_a_id), 'qty_mode': 'from_up', 'min_quantity': '10', 'discount_type': 'unit_price', 'discount_value': 'NaN'},
                {'product_id': str(prod_a_id), 'qty_mode': 'from_up', 'min_quantity': '10', 'discount_type': 'unit_price', 'discount_value': '0'},
                {'product_id': str(prod_a_id), 'qty_mode': 'from_up', 'min_quantity': '10', 'discount_type': 'invalid', 'discount_value': '10'},
            ]
            for payload in invalid_payloads:
                resp = admin_client.post('/admin/discounts/quantity/create', data={**payload, 'csrf_token': csrf})
                self.assertEqual(resp.status_code, 302)
            with self.app.app_context():
                self.assertEqual(ProductQuantityDiscount.query.count(), 0)

            # Valid create (range + XSS note)
            resp = admin_client.post('/admin/discounts/quantity/create', data={
                'csrf_token': csrf,
                'product_id': str(prod_a_id),
                'qty_mode': 'range',
                'min_quantity': '10',
                'max_quantity': '25',
                'discount_type': 'unit_price',
                'discount_value': '8000',
                'note': '</script><script>alert(1)</script>',
                'is_active': 'on',
            })
            self.assertEqual(resp.status_code, 302)
            with self.app.app_context():
                rule = ProductQuantityDiscount.query.one()
                rule_id = rule.id
                self.assertEqual(rule.min_quantity, 10)
                self.assertEqual(rule.max_quantity, 25)
                self.assertEqual(rule.discount_type, 'unit_price')
                self.assertEqual(rule.discount_value, 8000)
                self.assertTrue(rule.is_active)

            # Duplicate exact range rejected
            admin_client.post('/admin/discounts/quantity/create', data={
                'csrf_token': csrf,
                'product_id': str(prod_a_id),
                'qty_mode': 'range',
                'min_quantity': '10',
                'max_quantity': '25',
                'discount_type': 'percentage',
                'discount_value': '15',
                'is_active': 'on',
            })
            with self.app.app_context():
                self.assertEqual(ProductQuantityDiscount.query.count(), 1)

            # Rendered admin page escapes XSS note cleanly
            page_html = admin_client.get('/admin/discounts/').get_data(as_text=True)
            self.assertNotIn('</script><script>alert(1)</script>', page_html)
            self.assertIn('Từ 10 – 25 SP', page_html)

        # Non-admin also blocked on update/toggle/delete
        with self.app.test_client() as user_client2:
            self._login(user_client2, 'buyer_qty', 'BuyerPass123!')
            u_csrf = _extract_csrf(user_client2.get('/account/').get_data(as_text=True))
            for ep, body in (
                (f'/admin/discounts/quantity/{rule_id}/update', {
                    'csrf_token': u_csrf, 'product_id': str(prod_a_id), 'qty_mode': 'from_up',
                    'min_quantity': '1', 'discount_type': 'percentage', 'discount_value': '99', 'is_active': 'on',
                }),
                (f'/admin/discounts/quantity/{rule_id}/toggle', {'csrf_token': u_csrf}),
                (f'/admin/discounts/quantity/{rule_id}/delete', {'csrf_token': u_csrf}),
            ):
                self.assertEqual(user_client2.post(ep, data=body, follow_redirects=False).status_code, 302)
        with self.app.app_context():
            self.assertEqual(db.session.get(ProductQuantityDiscount, rule_id).discount_value, 8000)

        # Update rule to from_up percentage, verify home cache invalidates, toggle off & delete
        with self.app.test_client() as admin_client2:
            self._login(admin_client2, 'admin_qty', 'AdminPass123!')
            csrf2 = _extract_csrf(admin_client2.get('/admin/discounts/').get_data(as_text=True))

            # Warm homepage cache before update
            home_before = admin_client2.get('/').get_data(as_text=True)
            self.assertIn('8000', home_before)

            admin_client2.post(f'/admin/discounts/quantity/{rule_id}/update', data={
                'csrf_token': csrf2,
                'product_id': str(prod_a_id),
                'qty_mode': 'from_up',
                'min_quantity': '15',
                'max_quantity': '99',  # ignored in from_up mode
                'discount_type': 'percentage',
                'discount_value': '20',
                'note': 'Giá sỉ',
                'is_active': 'on',
            })
            with self.app.app_context():
                rule = db.session.get(ProductQuantityDiscount, rule_id)
                self.assertEqual(rule.min_quantity, 15)
                self.assertIsNone(rule.max_quantity)
                self.assertEqual(rule.discount_type, 'percentage')
                self.assertEqual(rule.discount_value, 20)

            # Home & AJAX products-filter immediately reflect updated tier
            filter_json = admin_client2.get('/api/products-filter').get_json()
            self.assertTrue(filter_json['success'])
            m_f = re.search(r'<script type="application/json" id="productsPricingData">(.*?)</script>', filter_json['html'], re.S)
            self.assertIsNotNone(m_f)
            f_data = json.loads(m_f.group(1))
            self.assertEqual(f_data[str(prod_a_id)]['tiers'][0]['min'], 15)
            self.assertIsNone(f_data[str(prod_a_id)]['tiers'][0]['max'])
            self.assertEqual(f_data[str(prod_a_id)]['tiers'][0]['value'], 20)

            # Toggle off and delete
            admin_client2.post(f'/admin/discounts/quantity/{rule_id}/toggle', data={'csrf_token': csrf2})
            with self.app.app_context():
                self.assertFalse(db.session.get(ProductQuantityDiscount, rule_id).is_active)

            admin_client2.post(f'/admin/discounts/quantity/{rule_id}/delete', data={'csrf_token': csrf2})
            with self.app.app_context():
                self.assertEqual(ProductQuantityDiscount.query.count(), 0)

    def test_single_purchase_enforcement_across_web_api_preorder_and_telegram(self):
        from models import db, Product, ProductQuantityDiscount, Order, DiscountUsage, User
        from telegram_bot import services as tg_services, bot as tg_bot

        prod_a_id = self.ids['prod_a']
        prod_vip_id = self.ids['prod_vip']
        user_id = self.ids['user']

        with self.app.app_context():
            # Product A (10.000đ): mua từ 10 trở lên trong 1 lần mua -> giá 7.500đ/SP
            # Product VIP (50.000đ): mua từ 4 đến 10 tuần -> giảm 20% (40.000đ/tuần)
            db.session.add_all([
                ProductQuantityDiscount(
                    product_id=prod_a_id, min_quantity=10, max_quantity=None,
                    discount_type='unit_price', discount_value=7500, is_active=True,
                ),
                ProductQuantityDiscount(
                    product_id=prod_vip_id, min_quantity=4, max_quantity=10,
                    discount_type='percentage', discount_value=20, is_active=True,
                ),
            ])
            db.session.commit()

        with self.app.test_client() as buyer_client:
            self._login(buyer_client, 'buyer_qty', 'BuyerPass123!')
            home_html = buyer_client.get('/').get_data(as_text=True)
            csrf = _extract_csrf(home_html)

            # Homepage renders badge + JSON pricing tiers
            self.assertIn('Mua nhiều giảm thêm', home_html)
            m = re.search(r'<script type="application/json" id="productsPricingData">(.*?)</script>', home_html, re.S)
            self.assertIsNotNone(m)
            pricing_json = json.loads(m.group(1))
            self.assertEqual(pricing_json[str(prod_a_id)]['tiers'][0]['min'], 10)
            self.assertEqual(pricing_json[str(prod_a_id)]['tiers'][0]['value'], 7500)

            # Product detail page renders tier chips
            detail_html = buyer_client.get(f'/products/{prod_a_id}').get_data(as_text=True)
            self.assertIn('Từ 10 SP trở lên', detail_html)
            self.assertIn('7.500đ/SP', detail_html)

            # 1) Single-purchase check: buying 5 twice via API does NOT trigger >= 10 tier
            r1 = buyer_client.post('/api/orders', json={'product_id': prod_a_id, 'quantity': 5}, headers={'X-CSRFToken': csrf})
            self.assertEqual(r1.status_code, 201, r1.get_json())
            self.assertEqual(r1.get_json()['data']['total_amount'], 50000)

            r2 = buyer_client.post('/api/orders', json={'product_id': prod_a_id, 'quantity': 5}, headers={'X-CSRFToken': csrf})
            self.assertEqual(r2.status_code, 201, r2.get_json())
            self.assertEqual(r2.get_json()['data']['total_amount'], 50000)

            # 2) Buying 10 in ONE purchase via API triggers 7.500đ/SP -> 75.000đ (saved 25.000đ), 0 DiscountUsage rows
            r3 = buyer_client.post('/api/orders', json={'product_id': prod_a_id, 'quantity': 10}, headers={'X-CSRFToken': csrf})
            self.assertEqual(r3.status_code, 201, r3.get_json())
            self.assertEqual(r3.get_json()['data']['total_amount'], 75000)
            with self.app.app_context():
                o3 = db.session.get(Order, r3.get_json()['data']['order_id'])
                self.assertEqual(o3.discount_code, 'SL>=10')
                self.assertEqual(o3.discount_amount, 25000)
                self.assertEqual(o3.total_before_discount, 100000)
                self.assertEqual(DiscountUsage.query.count(), 0)

            # 3) Web buy form on Product A with qty=12 -> 12 * 7.500 = 90.000đ
            r_web = buyer_client.post(f'/products/{prod_a_id}/buy', data={
                'csrf_token': csrf,
                'quantity': '12',
            }, follow_redirects=False)
            self.assertEqual(r_web.status_code, 302)
            with self.app.app_context():
                o_web = Order.query.order_by(Order.id.desc()).first()
                self.assertEqual(o_web.total_amount, 90000)
                self.assertEqual(o_web.discount_code, 'SL>=10')
                self.assertEqual(o_web.discount_amount, 30000)

            # 4) VIP tool API purchase with qty=4 (in range 4..10 -> -20%): 200.000 -> 160.000đ
            r_vip = buyer_client.post('/api/orders', json={'product_id': prod_vip_id, 'quantity': 4}, headers={'X-CSRFToken': csrf})
            self.assertEqual(r_vip.status_code, 200, r_vip.get_json())
            self.assertEqual(r_vip.get_json()['data']['total_amount'], 160000)
            with self.app.app_context():
                o_vip = db.session.get(Order, r_vip.get_json()['data']['order_id'])
                self.assertEqual(o_vip.discount_code, 'SL 4-10')
                self.assertEqual(o_vip.discount_amount, 40000)

            # 5) Balance remaining = 500.000 - 50.000 - 50.000 - 75.000 - 90.000 - 160.000 = 75.000đ
            # Buyer has EXACTLY 75.000đ (< 100.000đ original!) and buys 10 via Telegram service -> succeeds!
            with self.app.app_context():
                buyer = db.session.get(User, user_id)
                prod_a = db.session.get(Product, prod_a_id)
                self.assertEqual(buyer.balance, 75000)
                self.assertTrue(tg_services._has_discounts())
                ok, _, q = tg_services.price_quote(prod_a, buyer, 10)
                self.assertTrue(ok)
                self.assertEqual(q['total'], 75000)
                self.assertEqual(q['code'], 'SL>=10')
                self.assertIsNone(q['obj'])

                tg_res = tg_services.purchase(buyer, prod_a.id, 10)
                self.assertTrue(tg_res['ok'], tg_res)
                self.assertEqual(tg_res['total'], 75000)
                self.assertEqual(tg_res['balance'], 0)

                # Telegram product text shows tiers
                from types import SimpleNamespace
                fake_ctx = SimpleNamespace(user=buyer)
                prod_dict = tg_services.catalog()['prods'][prod_a.id]
                text = tg_bot._product_text(fake_ctx, prod_dict, 10)
                self.assertIn('Ưu đãi theo số lượng', text)
                self.assertIn('Từ 10 SP trở lên', text)
                self.assertIn('7.500đ/SP', text)

                # 6) Top up for preorder test
                buyer.balance = 100000
                db.session.commit()

            r_pre = buyer_client.post(f'/products/{prod_a_id}/preorder', data={
                'csrf_token': csrf,
                'quantity': '10',
            }, follow_redirects=False)
            self.assertEqual(r_pre.status_code, 302)
            with self.app.app_context():
                o_pre = Order.query.filter_by(is_preorder=True).order_by(Order.id.desc()).first()
                self.assertIsNotNone(o_pre)
                self.assertEqual(o_pre.total_amount, 75000)
                self.assertEqual(o_pre.discount_code, 'SL>=10')
                self.assertEqual(o_pre.discount_amount, 25000)

    def test_category_scope_applies_to_all_products_web_api_and_telegram(self):
        from types import SimpleNamespace
        from models import db, Category, Product, AccountItem, ProductQuantityDiscount, User
        from routes.discounts import calculate_product_order_pricing
        from telegram_bot import services as tg_services, bot as tg_bot

        cat_id = self.ids['cat']
        prod_a_id = self.ids['prod_a']
        prod_b_id = self.ids['prod_b']
        user_id = self.ids['user']

        with self.app.app_context():
            other_cat = Category(name='TikTok')
            db.session.add(other_cat)
            db.session.flush()
            prod_other = Product(name='TikTok Acc', price=8000, category_id=other_cat.id, cost_price=2000)
            db.session.add(prod_other)
            db.session.flush()
            for i in range(15):
                db.session.add(AccountItem(product_id=prod_other.id, account_data=f'tt_{i}|pass'))
            prod_other.sync_stock()
            db.session.commit()
            prod_other_id = prod_other.id

        # 1. Admin creates category-wide quantity discount (>= 5 SP -> -20%)
        with self.app.test_client() as admin_client:
            self._login(admin_client, 'admin_qty', 'AdminPass123!')
            csrf = _extract_csrf(admin_client.get('/admin/discounts/').get_data(as_text=True))

            # Invalid category rejected
            admin_client.post('/admin/discounts/quantity/create', data={
                'csrf_token': csrf, 'scope_type': 'category', 'category_id': '999999',
                'qty_mode': 'from_up', 'min_quantity': '5', 'discount_type': 'percentage',
                'discount_value': '20', 'is_active': 'on',
            })
            with self.app.app_context():
                self.assertEqual(ProductQuantityDiscount.query.count(), 0)

            # Valid category rule
            resp = admin_client.post('/admin/discounts/quantity/create', data={
                'csrf_token': csrf, 'scope_type': 'category', 'category_id': str(cat_id),
                'qty_mode': 'from_up', 'min_quantity': '5', 'discount_type': 'percentage',
                'discount_value': '20', 'note': 'Giá sỉ danh mục FB', 'is_active': 'on',
            })
            self.assertEqual(resp.status_code, 302)

            # Duplicate exact range on same category rejected
            admin_client.post('/admin/discounts/quantity/create', data={
                'csrf_token': csrf, 'scope_type': 'category', 'category_id': str(cat_id),
                'qty_mode': 'from_up', 'min_quantity': '5', 'discount_type': 'percentage',
                'discount_value': '25', 'is_active': 'on',
            })
            with self.app.app_context():
                rule = ProductQuantityDiscount.query.one()
                rule_id = rule.id
                self.assertIsNone(rule.product_id)
                self.assertEqual(rule.category_id, cat_id)
                self.assertTrue(rule.is_category_scope)

            admin_html = admin_client.get('/admin/discounts/').get_data(as_text=True)
            self.assertIn('Danh mục', admin_html)
            self.assertIn('Facebook', admin_html)
            self.assertIn('Áp dụng mọi sản phẩm trong danh mục', admin_html)

            # New product added later to the same category automatically inherits the rule
            with self.app.app_context():
                prod_new = Product(name='Clone FB New', price=20000, category_id=cat_id, cost_price=5000)
                db.session.add(prod_new)
                db.session.flush()
                for i in range(10):
                    db.session.add(AccountItem(product_id=prod_new.id, account_data=f'new_{i}|pass'))
                prod_new.sync_stock()
                # Also add a stronger product-specific rule on prod_a (>= 10 -> -35%)
                db.session.add(ProductQuantityDiscount(
                    product_id=prod_a_id, min_quantity=10, max_quantity=None,
                    discount_type='percentage', discount_value=35, is_active=True,
                ))
                db.session.commit()
                prod_new_id = prod_new.id

        # 2. Verify pricing across prod_a, prod_b, prod_new (affected) and prod_other (unaffected)
        with self.app.app_context():
            pa = db.session.get(Product, prod_a_id)
            pb = db.session.get(Product, prod_b_id)
            pn = db.session.get(Product, prod_new_id)
            po = db.session.get(Product, prod_other_id)

            # prod_a: qty=5 -> category -20%; qty=10 -> product-specific -35%
            self.assertEqual(calculate_product_order_pricing(pa, user_id=user_id, quantity=5)['total_after_discount'], 40000)
            self.assertEqual(calculate_product_order_pricing(pa, user_id=user_id, quantity=10)['total_after_discount'], 65000)
            # prod_b & prod_new inherit category -20% at qty=5
            self.assertEqual(calculate_product_order_pricing(pb, user_id=user_id, quantity=5)['total_after_discount'], 20000)
            self.assertEqual(calculate_product_order_pricing(pn, user_id=user_id, quantity=5)['total_after_discount'], 80000)
            # prod_other in TikTok category is unaffected
            self.assertEqual(calculate_product_order_pricing(po, user_id=user_id, quantity=10)['discount_amount'], 0)

            # Telegram bot shows category tier & applies discount
            buyer = db.session.get(User, user_id)
            self.assertEqual(len(tg_services.quantity_discounts_for_product(prod_b_id)), 1)
            self.assertEqual(len(tg_services.quantity_discounts_for_product(prod_new_id)), 1)
            self.assertEqual(len(tg_services.quantity_discounts_for_product(prod_other_id)), 0)
            ok, _, q = tg_services.price_quote(pn, buyer, 5)
            self.assertTrue(ok)
            self.assertEqual(q['total'], 80000)
            prod_dict = tg_services.catalog()['prods'][prod_new_id]
            bot_text = tg_bot._product_text(SimpleNamespace(user=buyer), prod_dict, 10)
            self.assertIn('Từ 5 SP trở lên', bot_text)
            self.assertIn('giảm 20%', bot_text)

        # 3. Verify homepage JSON, product detail page, and real API purchase
        with self.app.test_client() as buyer_client:
            self._login(buyer_client, 'buyer_qty', 'BuyerPass123!')
            home_html = buyer_client.get('/').get_data(as_text=True)
            csrf = _extract_csrf(home_html)
            m = re.search(r'<script type="application/json" id="productsPricingData">(.*?)</script>', home_html, re.S)
            self.assertIsNotNone(m)
            pdata = json.loads(m.group(1))
            self.assertEqual(pdata[str(prod_b_id)]['tiers'][0]['value'], 20)
            self.assertEqual(pdata[str(prod_new_id)]['tiers'][0]['value'], 20)
            self.assertEqual(pdata[str(prod_other_id)]['tiers'], [])

            detail_html = buyer_client.get(f'/products/{prod_new_id}').get_data(as_text=True)
            self.assertIn('Từ 5 SP trở lên', detail_html)
            self.assertIn('Giảm 20%', detail_html)

            r_cat = buyer_client.post('/api/orders', json={'product_id': prod_b_id, 'quantity': 5}, headers={'X-CSRFToken': csrf})
            self.assertEqual(r_cat.status_code, 201, r_cat.get_json())
            self.assertEqual(r_cat.get_json()['data']['total_amount'], 20000)

            r_other = buyer_client.post('/api/orders', json={'product_id': prod_other_id, 'quantity': 5}, headers={'X-CSRFToken': csrf})
            self.assertEqual(r_other.status_code, 201, r_other.get_json())
            self.assertEqual(r_other.get_json()['data']['total_amount'], 40000)

        # 4. Admin updates category rule -> toggle off -> delete
        with self.app.test_client() as admin_client2:
            self._login(admin_client2, 'admin_qty', 'AdminPass123!')
            csrf2 = _extract_csrf(admin_client2.get('/admin/discounts/').get_data(as_text=True))
            admin_client2.post(f'/admin/discounts/quantity/{rule_id}/update', data={
                'csrf_token': csrf2, 'scope_type': 'category', 'category_id': str(cat_id),
                'qty_mode': 'from_up', 'min_quantity': '5', 'discount_type': 'unit_price',
                'discount_value': '4000', 'is_active': 'on',
            })
            with self.app.app_context():
                r_upd = db.session.get(ProductQuantityDiscount, rule_id)
                self.assertEqual(r_upd.discount_type, 'unit_price')
                self.assertEqual(r_upd.discount_value, 4000)
                self.assertIsNone(r_upd.product_id)
                self.assertEqual(r_upd.category_id, cat_id)

            admin_client2.post(f'/admin/discounts/quantity/{rule_id}/toggle', data={'csrf_token': csrf2})
            with self.app.app_context():
                self.assertFalse(db.session.get(ProductQuantityDiscount, rule_id).is_active)

            admin_client2.post(f'/admin/discounts/quantity/{rule_id}/delete', data={'csrf_token': csrf2})
            with self.app.app_context():
                self.assertIsNone(db.session.get(ProductQuantityDiscount, rule_id))

    def test_storefront_promo_card_renders_dynamic_tiers_without_hardcoding(self):
        from models import db, Product, ProductQuantityDiscount, User
        from routes.main import invalidate_home_cache

        prod_a_id = self.ids['prod_a']
        prod_b_id = self.ids['prod_b']
        cat_id = self.ids['cat']

        with self.app.app_context():
            pa = db.session.get(Product, prod_a_id)
            pa.price = 80
            pb = db.session.get(Product, prod_b_id)
            pb.price = 1100
            db.session.add_all([
                ProductQuantityDiscount(
                    product_id=prod_a_id,
                    min_quantity=5000,
                    max_quantity=None,
                    discount_type='unit_price',
                    discount_value=66,
                    is_active=True,
                ),
                ProductQuantityDiscount(
                    product_id=prod_b_id,
                    min_quantity=100,
                    max_quantity=499,
                    discount_type='percentage',
                    discount_value=10,
                    is_active=True,
                ),
            ])
            db.session.commit()
            invalidate_home_cache()

        with self.app.test_client() as client:
            html = client.get('/').get_data(as_text=True)
            self.assertIn('product-promo-card', html)
            self.assertIn('Đang ưu đãi', html)
            self.assertIn('Từ 5k', html)
            self.assertIn('66đ', html)
            self.assertIn('-18%', html)
            self.assertIn('100–499', html)
            self.assertIn('990đ', html)
            self.assertIn('-10%', html)

            # Filter API returns the exact same dynamic promo card markup
            filt = client.get(f'/api/products-filter?category={cat_id}').get_json()
            self.assertTrue(filt['success'])
            self.assertIn('Từ 5k', filt['html'])
            self.assertIn('66đ', filt['html'])

            # Updating the rule dynamically updates storefront display (nothing hardcoded)
            with self.app.app_context():
                rule_a = ProductQuantityDiscount.query.filter_by(product_id=prod_a_id).one()
                rule_a.min_quantity = 2000
                rule_a.discount_value = 70
                db.session.commit()
                invalidate_home_cache()

            html2 = client.get('/').get_data(as_text=True)
            self.assertIn('Từ 2k', html2)
            self.assertIn('70đ', html2)
            self.assertNotIn('Từ 5k', html2)
            self.assertNotIn('66đ', html2)

            # If user's personal discount already beats the bulk unit_price, skip non-saving tier
            with self.app.app_context():
                buyer = db.session.get(User, self.ids['user'])
                buyer.discount_percent = 50  # 80 -> 40đ (< 70đ tier)
                db.session.commit()
            self._login(client, 'buyer_qty', 'BuyerPass123!')
            buyer_html = client.get('/').get_data(as_text=True)
            m = re.search(r'<script type="application/json" id="productsPricingData">(.*?)</script>', buyer_html, re.S)
            self.assertIsNotNone(m)
            pdata = json.loads(m.group(1))
            self.assertEqual(pdata[str(prod_a_id)]['promo_tiers'], [])
            # Percentage tier on prod_b still saves 10% on top of buyer's 50% (550 -> 495đ)
            self.assertEqual(pdata[str(prod_b_id)]['promo_tiers'][0]['unit_price'], 495)

    def test_touching_boundaries_normalized_and_four_tiers_displayed(self):
        from models import db, Product, ProductQuantityDiscount
        from routes.discounts import calculate_product_order_pricing
        from routes.main import invalidate_home_cache
        from telegram_bot import services as tg_services

        prod_a_id = self.ids['prod_a']
        prod_b_id = self.ids['prod_b']
        user_id = self.ids['user']

        with self.app.app_context():
            pa = db.session.get(Product, prod_a_id)
            pa.price = 80
            # Seed raw touching boundaries directly in DB (as already configured by admin):
            # 5000-10000 (66đ), 10000-20000 (62đ), 20000-50000 (60đ), >=50000 (55đ)
            db.session.add_all([
                ProductQuantityDiscount(
                    product_id=prod_a_id, min_quantity=5000, max_quantity=10000,
                    discount_type='unit_price', discount_value=66, is_active=True,
                ),
                ProductQuantityDiscount(
                    product_id=prod_a_id, min_quantity=10000, max_quantity=20000,
                    discount_type='unit_price', discount_value=62, is_active=True,
                ),
                ProductQuantityDiscount(
                    product_id=prod_a_id, min_quantity=20000, max_quantity=50000,
                    discount_type='unit_price', discount_value=60, is_active=True,
                ),
                ProductQuantityDiscount(
                    product_id=prod_a_id, min_quantity=50000, max_quantity=None,
                    discount_type='unit_price', discount_value=55, is_active=True,
                ),
            ])
            # Also seed a deliberate reversed-value boundary on prod_b (1000đ):
            # 5..10 -> 500đ (stronger), 10..20 -> 700đ (weaker) -> qty=10 MUST still belong to 10..20!
            pb = db.session.get(Product, prod_b_id)
            pb.price = 1000
            db.session.add_all([
                ProductQuantityDiscount(
                    product_id=prod_b_id, min_quantity=5, max_quantity=10,
                    discount_type='unit_price', discount_value=500, is_active=True,
                ),
                ProductQuantityDiscount(
                    product_id=prod_b_id, min_quantity=10, max_quantity=20,
                    discount_type='unit_price', discount_value=700, is_active=True,
                ),
            ])
            db.session.commit()
            invalidate_home_cache()

            # Check exact boundary ownership on prod_a
            self.assertEqual(calculate_product_order_pricing(pa, user_id=user_id, quantity=4999)['discount_amount'], 0)
            p5000 = calculate_product_order_pricing(pa, user_id=user_id, quantity=5000)
            self.assertEqual(p5000['unit_price_after_discount'], 66)
            self.assertEqual(p5000['discount_code_label'], 'SL 5000-9999')
            p9999 = calculate_product_order_pricing(pa, user_id=user_id, quantity=9999)
            self.assertEqual(p9999['unit_price_after_discount'], 66)
            self.assertEqual(p9999['discount_code_label'], 'SL 5000-9999')

            p10000 = calculate_product_order_pricing(pa, user_id=user_id, quantity=10000)
            self.assertEqual(p10000['unit_price_after_discount'], 62)
            self.assertEqual(p10000['discount_code_label'], 'SL 10000-19999')

            p20000 = calculate_product_order_pricing(pa, user_id=user_id, quantity=20000)
            self.assertEqual(p20000['unit_price_after_discount'], 60)
            self.assertEqual(p20000['discount_code_label'], 'SL 20000-49999')

            p50000 = calculate_product_order_pricing(pa, user_id=user_id, quantity=50000)
            self.assertEqual(p50000['unit_price_after_discount'], 55)
            self.assertEqual(p50000['discount_code_label'], 'SL>=50000')

            # Boundary ownership even when lower tier has stronger discount (prod_b at qty=9 vs qty=10)
            pb9 = calculate_product_order_pricing(pb, user_id=user_id, quantity=9)
            self.assertEqual(pb9['unit_price_after_discount'], 500)
            self.assertEqual(pb9['discount_code_label'], 'SL 5-9')
            pb10 = calculate_product_order_pricing(pb, user_id=user_id, quantity=10)
            self.assertEqual(pb10['unit_price_after_discount'], 700)
            self.assertEqual(pb10['discount_code_label'], 'SL 10-20')

            # Telegram bot normalized tier max values agree
            tg_tiers = tg_services.quantity_discounts_for_product(prod_a_id)
            self.assertEqual([(t['min'], t['max']) for t in tg_tiers], [
                (5000, 9999), (10000, 19999), (20000, 49999), (50000, None),
            ])

        # Storefront renders ALL 4 tiers cleanly with uniform "Từ ..." labels + exact tooltips + detail page agrees
        with self.app.test_client() as client:
            html = client.get('/').get_data(as_text=True)
            self.assertIn('data-tier-count="4"', html)
            for label in ('Từ 5k', 'Từ 10k', 'Từ 20k', 'Từ 50k'):
                self.assertIn(label, html)
            self.assertNotIn('&lt;', html.split('product-promo-card', 1)[1].split('</div>\n                </div>', 1)[0])
            for exact_tip in ('5.000–9.999', '10.000–19.999', '20.000–49.999', 'từ 50.000'):
                self.assertIn(exact_tip, html)
            for price_txt in ('66đ', '62đ', '60đ', '55đ'):
                self.assertIn(price_txt, html)
            self.assertNotIn('mức ưu đãi khác', html)

            detail_html = client.get(f'/products/{prod_a_id}').get_data(as_text=True)
            self.assertIn('Từ 5000 – 9999 SP', detail_html)
            self.assertIn('Từ 10000 – 19999 SP', detail_html)
            self.assertIn('Từ 20000 – 49999 SP', detail_html)
            self.assertIn('Từ 50000 SP trở lên', detail_html)

            # Adding a 5th tier keeps storefront capped at 4 + "+1 mức ưu đãi khác"
            with self.app.app_context():
                db.session.add(ProductQuantityDiscount(
                    product_id=prod_a_id, min_quantity=100000, max_quantity=None,
                    discount_type='unit_price', discount_value=50, is_active=True,
                ))
                db.session.commit()
                invalidate_home_cache()
            html5 = client.get('/').get_data(as_text=True)
            self.assertIn('+1 mức ưu đãi khác', html5)

    def test_admin_auto_splits_touching_endpoints_and_blocks_interior_overlap(self):
        from models import db, ProductQuantityDiscount

        prod_a_id = self.ids['prod_a']
        prod_b_id = self.ids['prod_b']

        with self.app.test_client() as admin_client:
            self._login(admin_client, 'admin_qty', 'AdminPass123!')
            csrf = _extract_csrf(admin_client.get('/admin/discounts/').get_data(as_text=True))

            # Sequential ascending creation with touching endpoints:
            # 5000-10000 -> 10000-20000 -> 20000-50000 -> >=50000
            for mode, mn, mx, val in [
                ('range', '5000', '10000', '10'),
                ('range', '10000', '20000', '15'),
                ('range', '20000', '50000', '20'),
                ('from_up', '50000', '', '25'),
            ]:
                resp = admin_client.post('/admin/discounts/quantity/create', data={
                    'csrf_token': csrf, 'product_id': str(prod_a_id),
                    'qty_mode': mode, 'min_quantity': mn, 'max_quantity': mx,
                    'discount_type': 'percentage', 'discount_value': val, 'is_active': 'on',
                })
                self.assertEqual(resp.status_code, 302)

            with self.app.app_context():
                rules = ProductQuantityDiscount.query.filter_by(product_id=prod_a_id).order_by(
                    ProductQuantityDiscount.min_quantity.asc()
                ).all()
                self.assertEqual([(r.min_quantity, r.max_quantity) for r in rules], [
                    (5000, 9999), (10000, 19999), (20000, 49999), (50000, None),
                ])

            # Strict interior overlap (8000-15000) MUST be rejected
            admin_client.post('/admin/discounts/quantity/create', data={
                'csrf_token': csrf, 'product_id': str(prod_a_id),
                'qty_mode': 'range', 'min_quantity': '8000', 'max_quantity': '15000',
                'discount_type': 'percentage', 'discount_value': '12', 'is_active': 'on',
            })
            with self.app.app_context():
                self.assertEqual(ProductQuantityDiscount.query.filter_by(product_id=prod_a_id).count(), 4)

            # Reverse-order creation: 10000-20000 first, then 5000-10000 -> new rule auto-saved as 5000-9999
            admin_client.post('/admin/discounts/quantity/create', data={
                'csrf_token': csrf, 'product_id': str(prod_b_id),
                'qty_mode': 'range', 'min_quantity': '10000', 'max_quantity': '20000',
                'discount_type': 'percentage', 'discount_value': '15', 'is_active': 'on',
            })
            admin_client.post('/admin/discounts/quantity/create', data={
                'csrf_token': csrf, 'product_id': str(prod_b_id),
                'qty_mode': 'range', 'min_quantity': '5000', 'max_quantity': '10000',
                'discount_type': 'percentage', 'discount_value': '10', 'is_active': 'on',
            })
            with self.app.app_context():
                rules_b = ProductQuantityDiscount.query.filter_by(product_id=prod_b_id).order_by(
                    ProductQuantityDiscount.min_quantity.asc()
                ).all()
                self.assertEqual([(r.min_quantity, r.max_quantity) for r in rules_b], [
                    (5000, 9999), (10000, 20000),
                ])


if __name__ == '__main__':
    unittest.main()
