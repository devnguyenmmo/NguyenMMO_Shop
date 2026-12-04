"""Tests for homepage batching, short-TTL storefront cache, invalidation on commit, and zero user leakage."""

import importlib.util
import os
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
import threading
import time
from unittest.mock import patch
from sqlalchemy import event

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

_DB_FD, _DB_PATH = tempfile.mkstemp(suffix='.db')
os.close(_DB_FD)
os.environ['DATABASE_URL'] = f'sqlite:///{_DB_PATH}'
os.environ.setdefault('SECRET_KEY', 'test-secret-home-cache')


class HomeCacheAndIsolationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._fd, cls._db_path = tempfile.mkstemp(suffix='.db')
        os.close(cls._fd)
        cls._prev_db = os.environ.get('DATABASE_URL')
        os.environ['DATABASE_URL'] = f'sqlite:///{cls._db_path}'
        spec = importlib.util.spec_from_file_location('shop_app_home_cache', os.path.join(ROOT, 'app.py'))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        from models import db
        cls.db = db
        cls.app = module.create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, RATE_LIMIT_ENABLED=False)
        assert cls.app.config['SQLALCHEMY_DATABASE_URI'].startswith('sqlite:')
        with cls.app.app_context():
            db.create_all()

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            cls.db.session.remove()
            cls.db.engine.dispose()
        try:
            os.unlink(cls._db_path)
        except OSError:
            pass

    def setUp(self):
        from models import (
            db, User, Category, Product, AccountItem, PrivateAccountDelivery,
            Order, OrderItem, WalletTransaction, UserProductPrice, DiscountCode, Setting,
        )
        from routes.main import invalidate_home_cache
        with self.app.app_context():
            # Login also writes audit rows; clear every dependent table in this test DB.
            for table in reversed(db.metadata.sorted_tables):
                db.session.execute(table.delete())
            db.session.commit()
            invalidate_home_cache()

            admin = User(username='admin_root', email='admin@test.local', role='admin', is_active=True, balance=0)
            admin.set_password('Admin12345!')
            u1 = User(username='alice_secret', email='alice@test.local', role='user', is_active=True, balance=50000, discount_percent=10)
            u1.set_password('Pass12345!')
            u2 = User(username='bob_viewer', email='bob@test.local', role='user', is_active=True, balance=10000, discount_percent=0)
            u2.set_password('Pass12345!')
            db.session.add_all([admin, u1, u2])
            db.session.flush()

            cat_pub = Category(name='Tài khoản chung', private_user_enabled=False)
            cat_priv = Category(name='Kho riêng tư', private_user_enabled=True)
            db.session.add_all([cat_pub, cat_priv])
            db.session.flush()

            p_norm = Product(name='Clone FB Việt', price=10000, category_id=cat_pub.id)
            p_priv = Product(name='Mail Cổ Private', price=20000, category_id=cat_priv.id)
            p_vip = Product(name='VIP Check CMT', price=50000, category_id=cat_pub.id, vip_tool_key='check_cmt', vip_duration_days=7)
            db.session.add_all([p_norm, p_priv, p_vip])
            db.session.flush()

            db.session.add_all([
                AccountItem(product_id=p_norm.id, account_data='n1|p1', is_sold=False),
                AccountItem(product_id=p_norm.id, account_data='n2|p2', is_sold=False),
                AccountItem(product_id=p_norm.id, account_data='n3|p3', is_sold=True),
            ])
            a_priv1 = AccountItem(product_id=p_priv.id, account_data='priv1|p1', is_sold=False)
            a_priv2 = AccountItem(product_id=p_priv.id, account_data='priv2|p2', is_sold=False)
            db.session.add_all([a_priv1, a_priv2])
            db.session.flush()

            # Alice bought 1 private account -> Alice sees stock 1, Bob & anonymous see stock 2
            order = Order(user_id=u1.id, total_amount=18000, status='completed')
            db.session.add(order)
            db.session.flush()
            oi = OrderItem(order_id=order.id, product_id=p_priv.id, product_name=p_priv.name, quantity=1, price_at_purchase=18000)
            db.session.add(oi)
            db.session.flush()
            db.session.add(PrivateAccountDelivery(
                user_id=u1.id, order_item_id=oi.id, product_id=p_priv.id,
                account_item_id=a_priv1.id, account_data=a_priv1.account_data,
            ))

            # Custom 50% discount for Alice on p_norm (10.000 -> 5.000), while Bob sees 10.000
            db.session.add(UserProductPrice(user_id=u1.id, product_id=p_norm.id, discount_percent=50))
            Setting.set_value(f'vip_stock_limit:{p_vip.id}', '7')

            db.session.add(WalletTransaction(
                user_id=u1.id, amount=100000, description='NAPTEST01', status='completed', credited=True,
            ))
            db.session.commit()

            self.ids = {
                'p_norm': p_norm.id,
                'p_priv': p_priv.id,
                'p_vip': p_vip.id,
            }

    def test_private_stock_custom_prices_and_masked_usernames_never_leak(self):
        # 1. Anonymous request warms public cache
        with self.app.test_client() as anon:
            r_anon = anon.get('/')
            self.assertEqual(r_anon.status_code, 200)
            html_anon = r_anon.get_data(as_text=True)
            self.assertIn('ali***', html_anon)
            self.assertNotIn('alice_secret', html_anon)
            stock_anon = anon.get(
                f"/api/products-stock?ids={self.ids['p_norm']},{self.ids['p_priv']},{self.ids['p_vip']}"
            ).get_json()['stocks']
            self.assertEqual(stock_anon[str(self.ids['p_norm'])], 2)
            self.assertEqual(stock_anon[str(self.ids['p_priv'])], 2)
            self.assertEqual(stock_anon[str(self.ids['p_vip'])], 7)

        # 2. Alice sees her custom 5.000 price and private stock = 1, balance 50.000đ
        with self.app.test_client() as alice_client:
            alice_client.post('/auth/login', data={'username': 'alice_secret', 'password': 'Pass12345!'})
            html_alice = alice_client.get('/').get_data(as_text=True)
            self.assertIn('5.000', html_alice)
            self.assertIn('50.000đ', html_alice)
            stock_alice = alice_client.get(f"/api/products-stock?ids={self.ids['p_priv']}").get_json()['stocks']
            self.assertEqual(stock_alice[str(self.ids['p_priv'])], 1)

        # 3. Bob immediately after Alice still sees full price 10.000, private stock = 2, balance 10.000đ, masked usernames
        with self.app.test_client() as bob_client:
            bob_client.post('/auth/login', data={'username': 'bob_viewer', 'password': 'Pass12345!'})
            html_bob = bob_client.get('/').get_data(as_text=True)
            self.assertNotIn('50.000đ', html_bob)
            self.assertIn('10.000đ', html_bob)
            self.assertNotIn('alice_secret', html_bob)
            stock_bob = bob_client.get(f"/api/products-stock?ids={self.ids['p_priv']}").get_json()['stocks']
            self.assertEqual(stock_bob[str(self.ids['p_priv'])], 2)

        # 4. Admin sees unmasked usernames in recent activity, and public cache remains masked
        with self.app.test_client() as admin_client:
            admin_client.post('/auth/login', data={'username': 'admin_root', 'password': 'Admin12345!'})
            act_admin = admin_client.get('/api/recent-activity').get_json()['html']
            self.assertIn('alice_secret', act_admin)

        with self.app.test_client() as anon2:
            act_anon = anon2.get('/api/recent-activity').get_json()['html']
            self.assertIn('ali***', act_anon)
            self.assertNotIn('alice_secret', act_anon)

    def test_db_commit_immediately_invalidates_cached_catalog_and_stock(self):
        from models import db, AccountItem
        with self.app.test_client() as c:
            s1 = c.get(f"/api/products-stock?ids={self.ids['p_norm']}").get_json()['stocks']
            self.assertEqual(s1[str(self.ids['p_norm'])], 2)

            with self.app.app_context():
                acc = AccountItem.query.filter_by(product_id=self.ids['p_norm'], is_sold=False).first()
                acc.is_sold = True
                db.session.commit()

            s2 = c.get(f"/api/products-stock?ids={self.ids['p_norm']}").get_json()['stocks']
            self.assertEqual(s2[str(self.ids['p_norm'])], 1)

    def test_stock_refresh_uses_one_query_and_no_price_queries(self):
        from models import db
        from routes.main import invalidate_home_cache
        with self.app.app_context():
            engine = db.engine
        queries = []
        def record(conn, cursor, statement, parameters, context, executemany):
            queries.append(statement)
        event.listen(engine, 'before_cursor_execute', record)
        try:
            invalidate_home_cache()
            with self.app.test_client() as client:
                path = f"/api/products-stock?ids={self.ids['p_norm']},{self.ids['p_priv']}"
                first = client.get(path)
                self.assertEqual(first.status_code, 200)
                self.assertEqual(len(queries), 1)
                self.assertNotIn('discount_codes', queries[0])
                self.assertNotIn('user_product_prices', queries[0])
                self.assertEqual(client.get(path).get_json(), first.get_json())
                self.assertEqual(len(queries), 1)
        finally:
            event.remove(engine, 'before_cursor_execute', record)

    def test_expired_display_returns_promptly_and_starts_only_one_refresh(self):
        from routes.main import _home_cache, _serialize_refresh
        started, release = threading.Event(), threading.Event()
        calls = []

        @_serialize_refresh('stocks')
        def slow_refresh():
            calls.append(1)
            started.set()
            release.wait(5)
            return {'fresh': True}

        old = {'old': True}
        with self.app.app_context():
            _home_cache['stocks'] = (_home_cache['version'], time.monotonic() - 1, old)
            real_thread = threading.Thread
            workers = []

            def make_thread(**kwargs):
                thread = real_thread(**kwargs)
                workers.append(thread)
                return thread

            try:
                with patch('routes.main.threading.Thread', side_effect=make_thread):
                    self.assertIs(slow_refresh(), old)
                    self.assertTrue(started.wait(2))
                    self.assertIs(slow_refresh(), old)
                    self.assertEqual(len(calls), 1)
            finally:
                release.set()
                for worker in workers:
                    worker.join(5)
                _home_cache['stocks'] = None

    def test_display_grace_is_bounded_and_write_invalidation_discards_old_data(self):
        from routes.main import _home_cache, _serialize_refresh, invalidate_home_cache
        calls = []

        @_serialize_refresh('stocks')
        def refresh():
            calls.append(1)
            return 'fresh'

        with self.app.app_context():
            _home_cache['stocks'] = (_home_cache['version'], time.monotonic() - 31, 'old')
            self.assertEqual(refresh(), 'fresh')
            _home_cache['stocks'] = (_home_cache['version'], time.monotonic() - 1, 'old')
            invalidate_home_cache()
            self.assertEqual(refresh(), 'fresh')
            self.assertEqual(len(calls), 2)

    def test_telegram_profile_update_does_not_evict_storefront(self):
        from models import db, User
        from telegram_bot.models import TelegramLink
        from routes.main import _home_cache, _snapshot_public_stocks
        with self.app.app_context():
            user = User.query.filter_by(username='alice_secret').one()
            link = TelegramLink(telegram_id=987654321, user_id=user.id, first_name='Before')
            db.session.add(link)
            db.session.commit()
            snapshot = _snapshot_public_stocks()
            version = _home_cache['version']
            link.first_name = 'After'
            db.session.commit()
            self.assertEqual(_home_cache['version'], version)
            self.assertIs(_snapshot_public_stocks(), snapshot)

    def test_simultaneous_stock_requests_share_one_refresh(self):
        from models import db
        from routes.main import invalidate_home_cache
        with self.app.app_context():
            engine = db.engine
        barrier = threading.Barrier(4)
        queries = []
        def record(*args):
            queries.append(args[2])
        def fetch():
            barrier.wait(timeout=10)
            with self.app.test_client() as client:
                return client.get(f"/api/products-stock?ids={self.ids['p_norm']}").get_json()
        invalidate_home_cache()
        event.listen(engine, 'before_cursor_execute', record)
        try:
            with ThreadPoolExecutor(max_workers=4) as pool:
                results = list(pool.map(lambda _: fetch(), range(4)))
            self.assertTrue(all(r == results[0] for r in results))
            self.assertEqual(results[0]['stocks'][str(self.ids['p_norm'])], 2)
            self.assertEqual(len(queries), 1)
        finally:
            event.remove(engine, 'before_cursor_execute', record)

    def test_invalidating_during_refresh_does_not_publish_old_snapshot(self):
        from models import db
        from routes.main import invalidate_home_cache, _snapshot_public_stocks, _home_cache
        with self.app.app_context():
            engine = db.engine
            calls = []
            def invalidate_once(*args):
                calls.append(1)
                if len(calls) == 1:
                    invalidate_home_cache()
            event.listen(engine, 'before_cursor_execute', invalidate_once)
            try:
                invalidate_home_cache()
                _snapshot_public_stocks()
                self.assertIsNone(_home_cache['stocks'])
                _snapshot_public_stocks()
                self.assertIsNotNone(_home_cache['stocks'])
                self.assertEqual(len(calls), 2)
            finally:
                event.remove(engine, 'before_cursor_execute', invalidate_once)

    def test_private_stock_handles_legacy_and_deleted_accounts(self):
        from models import db, AccountItem, OrderItem, User, Product
        from flask_login import login_user
        from routes.main import _snapshot_public_stocks, _resolve_user_stocks
        with self.app.test_request_context('/'):
            accounts = AccountItem.query.filter_by(product_id=self.ids['p_priv']).order_by(AccountItem.id).all()
            item = OrderItem.query.filter_by(product_id=self.ids['p_priv']).one()
            # Legacy delivery of the second account and a deleted modern delivery.
            accounts[1].order_item_id = item.id
            accounts[1].is_sold = True
            accounts[0].is_deleted = True
            db.session.commit()
            snapshot = _snapshot_public_stocks()
            product = db.session.get(Product, self.ids['p_priv'])
            for username, expected in [('alice_secret', 0), ('bob_viewer', 1)]:
                user = User.query.filter_by(username=username).one()
                login_user(user)
                result = _resolve_user_stocks(snapshot, snapshot['all_products'])
                self.assertEqual(result[product.id], expected)
                self.assertEqual(result[product.id], product.available_stock_for_user(user.id))

    def test_tool_history_commit_keeps_storefront_cache_but_bulk_write_invalidates(self):
        from models import db, User, CheckCommentHistory, AuditLog, AccountItem
        from routes.main import _snapshot_public_stocks, _home_cache
        with self.app.app_context():
            uid = User.query.filter_by(username='alice_secret').one().id
            snapshot = _snapshot_public_stocks()
            version = _home_cache['version']
            db.session.add(CheckCommentHistory(user_id=uid, url='https://example.test/comment'))
            db.session.add(AuditLog(action='tool.use'))
            db.session.commit()
            self.assertEqual(_home_cache['version'], version)
            self.assertIs(_snapshot_public_stocks(), snapshot)
            # Admin xóa lịch sử check-cmt (bulk delete): cache cửa hàng vẫn giữ nguyên.
            CheckCommentHistory.query.filter_by(user_id=uid).delete(synchronize_session=False)
            db.session.commit()
            self.assertEqual(_home_cache['version'], version)
            self.assertIs(_snapshot_public_stocks(), snapshot)
            AccountItem.query.filter_by(product_id=self.ids['p_norm']).update({'is_sold': True})
            db.session.commit()
            self.assertGreater(_home_cache['version'], version)
            self.assertEqual(_snapshot_public_stocks()['public_stocks_map'][self.ids['p_norm']], 0)

    def test_single_and_all_stock_endpoints_reuse_snapshot_and_preserve_user_stock(self):
        from models import db, User
        with self.app.app_context():
            uid = User.query.filter_by(username='alice_secret').one().id
            engine = db.engine
        with self.app.test_client() as client:
            client.get(f"/api/products-stock?ids={self.ids['p_norm']}")
            queries = []
            def record(*args): queries.append(args[2])
            event.listen(engine, 'before_cursor_execute', record)
            try:
                r = client.get(f"/api/products/{self.ids['p_norm']}/stock")
                self.assertEqual(r.status_code, 200)
                self.assertEqual(r.get_json()['data']['stock'], 2)
                self.assertEqual(len(queries), 0)
            finally:
                event.remove(engine, 'before_cursor_execute', record)
            with client.session_transaction() as session:
                session['_user_id'] = str(uid)
                session['_fresh'] = True
            single = client.get(f"/api/products/{self.ids['p_priv']}/stock").get_json()['data']
            all_stocks = client.get('/api/products/stock/all').get_json()['data']
            self.assertEqual(single['stock'], 1)
            self.assertEqual(all_stocks[str(self.ids['p_priv'])]['available'], 1)
            self.assertEqual(client.get('/api/products/999999/stock').status_code, 404)


if __name__ == '__main__':
    unittest.main()
