"""Tests: Check OAuth2 Hotmail/Outlook theo danh mục trước khi bán."""
import gc
import os
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def _resp(status_code, payload=None):
    r = MagicMock()
    r.status_code = status_code
    r.json.return_value = payload if payload is not None else {}
    return r


def fake_refresh(refresh_token, client_id, session=None, timeout=None):
    """Microsoft giả: die = invalid_grant, unk = 503, exc = timeout, live = có access_token."""
    import api as api_mod
    if refresh_token == 'rt_die':
        return _resp(400, {'error': 'invalid_grant', 'error_codes': [50057]})
    if refresh_token == 'rt_grant':
        return _resp(400, {'error': 'invalid_grant'})
    if refresh_token == 'rt_unk':
        return _resp(503, {'error': 'temporarily_unavailable'})
    if refresh_token == 'rt_exc':
        raise api_mod.requests.Timeout('timeout')
    if refresh_token == 'rt_live':
        return _resp(200, {'access_token': 'eyJ_ok'})
    if refresh_token == 'rt_abuse':
        return _resp(400, {
            'error': 'invalid_grant',
            'error_codes': [70000],
            'error_description': 'AADSTS70000: User account is found to be in service abuse mode.',
        })
    return _resp(400, {'error': 'invalid_grant'})


class _DongvanDown:
    """DongvanFB fallback không phản hồi: acc lỗi phải giữ unknown, không bị tính DIE."""
    status_code = 503

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class CategoryCheckOauth2Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._saved_env = os.environ.copy()
        db_fd, cls._db_path = tempfile.mkstemp(suffix='.db')
        os.close(db_fd)
        os.environ['DATABASE_URL'] = f'sqlite:///{cls._db_path}'
        os.environ.setdefault('SECRET_KEY', 'test-secret')

        import importlib.util
        spec = importlib.util.spec_from_file_location('shop_app_cat_oauth2', os.path.join(ROOT, 'app.py'))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        from models import db, User
        cls.shop = module
        cls.app = module.create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, RATE_LIMIT_ENABLED=False)
        with cls.app.app_context():
            db.create_all()
            if not User.query.filter_by(username='oauth2admin').first():
                admin = User(
                    username='oauth2admin',
                    email='oauth2admin@test.local',
                    role='admin',
                    is_active=True,
                    balance=0,
                )
                admin.set_password('pass12345')
                db.session.add(admin)
                db.session.commit()

    @classmethod
    def tearDownClass(cls):
        try:
            from models import db
            with cls.app.app_context():
                db.session.remove()
                db.engine.dispose()
        except Exception:
            pass
        os.environ.clear()
        os.environ.update(cls._saved_env)
        gc.collect()
        try:
            if os.path.exists(cls._db_path):
                os.remove(cls._db_path)
        except OSError:
            pass

    def _login_admin(self, client):
        client.post('/auth/login', data={'username': 'oauth2admin', 'password': 'pass12345'})

    def test_startup_adds_missing_oauth2_column(self):
        """Render chỉ chạy create_app (không chạy migrate_db) nên cột mới phải tự thêm lúc khởi động."""
        from models import db
        from sqlalchemy import inspect

        def columns():
            with self.app.app_context():
                return {c['name'] for c in inspect(db.engine).get_columns('categories')}

        with self.app.app_context():
            with db.engine.begin() as conn:
                conn.execute(db.text('ALTER TABLE categories DROP COLUMN check_oauth2_enabled'))
        self.assertNotIn('check_oauth2_enabled', columns())
        self.shop.ensure_startup_columns(self.app)
        self.assertIn('check_oauth2_enabled', columns())

    def setUp(self):
        import api as api_mod
        # Existing route fixtures deliberately exercise the requests fallback.
        fallback = patch.object(api_mod, 'check_oauth2_accounts_headless', None)
        fallback.start()
        self.addCleanup(fallback.stop)
        outbound = patch('aiohttp.ClientSession._request', side_effect=AssertionError('Unexpected network request'))
        outbound.start()
        self.addCleanup(outbound.stop)

    def test_toggle_oauth2_and_check_before_sale(self):
        from models import db, Category, Product, AccountItem
        import api as api_mod

        with self.app.app_context():
            cat = Category(name='Hotmail Outlook OAuth2', check_live_enabled=True, check_oauth2_enabled=False)
            db.session.add(cat)
            db.session.flush()

            prod = Product(
                name='Hotmail Trusted',
                price=5000,
                cost_price=1000,
                stock=3,
                category=cat.name,
                category_id=cat.id,
            )
            db.session.add(prod)
            db.session.flush()

            acc_die = AccountItem(product_id=prod.id, account_data='die@hotmail.com|pw|rt_die|cid_1')
            acc_unknown = AccountItem(product_id=prod.id, account_data='unk@outlook.com|pw|rt_unk|cid_2')
            acc_exc = AccountItem(product_id=prod.id, account_data='exc@outlook.com|pw|rt_exc|cid_4')
            acc_live = AccountItem(product_id=prod.id, account_data='live@hotmail.com|pw|rt_live|cid_3|rec@mail.com')
            db.session.add_all([acc_die, acc_unknown, acc_exc, acc_live])
            db.session.commit()
            cat_id, prod_id = cat.id, prod.id
            die_id, unk_id, exc_id, live_id = acc_die.id, acc_unknown.id, acc_exc.id, acc_live.id

        with self.app.test_client() as c:
            self._login_admin(c)
            resp = c.post(f'/admin/categories/{cat_id}/toggle-oauth2-check', data={'check_oauth2_enabled': '1'})
            self.assertEqual(resp.status_code, 302)

            catalog_html = c.get('/admin/catalog').get_data(as_text=True)
            self.assertIn(f'categoryOauth2Check{cat_id}', catalog_html)
            self.assertNotIn(f'categoryProductLiveCheck{prod_id}', catalog_html)

            edit_html = c.get(f'/admin/products/edit/{prod_id}').get_data(as_text=True)
            self.assertIn('id="checkAuthBtn"', edit_html)
            self.assertNotIn('id="checkLiveBtn"', edit_html)
            self.assertIn('const liveFilterEnabled = true;', edit_html)

            with patch.object(api_mod, 'refresh_oauth_token', side_effect=fake_refresh), \
                    patch.object(api_mod.requests, 'post', return_value=_DongvanDown()) as dongvan:
                auth_resp = c.post(
                    f'/admin/products/{prod_id}/accounts/check-oauth2',
                    json={'account_ids': [die_id, unk_id, exc_id, live_id]},
                )
            self.assertEqual(auth_resp.status_code, 200)
            auth_json = auth_resp.get_json()
            self.assertEqual(auth_json['results'][str(live_id)], 'live')
            self.assertEqual(auth_json['results'][str(die_id)], 'die')
            self.assertEqual(auth_json['results'][str(unk_id)], 'unknown')
            self.assertEqual(auth_json['results'][str(exc_id)], 'unknown')
            self.assertEqual(auth_json['trashed_ids'], [die_id])
            self.assertEqual(auth_json['counts'], {'ok': 1, 'die': 1, 'error': 2, 'skipped': 0})
            dongvan.assert_not_called()

            bad = c.post(f'/admin/products/{prod_id}/accounts/check-oauth2', json={'account_ids': ['1; DROP']})
            self.assertEqual(bad.status_code, 400)
            too_many = c.post(f'/admin/products/{prod_id}/accounts/check-oauth2',
                              json={'account_ids': list(range(1, api_mod.OAUTH2_CHECK_BATCH_SIZE + 2))})
            self.assertEqual(too_many.status_code, 400)

        # Khôi phục trạng thái ban đầu của các acc để test luồng bán hàng tự kiểm tra trước khi xuất
        with self.app.app_context():
            for aid in (die_id, unk_id, exc_id, live_id):
                acc = db.session.get(AccountItem, aid)
                acc.is_deleted = False
                acc.live_status = None
                acc.live_checked_at = None
            db.session.commit()

        with self.app.app_context():
            cat = db.session.get(Category, cat_id)
            prod = db.session.get(Product, prod_id)
            self.assertTrue(cat.check_oauth2_enabled)
            self.assertFalse(cat.check_live_enabled)
            self.assertTrue(prod.category_check_oauth2_enabled)
            self.assertTrue(prod.effective_check_live_when_selling)

            with patch.object(api_mod, 'refresh_oauth_token', side_effect=fake_refresh) as mocked_refresh, \
                    patch.object(api_mod.requests, 'post', return_value=_DongvanDown()):
                sale_res = api_mod.get_accounts_for_sale(prod, 1)

            self.assertTrue(sale_res['success'])
            self.assertTrue(sale_res['checked_live'])
            self.assertEqual([a.id for a in sale_res['accounts']], [live_id])
            self.assertEqual(mocked_refresh.call_count, 4)

            # Die vào thùng rác, unknown/timeout giữ nguyên nhưng KHÔNG xuất bán
            self.assertTrue(db.session.get(AccountItem, die_id).is_deleted)
            self.assertFalse(db.session.get(AccountItem, unk_id).is_deleted)
            self.assertEqual(db.session.get(AccountItem, unk_id).live_status, 'unknown')
            self.assertFalse(db.session.get(AccountItem, exc_id).is_deleted)
            self.assertEqual(db.session.get(AccountItem, exc_id).live_status, 'unknown')

            # Không đủ hàng live khi yêu cầu 2 acc — DIE vẫn vào thùng rác, tồn kho giảm
            with patch.object(api_mod, 'refresh_oauth_token', side_effect=fake_refresh), \
                    patch.object(api_mod.requests, 'post', return_value=_DongvanDown()):
                fail_res = api_mod.get_accounts_for_sale(prod, 2)
            self.assertFalse(fail_res['success'])
            self.assertEqual(fail_res['code'], 'NOT_ENOUGH_LIVE_ACCOUNTS')
            api_mod.persist_live_check_inventory(prod)
            self.assertTrue(db.session.get(AccountItem, die_id).is_deleted)
            prod = db.session.get(Product, prod_id)
            self.assertEqual(prod.stock, 3)  # live + 2 unknown, die đã rác

    def test_bot_purchase_checks_oauth2_even_if_marked_live(self):
        """Mua qua bot Telegram: acc OAuth2 luôn check lại trước khi giao, kể cả acc đã gắn LIVE trước đó."""
        from datetime import datetime
        from models import db, Category, Product, AccountItem, User
        import api as api_mod
        from telegram_bot import services as S

        with self.app.app_context():
            cat = Category(name='Hotmail Bot', check_oauth2_enabled=True)
            db.session.add(cat)
            db.session.flush()
            prod = Product(name='Hotmail Bot SP', price=1000, cost_price=0, stock=2,
                           category=cat.name, category_id=cat.id)
            db.session.add(prod)
            db.session.flush()
            # Acc đã gắn LIVE mới đây nhưng token đã bị thu hồi: vẫn phải check lại, không được giao.
            stale = AccountItem(product_id=prod.id, account_data='stale@outlook.com|pw|rt_die|cid',
                                live_status='live', live_checked_at=datetime.utcnow())
            good = AccountItem(product_id=prod.id, account_data='good@outlook.com|pw|rt_live|cid')
            buyer = User(username='botbuyer', email='botbuyer@test.local', role='user', is_active=True, balance=50000)
            buyer.set_password('pass12345')
            db.session.add_all([stale, good, buyer])
            db.session.commit()
            prod.sync_stock()
            db.session.commit()
            pid, stale_id = prod.id, stale.id

            with patch.object(api_mod, 'refresh_oauth_token', side_effect=fake_refresh) as mocked_refresh, \
                    patch.object(api_mod.requests, 'post', return_value=_DongvanDown()):
                res = S.purchase(db.session.get(User, buyer.id), pid, 1)

            self.assertTrue(res['ok'], res)
            self.assertEqual(res['lines'], ['good@outlook.com|pw|rt_live|cid'])
            self.assertGreaterEqual(mocked_refresh.call_count, 2)
            self.assertTrue(db.session.get(AccountItem, stale_id).is_deleted)

    def test_oauth2_exact_oldest_n_then_m_replacements(self):
        """OAuth2: mua n acc chỉ gọi đúng n acc cũ nhất để check; die m acc thì bù đúng m acc kế tiếp."""
        from models import db, Category, Product, AccountItem
        import api as api_mod

        with self.app.app_context():
            cat = Category(name='Hotmail Exact Batch', check_oauth2_enabled=True)
            db.session.add(cat)
            db.session.flush()
            prod = Product(
                name='Hotmail Exact Batch SP',
                price=5000,
                cost_price=0,
                stock=6,
                category=cat.name,
                category_id=cat.id,
            )
            db.session.add(prod)
            db.session.flush()

            accs = [
                AccountItem(product_id=prod.id, account_data='o1@hotmail.com|pw|rt_die|cid1'),
                AccountItem(product_id=prod.id, account_data='o2@hotmail.com|pw|rt_live|cid2'),
                AccountItem(product_id=prod.id, account_data='o3@hotmail.com|pw|rt_die|cid3'),
                AccountItem(product_id=prod.id, account_data='o4@hotmail.com|pw|rt_live|cid4'),
                AccountItem(product_id=prod.id, account_data='o5@hotmail.com|pw|rt_live|cid5'),
                AccountItem(product_id=prod.id, account_data='o6@hotmail.com|pw|rt_live|cid6'),
            ]
            db.session.add_all(accs)
            db.session.commit()

            orig_check = api_mod.check_oauth2_accounts_live
            batch_emails = []

            def spy_check(accounts_data):
                batch_emails.append([raw.split('|')[0] for raw in accounts_data])
                return orig_check(accounts_data)

            with patch.object(api_mod, 'check_oauth2_accounts_live', side_effect=spy_check), \
                    patch.object(api_mod, 'refresh_oauth_token', side_effect=fake_refresh), \
                    patch.object(api_mod.requests, 'post', return_value=_DongvanDown()):
                sale_res = api_mod.get_accounts_for_sale(prod, 2)

            self.assertTrue(sale_res['success'])
            self.assertEqual(
                batch_emails,
                [
                    ['o1@hotmail.com', 'o2@hotmail.com'],
                    ['o3@hotmail.com'],
                    ['o4@hotmail.com'],
                ],
            )
            self.assertEqual([a.id for a in sale_res['accounts']], [accs[1].id, accs[3].id])
            self.assertTrue(db.session.get(AccountItem, accs[0].id).is_deleted)
            self.assertTrue(db.session.get(AccountItem, accs[2].id).is_deleted)
            self.assertEqual(db.session.get(AccountItem, accs[4].id).live_status, 'pending')
            self.assertEqual(db.session.get(AccountItem, accs[5].id).live_status, 'pending')

    def test_oauth2_bulk_order_scales_budget_chunks_and_distinguishes_timeout_message(self):
        """Đơn OAuth2 số lượng lớn (vd 1500) phải tăng budget, chia chunk và không báo nhầm Tạm hết hàng khi quá giờ."""
        from models import db, Category, Product, AccountItem
        import api as api_mod

        self.assertGreaterEqual(api_mod._sale_check_budget_seconds(1500, True), 80)
        self.assertLessEqual(api_mod._sale_check_budget_seconds(10000, True), 85)

        with self.app.app_context():
            cat = Category(name='Hotmail Bulk', check_oauth2_enabled=True)
            db.session.add(cat)
            db.session.flush()
            prod = Product(
                name='Hotmail Bulk SP',
                price=80,
                cost_price=10,
                stock=1600,
                category=cat.name,
                category_id=cat.id,
            )
            db.session.add(prod)
            db.session.flush()

            die_positions = {10, 499, 700, 1200, 1499}
            accs = [
                AccountItem(
                    product_id=prod.id,
                    account_data=f'u{i}@outlook.com|pw|' + ('rt_die' if i in die_positions else 'rt_live') + f'|cid{i}',
                )
                for i in range(1600)
            ]
            db.session.add_all(accs)
            db.session.commit()

            chunk_sizes = []

            def fake_batch_check(accounts_data):
                chunk_sizes.append(len(accounts_data))
                return {
                    idx: ('die' if '|rt_die|' in raw else 'live')
                    for idx, raw in enumerate(accounts_data)
                }

            clock = [1000.0]

            def adv_monotonic():
                val = clock[0]
                clock[0] += 8.0
                return val

            with patch.object(api_mod, 'check_oauth2_accounts_live', side_effect=fake_batch_check), \
                    patch.object(api_mod.time, 'monotonic', side_effect=adv_monotonic):
                sale_res = api_mod.get_accounts_for_sale(prod, 1500)

            self.assertTrue(sale_res['success'], sale_res)
            self.assertEqual(len(sale_res['accounts']), 1500)
            self.assertEqual(chunk_sizes, [1500, 5])

            # Legacy rows without time are now checked first to clean inventory,
            # including a prior unknown; unresolved rows still cannot be delivered.
            prod2 = Product(
                name='Hotmail Unknown Priority SP',
                price=80,
                cost_price=10,
                stock=4,
                category=cat.name,
                category_id=cat.id,
            )
            db.session.add(prod2)
            db.session.flush()
            u_old = AccountItem(product_id=prod2.id, account_data='old_unk@outlook.com|pw|rt_unk|cid1', live_status='unknown')
            p_ok1 = AccountItem(product_id=prod2.id, account_data='ok1@outlook.com|pw|rt_live|cid2', live_status='pending')
            p_ok2 = AccountItem(product_id=prod2.id, account_data='ok2@outlook.com|pw|rt_live|cid3', live_status='pending')
            db.session.add_all([u_old, p_ok1, p_ok2])
            db.session.commit()
            seen_emails = []
            def spy_priority(accounts_data):
                seen_emails.extend([raw.split('|')[0] for raw in accounts_data])
                return {idx: ('live' if '|rt_live|' in raw else 'unknown') for idx, raw in enumerate(accounts_data)}
            with patch.object(api_mod, 'check_oauth2_accounts_live', side_effect=spy_priority):
                prio_res = api_mod.get_accounts_for_sale(prod2, 2)
            self.assertTrue(prio_res['success'])
            self.assertEqual(seen_emails, ['old_unk@outlook.com', 'ok1@outlook.com', 'ok2@outlook.com'])

            t_calls = [0]

            def expired_monotonic():
                t_calls[0] += 1
                return 100.0 if t_calls[0] == 1 else 300.0

            with patch.object(api_mod.time, 'monotonic', side_effect=expired_monotonic):
                timeout_res = api_mod.get_accounts_for_sale(prod, 1500)
            self.assertFalse(timeout_res['success'])
            self.assertEqual(timeout_res['code'], 'NOT_ENOUGH_LIVE_ACCOUNTS')
            self.assertTrue(timeout_res.get('timed_out'))
            self.assertIn('Quá thời gian kiểm tra live', timeout_res['message'])
            self.assertNotEqual(timeout_res['message'], 'Tạm hết hàng')

    def test_invalid_grant_without_definitive_account_evidence_is_unknown(self):
        import api as api_mod
        with patch.object(api_mod, 'refresh_oauth_token', side_effect=fake_refresh):
            self.assertEqual(api_mod.check_single_oauth2_live('a@hotmail.com|pw|rt_grant|cid'), 'unknown')
            self.assertEqual(api_mod.check_single_oauth2_live('a@hotmail.com|pw|rt_die|cid'), 'die')
            self.assertEqual(api_mod.check_single_oauth2_live('a@hotmail.com|pw|rt_unk|cid'), 'unknown')
            self.assertEqual(api_mod.check_single_oauth2_live('a@hotmail.com|pw|rt_live|cid'), 'live')
            self.assertEqual(api_mod.check_single_oauth2_live('a@hotmail.com|pw|rt_abuse|cid'), 'unknown')


if __name__ == '__main__':
    unittest.main()
