"""Tests: Khi danh mục bật Check live thì ẩn và chặn các thao tác Check live riêng trong sản phẩm."""
import gc
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


class CategoryCheckLiveTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._saved_env = os.environ.copy()
        db_fd, cls._db_path = tempfile.mkstemp(suffix='.db')
        os.close(db_fd)
        os.environ['DATABASE_URL'] = f'sqlite:///{cls._db_path}'
        os.environ.setdefault('SECRET_KEY', 'test-secret')

        import importlib.util
        spec = importlib.util.spec_from_file_location('shop_app_cat_live', os.path.join(ROOT, 'app.py'))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        from models import db, User
        cls.app = module.create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, RATE_LIMIT_ENABLED=False)
        with cls.app.app_context():
            db.create_all()
            if not User.query.filter_by(username='catliveadmin').first():
                admin = User(
                    username='catliveadmin',
                    email='catliveadmin@test.local',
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
        client.post('/auth/login', data={'username': 'catliveadmin', 'password': 'pass12345'})

    def test_category_check_live_hides_product_controls_and_enforces_sale_check(self):
        from models import db, Category, Product, AccountItem
        import api as api_mod

        with self.app.app_context():
            cat_on = Category(name='Danh mục bật live', check_live_enabled=True)
            cat_off = Category(name='Danh mục tắt live', check_live_enabled=False)
            db.session.add_all([cat_on, cat_off])
            db.session.flush()

            prod_cat_on = Product(
                name='SP trong DM bật live',
                price=10000,
                cost_price=0,
                stock=1,
                category=cat_on.name,
                category_id=cat_on.id,
                check_live_when_selling=True,
            )
            prod_cat_on_sale = Product(
                name='SP bán theo DM bật live',
                price=10000,
                cost_price=0,
                stock=1,
                category=cat_on.name,
                category_id=cat_on.id,
                check_live_when_selling=False,
            )
            prod_cat_off = Product(
                name='SP trong DM tắt live',
                price=10000,
                cost_price=0,
                stock=1,
                category=cat_off.name,
                category_id=cat_off.id,
                check_live_when_selling=True,
            )
            db.session.add_all([prod_cat_on, prod_cat_on_sale, prod_cat_off])
            db.session.flush()

            db.session.add_all([
                AccountItem(product_id=prod_cat_on.id, account_data='100001|pass1'),
                AccountItem(product_id=prod_cat_on_sale.id, account_data='100002|pass2'),
                AccountItem(product_id=prod_cat_off.id, account_data='100003|pass3'),
            ])
            db.session.commit()

            on_id = prod_cat_on.id
            on_sale_id = prod_cat_on_sale.id
            off_id = prod_cat_off.id

        with self.app.test_client() as c:
            self._login_admin(c)

            catalog_html = c.get('/admin/catalog').get_data(as_text=True)
            self.assertNotIn(f'categoryProductLiveCheck{on_id}', catalog_html)
            self.assertNotIn(f'productLiveCheck{on_id}', catalog_html)
            self.assertNotIn(f'categoryProductLiveCheck{on_sale_id}', catalog_html)
            self.assertNotIn(f'productLiveCheck{on_sale_id}', catalog_html)
            self.assertIn(f'categoryProductLiveCheck{off_id}', catalog_html)
            self.assertIn(f'productLiveCheck{off_id}', catalog_html)

            edit_on_html = c.get(f'/admin/products/edit/{on_id}').get_data(as_text=True)
            self.assertNotIn('id="checkLiveBtn"', edit_on_html)
            self.assertNotIn('admin-toolbar-section-filters', edit_on_html)
            self.assertNotIn('admin-toolbar-section-live', edit_on_html)
            self.assertNotIn('data-live-filter=', edit_on_html)
            self.assertIn('const liveFilterEnabled = false;', edit_on_html)

            edit_off_html = c.get(f'/admin/products/edit/{off_id}').get_data(as_text=True)
            self.assertIn('id="checkLiveBtn"', edit_off_html)
            self.assertIn('admin-toolbar-section-filters', edit_off_html)
            self.assertIn('admin-toolbar-section-live', edit_off_html)
            self.assertIn('data-live-filter=', edit_off_html)
            self.assertIn('const liveFilterEnabled = true;', edit_off_html)

            # Chặn toggle cấp sản phẩm khi danh mục đang bật check live
            c.post(f'/admin/products/{on_sale_id}/toggle-live-check', data={'check_live_when_selling': '1'})
            with self.app.app_context():
                self.assertFalse(db.session.get(Product, on_sale_id).check_live_when_selling)

            # Chặn endpoint check-live cấp sản phẩm khi danh mục đang bật check live
            resp_check = c.post(
                f'/admin/products/{on_id}/accounts/check-live',
                json={'uids': ['100001']},
            )
            self.assertEqual(resp_check.status_code, 400)
            self.assertIn('error', resp_check.get_json())

        # Đảm bảo khi bán hàng, sản phẩm thuộc danh mục bật check live vẫn tự check live
        with self.app.app_context():
            prod = db.session.get(Product, on_sale_id)
            self.assertTrue(prod.category_check_live_enabled)
            self.assertTrue(prod.effective_check_live_when_selling)
            with patch.object(api_mod, 'check_uids_live', return_value={'100002': 'live'}) as mocked_live:
                sale_res = api_mod.get_accounts_for_sale(prod, 1)
            self.assertTrue(sale_res['success'])
            self.assertTrue(sale_res['checked_live'])
            mocked_live.assert_called_once()

    def test_exact_oldest_n_then_m_replacements_on_sale_and_preorder(self):
        from datetime import datetime
        from models import db, Category, Product, AccountItem
        import api as api_mod

        with self.app.app_context():
            cat = Category(name='Exact Batch FB', check_live_enabled=True)
            db.session.add(cat)
            db.session.flush()
            prod = Product(
                name='FB Exact Batch SP',
                price=10000,
                cost_price=0,
                stock=7,
                category=cat.name,
                category_id=cat.id,
            )
            db.session.add(prod)
            db.session.flush()

            # Nhúng timestamp lộn xộn so với id để xác minh thứ tự bán/check luôn theo time CŨ NHẤT trước.
            # Thứ tự cũ -> mới:
            # 1: 100013 (die)
            # 2: 100011 (live)
            # 3: 100015 (die)
            # 4: 100012 (live)
            # 5: 100017 (die)
            # 6: 100014 (live)
            # 7: 100016 (live - không được đụng tới khi mua 3)
            raw_items = [
                '100011|pw|09:00 01/01/2026',
                '100012|pw|11:00 01/01/2026',
                '100013|pw|08:00 01/01/2026',
                '100014|pw|13:00 01/01/2026',
                '100015|pw|10:00 01/01/2026',
                '100016|pw|14:00 01/01/2026',
                '100017|pw|12:00 01/01/2026',
            ]
            accs = {}
            for raw in raw_items:
                uid = raw.split('|')[0]
                acc = AccountItem(product_id=prod.id, account_data=raw)
                db.session.add(acc)
                accs[uid] = acc
            db.session.commit()

            status_map = {
                '100013': 'die',
                '100011': 'live',
                '100015': 'die',
                '100012': 'live',
                '100017': 'die',
                '100014': 'live',
                '100016': 'live',
            }
            calls = []

            def fake_check(uids):
                calls.append(list(uids))
                return {u: status_map[u] for u in uids}

            with patch.object(api_mod, 'check_uids_live', side_effect=fake_check):
                sale_res = api_mod.get_accounts_for_sale(prod, 3)

            self.assertTrue(sale_res['success'])
            self.assertEqual(
                calls,
                [
                    ['100013', '100011', '100015'],
                    ['100012', '100017'],
                    ['100014'],
                ],
            )
            self.assertEqual(
                [api_mod.extract_uid_from_account(a.account_data) for a in sale_res['accounts']],
                ['100011', '100012', '100014'],
            )
            for die_uid in ('100013', '100015', '100017'):
                self.assertTrue(db.session.get(AccountItem, accs[die_uid].id).is_deleted)
            self.assertEqual(db.session.get(AccountItem, accs['100016'].id).live_status, 'pending')

            # Kiểm tra luôn bán bỏ qua cache live cũ (force=True): acc cũ nhất gắn live trước đó nhưng check lại ra die.
            prod2 = Product(
                name='FB Stale Live Cache SP',
                price=10000,
                cost_price=0,
                stock=2,
                category=cat.name,
                category_id=cat.id,
            )
            db.session.add(prod2)
            db.session.flush()
            stale_acc = AccountItem(
                product_id=prod2.id,
                account_data='100021|pw',
                live_status='live',
                live_checked_at=datetime.utcnow(),
            )
            fresh_acc = AccountItem(product_id=prod2.id, account_data='100022|pw')
            db.session.add_all([stale_acc, fresh_acc])
            db.session.commit()

            stale_calls = []

            def fake_check_stale(uids):
                stale_calls.append(list(uids))
                return {u: ('die' if u == '100021' else 'live') for u in uids}

            with patch.object(api_mod, 'check_uids_live', side_effect=fake_check_stale):
                res2 = api_mod.get_accounts_for_sale(prod2, 1)

            self.assertTrue(res2['success'])
            self.assertEqual(stale_calls, [['100021'], ['100022']])
            self.assertEqual([a.id for a in res2['accounts']], [fresh_acc.id])
            self.assertTrue(db.session.get(AccountItem, stale_acc.id).is_deleted)

            # Kiểm tra _take_available_accounts (đơn đặt trước): 5 acc [die, live, live, live, live], cần 2 acc.
            prod3 = Product(
                name='FB Preorder Exact Batch SP',
                price=10000,
                cost_price=0,
                stock=5,
                category=cat.name,
                category_id=cat.id,
            )
            db.session.add(prod3)
            db.session.flush()
            pre_accs = [
                AccountItem(product_id=prod3.id, account_data=f'10003{i}|pw')
                for i in range(1, 6)
            ]
            db.session.add_all(pre_accs)
            db.session.commit()

            pre_calls = []

            def fake_check_pre(uids):
                pre_calls.append(list(uids))
                return {u: ('die' if u == '100031' else 'live') for u in uids}

            with patch.object(api_mod, 'check_uids_live', side_effect=fake_check_pre):
                taken = api_mod._take_available_accounts(prod3, None, 2)

            self.assertEqual(pre_calls, [['100031', '100032'], ['100033']])
            self.assertEqual([a.id for a in taken], [pre_accs[1].id, pre_accs[2].id])
            self.assertTrue(db.session.get(AccountItem, pre_accs[0].id).is_deleted)
            self.assertEqual(db.session.get(AccountItem, pre_accs[3].id).live_status, 'pending')
            self.assertEqual(db.session.get(AccountItem, pre_accs[4].id).live_status, 'pending')


if __name__ == '__main__':
    unittest.main()
