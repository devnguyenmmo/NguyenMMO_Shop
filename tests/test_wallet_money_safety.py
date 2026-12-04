"""Regression tests: nạp tiền / cộng tiền / bán account không bị cộng sai, cộng trùng, bán trùng.

Chạy trên SQLite tạm. DATABASE_URL bị ép sang SQLite TRƯỚC khi import app để
không bao giờ chạm vào database production trong .env.
"""
import os
import sys
import tempfile
import unittest
from datetime import timedelta
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

_DB_FD, _DB_PATH = tempfile.mkstemp(suffix='.db')
os.close(_DB_FD)
os.environ['DATABASE_URL'] = f'sqlite:///{_DB_PATH}'
os.environ.setdefault('SECRET_KEY', 'test-secret')


def load_app_module():
    import importlib.util
    spec = importlib.util.spec_from_file_location('shop_app_money', os.path.join(ROOT, 'app.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class MoneySafetyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app_module = load_app_module()
        from models import db
        cls.app_module = app_module
        cls.app = app_module.create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, RATE_LIMIT_ENABLED=False)
        assert cls.app.config['SQLALCHEMY_DATABASE_URI'].startswith('sqlite:'), 'refusing to run on non-sqlite DB'
        cls.db = db
        with cls.app.app_context():
            assert db.engine.dialect.name == 'sqlite'
            db.drop_all()
            db.create_all()

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            cls.db.session.remove()
            cls.db.engine.dispose()
        try:
            os.unlink(_DB_PATH)
        except OSError:
            pass

    def setUp(self):
        from routes.auth import _RATE_BUCKETS
        _RATE_BUCKETS.clear()
        self.ctx = self.app.app_context()
        self.ctx.push()

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    # ---------- helpers ----------
    _seq = 0

    def _user(self, balance=0, role='user'):
        from models import User
        MoneySafetyTest._seq += 1
        name = f'tester{MoneySafetyTest._seq}'
        user = User(username=name, email=f'{name}@test.local', role=role, is_active=True, balance=balance)
        user.set_password('pass12345')
        self.db.session.add(user)
        self.db.session.commit()
        return user

    def _deposit(self, user, amount, code):
        from models import WalletTransaction
        from app.utils.datetime_utils import utc_now
        tx = WalletTransaction(user_id=user.id, amount=amount, description=code, status='pending',
                               expired_at=utc_now() + timedelta(minutes=3))
        self.db.session.add(tx)
        self.db.session.commit()
        return tx

    def _balance(self, user_id):
        return self.db.session.execute(self.db.text('SELECT balance FROM users WHERE id = :i'), {'i': user_id}).scalar()

    def _login(self, client, user):
        return client.post('/auth/login', data={'username': user.username, 'password': 'pass12345'})

    # ---------- deposit amount validation ----------
    def test_parse_deposit_amount_rejects_nan_inf_fraction_and_range(self):
        from routes.wallet import parse_deposit_amount
        for bad in ('NaN', 'nan', float('nan'), 'inf', float('inf'), '1e400', 10000.5, 9999, 0, -50000,
                    True, None, 'abc', 600_000_000):
            self.assertIsNone(parse_deposit_amount(bad), bad)
        self.assertEqual(parse_deposit_amount('50000'), 50000)
        self.assertEqual(parse_deposit_amount(10000.0), 10000)

    def test_api_create_qr_rejects_nan_amount(self):
        user = self._user()
        with self.app.test_client() as c:
            self._login(c, user)
            r = c.post('/wallet/api/create-qr', json={'amount': 'NaN'})
            self.assertEqual(r.status_code, 400)
            r = c.post('/wallet/api/create-qr', json={'amount': 50000})
            self.assertEqual(r.status_code, 201)

    def test_deposit_form_rejects_nan_amount(self):
        from models import WalletTransaction
        user = self._user()
        with self.app.test_client() as c:
            self._login(c, user)
            c.post('/wallet/deposit', data={'amount': 'nan'})
        self.assertEqual(WalletTransaction.query.filter_by(user_id=user.id).count(), 0)

    # ---------- crediting ----------
    def test_bank_amount_formats_and_wrong_transfer_are_not_misread(self):
        from routes.wallet import _parse_bank_amount, check_bank_transaction
        for raw in ('50,000.00', '50.000,00', '50,000', '50.000', '50000.00', '50 000 VND', 50000):
            with self.subTest(raw=raw):
                self.assertEqual(_parse_bank_amount(raw), 50000)
        for raw in ('500,000.00', '-50,000.00', 0, float('nan'), float('inf')):
            with self.subTest(wrong=raw):
                self.assertIsNone(check_bank_transaction('NDAFORMAT', 50000, [
                    {'description': 'NDAFORMAT', 'creditAmount': raw, 'refNo': 'FORMAT'}]))

    def test_public_qr_api_uses_same_amount_validation_and_expiry(self):
        from routes import wallet
        from models import WalletTransaction
        user = self._user()
        with self.app.test_client() as client:
            self._login(client, user)
            for amount in ('NaN', 'Infinity', '50000.5', 500_000_001, True, None):
                with self.subTest(amount=amount):
                    response = client.post('/api/wallet/create-qr', json={'amount': amount})
                    self.assertEqual(response.status_code, 400)
            for body in (['invalid'], 'invalid'):
                with self.subTest(body=body):
                    self.assertEqual(client.post('/api/wallet/create-qr', json=body).status_code, 400)
            self.assertEqual(WalletTransaction.query.filter_by(user_id=user.id).count(), 0)
            response = client.post('/api/wallet/create-qr', json={'amount': 50000})
            self.assertEqual(response.status_code, 201)
            data = response.get_json()['data']
            self.assertEqual(data['expiry_seconds'], wallet.EXPIRY_MINUTES * 60)
            self.assertEqual(data['qr_url'], wallet.create_vietqr_url(50000, data['description']))

    def test_wallet_and_history_recover_expired_deposit(self):
        from routes import wallet
        from app.utils.datetime_utils import utc_now
        for path in ('/wallet/', '/wallet/history'):
            with self.subTest(path=path):
                user = self._user()
                tx = self._deposit(user, 50000, f'NDALATE{user.id}')
                tx.expired_at = utc_now() - timedelta(minutes=10)
                self.db.session.commit()
                bank = [{'description': tx.description, 'creditAmount': 50000, 'refNo': f'LATE{user.id}'}]
                with self.app.test_client() as client, mock.patch.object(wallet, '_fetch_mb_bank_history', return_value=bank):
                    self._login(client, user)
                    self.assertEqual(client.get(path).status_code, 200)
                    client.post('/auth/logout')
                self.assertEqual(self._balance(user.id), 50000)

    def test_expiry_cannot_overwrite_a_payment_completed_during_bank_check(self):
        from routes import wallet
        from app.utils.datetime_utils import utc_now
        user = self._user()
        tx = self._deposit(user, 50000, 'NDARACEEXPIRE')
        tx.expired_at = utc_now() - timedelta(minutes=1)
        self.db.session.commit()
        tx.id  # load the stale pending snapshot

        def bank_check(*args, **kwargs):
            # Deterministic interleaving: another worker wins after this snapshot.
            self.db.session.execute(self.db.text(
                "UPDATE wallet_transactions SET status='completed', credited=1 WHERE id=:id"
            ), {'id': tx.id})
            self.db.session.execute(self.db.text('UPDATE users SET balance=50000 WHERE id=:id'), {'id': user.id})
            return None

        with mock.patch.object(wallet, 'check_bank_transaction', side_effect=bank_check):
            wallet.reconcile_wallet_transaction(tx)
        self.db.session.expire_all()
        self.assertEqual(tx.status, 'completed')
        self.assertTrue(tx.credited)
        self.assertEqual(self._balance(user.id), 50000)

    def test_auto_expiry_does_not_expire_credited_rows(self):
        from routes.wallet import _auto_expire_transactions
        from app.utils.datetime_utils import utc_now
        user = self._user()
        tx = self._deposit(user, 50000, 'NDACREDITED')
        tx.credited = True
        tx.expired_at = utc_now() - timedelta(minutes=1)
        self.db.session.commit()
        _auto_expire_transactions()
        self.assertNotEqual(tx.status, 'expired')

    def test_wallet_without_open_deposits_does_not_call_bank(self):
        from routes import wallet
        user = self._user()
        with mock.patch.object(wallet, '_fetch_mb_bank_history') as fetch:
            wallet.reconcile_user_pending_transactions(user.id)
        fetch.assert_not_called()

    def test_payment_poll_reports_bank_outage_and_keeps_retryable_state(self):
        from routes import wallet
        user = self._user()
        tx = self._deposit(user, 50000, 'NDAOUTAGE')
        with self.app.test_client() as client, mock.patch.object(wallet, '_fetch_mb_bank_history', return_value=None) as fetch:
            self._login(client, user)
            response = client.get(f'/wallet/api/check-payment/{tx.id}')
            data = response.get_json()
            self.assertEqual(data['status'], 'pending')
            self.assertIs(data.get('bank_available'), False)
            self.assertEqual(fetch.call_count, 1)
        self.assertEqual(self._balance(user.id), 0)

    def test_deposit_auth_boundaries_and_manual_confirmation_do_not_credit(self):
        from routes import wallet
        owner = self._user()
        other = self._user()
        tx = self._deposit(owner, 50000, 'NDAOWNER')
        with self.app.test_client() as client, mock.patch.object(wallet, '_fetch_mb_bank_history', return_value=[]):
            self.assertEqual(client.post('/api/wallet/create-qr', json={'amount':50000}).status_code, 401)
            self._login(client, other)
            for path in (f'/wallet/api/check-payment/{tx.id}', f'/wallet/api/check-expiry/{tx.id}', f'/wallet/deposit/confirm/{tx.id}'):
                self.assertEqual(client.get(path).status_code, 404)
            self.assertEqual(client.post(f'/api/wallet/confirm-deposit/{tx.id}').status_code, 404)
            self.assertEqual(client.post(f'/wallet/deposit/cancel/{tx.id}').status_code, 404)
            client.post('/auth/logout')
            self._login(client, owner)
            self.assertEqual(client.post(f'/api/wallet/confirm-deposit/{tx.id}').status_code, 409)
            self.assertEqual(client.post(f'/wallet/api/confirm-deposit/{tx.id}').status_code, 400)
        self.assertEqual(self._balance(owner.id), 0)

    def test_credit_failure_rolls_back_claim_and_allows_retry(self):
        from routes.wallet import complete_wallet_transaction
        from sqlalchemy import event
        user = self._user()
        tx = self._deposit(user, 50000, 'NDAROLLBACK')
        tx_id = tx.id
        def fail_balance(conn, cursor, statement, parameters, context, executemany):
            if statement.startswith('UPDATE users SET balance'):
                raise RuntimeError('simulated database failure')
        event.listen(self.db.engine, 'before_cursor_execute', fail_balance)
        try:
            with self.assertRaisesRegex(RuntimeError, 'simulated'):
                complete_wallet_transaction(tx, transaction_ref='ROLLBACK')
            self.db.session.rollback()
        finally:
            event.remove(self.db.engine, 'before_cursor_execute', fail_balance)
        from models import WalletTransaction
        tx = self.db.session.get(WalletTransaction, tx_id)
        self.assertFalse(tx.credited)
        self.assertEqual(tx.status, 'pending')
        self.assertEqual(self._balance(user.id), 0)
        self.assertIsNotNone(complete_wallet_transaction(tx, transaction_ref='ROLLBACK'))
        self.db.session.commit()
        self.assertEqual(self._balance(user.id), 50000)

    def test_cancel_and_expire_cannot_overwrite_completed_stale_snapshot(self):
        from routes.wallet import set_uncredited_transaction_status
        for status in ('cancelled', 'expired'):
            with self.subTest(status=status):
                user = self._user()
                tx = self._deposit(user, 50000, f'NDASTALE{user.id}')
                self.assertEqual(tx.status, 'pending')
                self.db.session.execute(self.db.text(
                    "UPDATE wallet_transactions SET status='completed', credited=1 WHERE id=:id"
                ), {'id': tx.id})
                self.assertFalse(set_uncredited_transaction_status(tx, status))
                self.db.session.commit()
                self.assertEqual(tx.status, 'completed')
        user = self._user()
        tx = self._deposit(user, 50000, 'NDACANCELNORMAL')
        self.assertTrue(set_uncredited_transaction_status(tx, 'cancelled'))
        self.db.session.commit()
        self.assertEqual(tx.status, 'cancelled')
        self.assertEqual(self._balance(user.id), 0)

    def test_bank_transport_and_schema_failures_are_retryable(self):
        from routes import wallet, admin
        response = mock.Mock()
        with mock.patch.object(wallet, 'get_mb_bank_history_api_url', return_value='https://bank.invalid/private-token'), \
                mock.patch.object(admin, '_get_mb_bank_history_api_url', return_value='https://bank.invalid/private-token'), \
                mock.patch.object(wallet.requests, 'get', return_value=response) as get:
            for payload in ([], {'status': 'success'}, {'status':'success', 'TranList':{}}, {'status':'success', 'TranList':['bad']}):
                with self.subTest(payload=payload), self.assertLogs(self.app.logger, level='WARNING'):
                    response.json.return_value = payload
                    self.assertIsNone(wallet._fetch_mb_bank_history_uncached())
                    self.assertIsNotNone(admin._fetch_mb_bank_history()[1])
            response.json.side_effect = ValueError('invalid JSON')
            with self.assertLogs(self.app.logger, level='WARNING'):
                self.assertIsNone(wallet._fetch_mb_bank_history_uncached())
            response.json.side_effect = None
            for error in (wallet.requests.Timeout, wallet.requests.HTTPError):
                with self.subTest(error=error), self.assertLogs(self.app.logger, level='WARNING') as logs:
                    get.side_effect = error('https://bank.invalid/private-token')
                    self.assertIsNone(wallet._fetch_mb_bank_history_uncached())
                    self.assertNotIn('private-token', '\n'.join(logs.output))
            get.side_effect = None
            response.json.return_value = {'status':'success', 'TranList':[]}
            self.assertEqual(wallet._fetch_mb_bank_history_uncached(), [])

    def test_public_api_key_qr_and_confirmation_credit_exactly_once(self):
        from models import ApiKey
        from routes import wallet
        user = self._user()
        raw_key = 'wallet-test-key-1234567890'
        self.db.session.add(ApiKey(user_id=user.id, key_prefix=raw_key[:16], key_hash=ApiKey.hash_key(raw_key), name='test'))
        self.db.session.commit()
        with self.app.test_client() as client:
            rejected = client.post('/api/wallet/create-qr', query_string={'token': raw_key}, json={'amount': 50000})
            self.assertEqual(rejected.status_code, 401)
            auth_headers = {'Authorization': f'Bearer {raw_key}'}
            result = client.post('/api/wallet/create-qr', headers=auth_headers, json={'amount': 50000})
            self.assertEqual(result.status_code, 201)
            data = result.get_json()['data']
            bank = [{'description': data['description'], 'creditAmount': '50,000.00', 'refNo': 'API-KEY-PAY'}]
            with mock.patch.object(wallet, '_fetch_mb_bank_history', return_value=bank):
                for _ in range(2):
                    response = client.post(
                        f"/api/wallet/confirm-deposit/{data['transaction_id']}",
                        headers=auth_headers,
                    )
                    self.assertEqual(response.status_code, 200)
                    self.assertEqual(response.get_json()['data']['new_balance'], 50000)
        self.assertEqual(self._balance(user.id), 50000)

    def test_browser_qr_poll_late_payment_and_bonus_credit_once(self):
        from routes import wallet
        from models import Setting, WalletTransaction
        from app.utils.datetime_utils import utc_now
        user = self._user()
        Setting.set_value('deposit_bonus_tiers', '[{"min":500000,"bonus_pct":2}]')
        self.db.session.commit()
        with self.app.test_client() as client:
            self._login(client, user)
            response = client.post('/wallet/api/create-qr', json={'amount':500000})
            self.assertEqual(response.status_code, 201)
            data = response.get_json()['data']
            tx = self.db.session.get(WalletTransaction, data['transaction_id'])
            tx.expired_at = utc_now() - timedelta(minutes=1)
            self.db.session.commit()
            bank = [{'description':'transfer ' + data['description'], 'creditAmount':'500,000.00', 'refNo':'BROWSER-BONUS'}]
            with mock.patch.object(wallet, '_fetch_mb_bank_history', return_value=bank) as fetch:
                for _ in range(2):
                    response = client.get(f"/wallet/api/check-payment/{data['transaction_id']}")
                    self.assertEqual(response.get_json()['status'], 'completed')
                    self.assertEqual(response.get_json()['balance'], 510000)
                self.assertEqual(fetch.call_count, 1)
            with mock.patch.object(wallet, '_fetch_mb_bank_history', return_value=[]) as fetch:
                self.assertEqual(client.get(f"/wallet/deposit/confirm/{data['transaction_id']}").status_code, 200)
        self.assertEqual(self._balance(user.id), 510000)

    def test_scheduler_recovers_old_deposit_on_startup_and_idle_retry(self):
        import threading
        from routes import wallet
        from app.utils.datetime_utils import utc_now
        user = self._user()
        tx = self._deposit(user, 50000, 'NDALATEPAYMENT')
        now = utc_now() + timedelta(hours=2)
        tx.created_at = now - timedelta(hours=1)
        tx.expired_at = now - timedelta(minutes=57)
        self.db.session.commit()
        bank = [{'description': tx.description, 'creditAmount': '50,000', 'refNo': 'FT-LATE'}]
        stop = threading.Event()
        idle_calls = []

        def idle_wait(timeout):
            idle_calls.append(timeout)
            if len(idle_calls) == 2:
                stop.set()
            return False

        with mock.patch.dict('os.environ', {'RUN_BACKGROUND_JOBS': '1'}), \
                mock.patch.object(wallet, 'utc_now', return_value=now), \
                mock.patch('threading.Event', return_value=stop), \
                mock.patch.object(stop, 'wait', return_value=False), \
                mock.patch('threading.Thread') as thread, \
                mock.patch.object(self.app_module.atexit, 'register'), \
                mock.patch('api.fulfill_all_waiting_preorders', return_value=0), \
                mock.patch.object(wallet, 'wait_for_deposit_event', side_effect=idle_wait), \
                mock.patch.object(wallet, '_fetch_mb_bank_history', side_effect=[None, bank]) as fetch:
            self.assertFalse(wallet.has_active_deposits())
            self.app_module.start_deposit_reconcile_scheduler(self.app)
            # Chạy vòng lặp thật trên thread hiện tại, không khởi động worker nền.
            thread.call_args.kwargs['target']()
            self.assertEqual(fetch.call_count, 2)
        self.assertEqual(idle_calls, [300, 300])
        self.assertEqual(self._balance(user.id), 50000)

    def test_bank_token_error_is_reported_without_crediting(self):
        from routes import wallet, admin
        user = self._user()
        self._deposit(user, 50000, 'NDBANKERROR')
        response = mock.Mock()
        response.json.return_value = {'status': 'error', 'msg': 'Token không hợp lệ'}
        with mock.patch.object(wallet, 'get_mb_bank_history_api_url', return_value='https://bank.invalid/private-token'), \
                mock.patch.object(admin, '_get_mb_bank_history_api_url', return_value='https://bank.invalid/private-token'), \
                mock.patch.object(wallet.requests, 'get', return_value=response), \
                self.assertLogs(self.app.logger, level='WARNING') as logs:
            self.assertIsNone(wallet._fetch_mb_bank_history_uncached())
            self.assertEqual(admin._fetch_mb_bank_history(), ([], 'Token không hợp lệ'))
        self.assertNotIn('private-token', '\n'.join(logs.output))
        self.assertEqual(self._balance(user.id), 0)

    def test_reconcile_bank_failure_then_success_credits_bonus_once(self):
        from routes import wallet
        from models import Setting
        user = self._user()
        tx = self._deposit(user, 500000, 'NDABONUSRETRY')
        Setting.set_value('deposit_bonus_tiers', '[{"min": 500000, "bonus_pct": 2}]')
        self.db.session.commit()
        bank = [{'description': tx.description, 'creditAmount': '500,000', 'refNo': 'FT-RETRY'}]
        with mock.patch.object(wallet, '_fetch_mb_bank_history', side_effect=[None, bank, bank]):
            self.assertEqual(wallet.reconcile_all_pending_transactions(), 0)
            self.assertEqual(self._balance(user.id), 0)
            self.assertEqual(wallet.reconcile_all_pending_transactions(), 1)
            self.assertEqual(wallet.reconcile_all_pending_transactions(), 0)
        self.assertEqual(self._balance(user.id), 510000)

    def test_one_bank_transfer_cannot_credit_two_deposits(self):
        from routes import wallet
        user = self._user()
        self._deposit(user, 50000, 'NDAAAAAAAAAA1')
        self._deposit(user, 50000, 'NDABBBBBBBBB2')
        bank = [{'description': 'NDAAAAAAAAAA1 NDABBBBBBBBB2', 'creditAmount': '50,000', 'refNo': 'FT001'}]
        with mock.patch.object(wallet, '_fetch_mb_bank_history', return_value=bank):
            credited = wallet.reconcile_all_pending_transactions()
        self.assertEqual(credited, 1)
        self.assertEqual(self._balance(user.id), 50000)

    def test_complete_twice_credits_once(self):
        from routes.wallet import complete_wallet_transaction
        user = self._user()
        tx = self._deposit(user, 100000, 'NDACCCCCCCCC3')
        first = complete_wallet_transaction(tx, source='manual')
        self.db.session.commit()
        second = complete_wallet_transaction(tx, source='manual')
        self.db.session.commit()
        self.assertIsNotNone(first)
        self.assertIsNone(second)
        self.assertEqual(self._balance(user.id), 100000)

    def test_credit_keeps_concurrent_purchase_deduction(self):
        from models import User
        from routes.wallet import complete_wallet_transaction
        user = self._user(balance=100000)
        tx = self._deposit(user, 50000, 'NDADDDDDDDDD4')
        stale_user = self.db.session.get(User, user.id)
        self.assertEqual(stale_user.balance, 100000)  # ORM giữ giá trị cũ
        # Một đơn mua khác trừ tiền trực tiếp trong DB.
        self.db.session.execute(self.db.text('UPDATE users SET balance = balance - 30000 WHERE id = :i'), {'i': user.id})
        tx.user  # nạp quan hệ như code thật
        complete_wallet_transaction(tx, source='manual')
        self.db.session.commit()
        self.assertEqual(self._balance(user.id), 100000 - 30000 + 50000)

    # ---------- admin balance edit ----------
    def test_admin_edit_applies_delta_and_rejects_nan(self):
        admin = self._user(role='admin')
        target = self._user(balance=100000)
        form = {'username': target.username, 'email': target.email, 'role': 'user', 'is_active': 'y',
                'comment_token_concurrency_limit': '3', 'password': '', 'confirm_password': ''}
        with self.app.test_client() as c:
            self._login(c, admin)
            # Khách vừa nạp thêm 50k trong lúc admin đang mở form (form vẫn hiện 100k).
            self.db.session.execute(self.db.text('UPDATE users SET balance = balance + 50000 WHERE id = :i'), {'i': target.id})
            self.db.session.commit()
            # Admin chỉ sửa tên hiển thị, không đụng số dư -> không được ghi đè về 100k.
            c.post(f'/admin/users/edit/{target.id}', data={**form, 'balance': '100000', 'balance_original': '100000'})
            self.assertEqual(self._balance(target.id), 150000)
            # Admin sửa 100k -> 120k: cộng đúng chênh lệch 20k lên số dư hiện tại.
            r = c.post(f'/admin/users/edit/{target.id}', data={**form, 'balance': '120000', 'balance_original': '100000'})
            import re as _re
            html = r.get_data(as_text=True)
            msgs = _re.findall(r'(?:invalid-feedback|text-danger|alert-[a-z]+|toast-body|form-error)[^>]*>\s*([^<]{3,160})', html)
            self.assertEqual(r.status_code, 302, msgs[:8])
            self.assertEqual(self._balance(target.id), 170000)
            c.post(f'/admin/users/edit/{target.id}', data={**form, 'balance': 'nan', 'balance_original': '170000'})
            self.assertEqual(self._balance(target.id), 170000)

    # ---------- VIP tool via JSON API (modal mua ở trang chủ) ----------
    def test_api_order_vip_product_grants_vip_and_deducts(self):
        from models import Product, UserToolVip, Order
        self.app_module.seed_vip_tool_products()
        product = Product.query.filter(Product.vip_tool_key.isnot(None)).first()
        self.assertIsNotNone(product)
        user = self._user(balance=product.price * 3)
        with self.app.test_client() as c:
            self._login(c, user)
            r = c.post('/api/orders', json={'product_id': product.id, 'quantity': 2})
            body = r.get_json()
            self.assertEqual(r.status_code, 200, body)
            self.assertTrue(body['success'], body)
            self.assertIn('VIP', body['data']['accounts'][0])
        self.assertEqual(self._balance(user.id), product.price)
        self.assertTrue(UserToolVip.query.filter_by(user_id=user.id).count() >= 1)
        self.assertEqual(Order.query.filter_by(user_id=user.id).count(), 1)

    def test_api_order_vip_product_rejects_insufficient_balance(self):
        from models import Product, UserToolVip
        self.app_module.seed_vip_tool_products()
        product = Product.query.filter(Product.vip_tool_key.isnot(None)).first()
        user = self._user(balance=product.price - 1)
        with self.app.test_client() as c:
            self._login(c, user)
            r = c.post('/api/orders', json={'product_id': product.id, 'quantity': 1})
            self.assertEqual(r.status_code, 400)
        self.assertEqual(self._balance(user.id), product.price - 1)
        self.assertEqual(UserToolVip.query.filter_by(user_id=user.id).count(), 0)

    def test_vip_stock_unlimited_by_default_and_limit_is_enforced(self):
        from models import Product, VIP_TOOL_VIRTUAL_STOCK
        self.app_module.seed_vip_tool_products()
        product = Product.query.filter(Product.vip_tool_key.isnot(None)).first()
        product.set_vip_stock_limit(None)
        self.db.session.commit()
        self.assertTrue(product.vip_stock_unlimited)
        self.assertEqual(product.available_stock_for_user(None), VIP_TOOL_VIRTUAL_STOCK)

        product.set_vip_stock_limit(3)
        self.db.session.commit()
        user = self._user(balance=product.price * 10)
        with self.app.test_client() as c:
            self._login(c, user)
            r = c.post('/api/orders', json={'product_id': product.id, 'quantity': 2})
            self.assertEqual(r.status_code, 200, r.get_json())
            r = c.post('/api/orders', json={'product_id': product.id, 'quantity': 2})
            self.assertEqual(r.status_code, 400, r.get_json())
        self.db.session.expire_all()
        product = self.db.session.get(Product, product.id)
        self.assertEqual(product.vip_stock_remaining, 1)
        self.assertEqual(self._balance(user.id), product.price * 8)  # chỉ trừ tiền đơn thành công
        product.set_vip_stock_limit(None)
        self.db.session.commit()

    def test_admin_product_form_toggles_vip_stock_mode(self):
        from models import Product
        self.app_module.seed_vip_tool_products()
        product = Product.query.filter(Product.vip_tool_key.isnot(None)).first()
        admin = self._user(role='admin')
        form = {'name': product.name, 'description': product.description or 'VIP', 'price': str(product.price),
                'category_id': str(product.category_id or ''), 'image': product.image or '',
                'cost_price': '0', 'vip_tool_key': product.vip_tool_key, 'vip_duration_days': '7',
                'vip_stock_limit': '25'}
        with self.app.test_client() as c:
            self._login(c, admin)
            r = c.post(f'/admin/products/edit/{product.id}', data=form)
            self.assertIn(r.status_code, (200, 302))
            self.db.session.expire_all()
            self.assertEqual(self.db.session.get(Product, product.id).vip_stock_remaining, 25)
            c.post(f'/admin/products/edit/{product.id}', data={**form, 'vip_stock_unlimited': '1'})
            self.db.session.expire_all()
            self.assertTrue(self.db.session.get(Product, product.id).vip_stock_unlimited)

    # ---------- double sale ----------
    def test_claim_accounts_prevents_double_sale(self):
        from api import claim_accounts_for_order_item, AccountsAlreadySold
        from models import Product, AccountItem, Order, OrderItem
        user = self._user()
        product = Product(name='P', price=1000, cost_price=0, stock=1)
        self.db.session.add(product)
        self.db.session.flush()
        acc = AccountItem(product_id=product.id, account_data='mail|pass')
        self.db.session.add(acc)
        orders = []
        for _ in range(2):
            o = Order(user_id=user.id, total_amount=1000, status='pending')
            self.db.session.add(o)
            self.db.session.flush()
            oi = OrderItem(order_id=o.id, product_id=product.id, product_name='P', quantity=1, price_at_purchase=1000)
            self.db.session.add(oi)
            self.db.session.flush()
            orders.append(oi)
        self.db.session.commit()

        claim_accounts_for_order_item([acc], orders[0].id)
        self.db.session.commit()
        stale = AccountItem(id=acc.id)  # đơn thứ 2 chọn trúng cùng account từ dữ liệu cũ
        with self.assertRaises(AccountsAlreadySold):
            claim_accounts_for_order_item([stale], orders[1].id)
        self.db.session.rollback()
        owner = self.db.session.execute(self.db.text('SELECT order_item_id FROM account_items WHERE id = :i'), {'i': acc.id}).scalar()
        self.assertEqual(owner, orders[0].id)

    def test_bank_fetch_retries_on_read_timeout_and_recovers(self):
        from routes import wallet, admin
        ok_response = mock.Mock()
        ok_response.json.return_value = {'status': 'success', 'TranList': [{'refNo': 'OK1'}]}
        with mock.patch.object(wallet, 'MB_BANK_API_RETRY_DELAY', 0), \
                mock.patch.object(wallet, 'get_mb_bank_history_api_url', return_value='https://bank.invalid/private-token'), \
                mock.patch.object(admin, '_get_mb_bank_history_api_url', return_value='https://bank.invalid/private-token'), \
                mock.patch.object(
                    wallet.requests,
                    'get',
                    side_effect=[
                        wallet.requests.ReadTimeout('https://bank.invalid/private-token'),
                        ok_response,
                        wallet.requests.ReadTimeout('https://bank.invalid/private-token'),
                        ok_response,
                    ],
                ) as get:
            with self.assertNoLogs(self.app.logger, level='WARNING'):
                self.assertEqual(wallet._fetch_mb_bank_history_uncached(), [{'refNo': 'OK1'}])
                self.assertEqual(admin._fetch_mb_bank_history(), ([{'refNo': 'OK1'}], None))
        self.assertEqual(get.call_count, 4)
        for call in get.call_args_list:
            self.assertEqual(call.kwargs.get('timeout'), wallet.MB_BANK_API_TIMEOUT)

    def test_bank_fetch_exhausts_retries_on_persistent_read_timeout(self):
        from routes import wallet, admin
        with mock.patch.object(wallet, 'MB_BANK_API_RETRY_DELAY', 0), \
                mock.patch.object(wallet, 'get_mb_bank_history_api_url', return_value='https://bank.invalid/private-token'), \
                mock.patch.object(admin, '_get_mb_bank_history_api_url', return_value='https://bank.invalid/private-token'), \
                mock.patch.object(
                    wallet.requests,
                    'get',
                    side_effect=wallet.requests.ReadTimeout('https://bank.invalid/private-token'),
                ) as get:
            with self.assertLogs(self.app.logger, level='WARNING') as logs:
                self.assertIsNone(wallet._fetch_mb_bank_history_uncached())
            self.assertEqual(get.call_count, wallet.MB_BANK_API_MAX_ATTEMPTS)
            self.assertEqual(len(logs.output), 1)
            self.assertIn('ReadTimeout', logs.output[0])
            self.assertNotIn('private-token', logs.output[0])

            txs, err = admin._fetch_mb_bank_history()
            self.assertEqual(txs, [])
            self.assertIn('quá thời gian chờ', err)

    def test_favicon_robots_and_access_log_405_vs_404(self):
        logged = []
        prev_access_log = self.app.config.get('ACCESS_LOG_ENABLED')
        self.app.config['ACCESS_LOG_ENABLED'] = True
        try:
            with mock.patch.object(self.app_module, '_access_log', side_effect=logged.append), \
                    self.app.test_client() as client:
                fav = client.get('/favicon.ico')
                self.assertIn(fav.status_code, (200, 204))
                fav.close()

                robots = client.get('/robots.txt')
                self.assertEqual(robots.status_code, 200)
                self.assertEqual(robots.mimetype, 'text/plain')
                self.assertIn('Disallow: /admin/', robots.get_data(as_text=True))

                resp_405 = client.get('/lang/en')
                self.assertEqual(resp_405.status_code, 405)

                resp_404 = client.get('/does-not-exist-secret-token')
                self.assertEqual(resp_404.status_code, 404)
        finally:
            self.app.config['ACCESS_LOG_ENABLED'] = prev_access_log

        log_405 = [line for line in logged if '-> 405' in line]
        self.assertEqual(len(log_405), 1, logged)
        self.assertIn('GET /lang/<lang> -> 405', log_405[0])
        self.assertNotIn('<unmatched>', log_405[0])
        self.assertNotIn('/lang/en', log_405[0])

        log_404 = [line for line in logged if '-> 404' in line]
        self.assertEqual(len(log_404), 1, logged)
        self.assertIn('GET <unmatched> -> 404', log_404[0])
        self.assertNotIn('secret-token', log_404[0])


if __name__ == '__main__':
    unittest.main()
