"""Regression tests cho các lỗ hổng cộng tiền nạp, hoàn tiền, admin và Telegram vừa khắc phục."""
import importlib.util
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
os.environ.setdefault('SECRET_KEY', 'test-secret-hardening')


def _load_app_module():
    spec = importlib.util.spec_from_file_location('shop_app_hardening', os.path.join(ROOT, 'app.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DepositCreditHardeningTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app_module = _load_app_module()
        from models import db
        import telegram_bot.models  # noqa: F401
        cls.app = cls.app_module.create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, RATE_LIMIT_ENABLED=False)
        assert cls.app.config['SQLALCHEMY_DATABASE_URI'].startswith('sqlite:')
        cls.db = db
        with cls.app.app_context():
            db.drop_all()
            db.create_all()
            cls.app_module.ensure_startup_indexes(cls.app)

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

    _seq = 0

    def _user(self, balance=0, role='user'):
        from models import User
        DepositCreditHardeningTest._seq += 1
        name = f'harduser{DepositCreditHardeningTest._seq}'
        u = User(username=name, email=f'{name}@test.local', role=role, is_active=True, balance=balance)
        u.set_password('Pass12345!')
        self.db.session.add(u)
        self.db.session.commit()
        return u

    def _deposit(self, user, amount, code, status='pending', expired_delta_min=3):
        from models import WalletTransaction
        from app.utils.datetime_utils import utc_now
        tx = WalletTransaction(
            user_id=user.id,
            amount=amount,
            description=code,
            status=status,
            expired_at=utc_now() + timedelta(minutes=expired_delta_min),
        )
        self.db.session.add(tx)
        self.db.session.commit()
        return tx

    def _balance(self, user_id):
        return self.db.session.execute(
            self.db.text('SELECT balance FROM users WHERE id = :i'), {'i': user_id}
        ).scalar()

    def _login(self, client, user):
        return client.post('/auth/login', data={'username': user.username, 'password': 'Pass12345!'})

    def test_parse_bank_amount_blocks_three_decimal_1000x_inflation_and_overflow(self):
        from routes.wallet import _parse_bank_amount, parse_deposit_amount
        self.assertEqual(_parse_bank_amount('50000.000'), 50000.0)
        self.assertEqual(_parse_bank_amount('10000.000'), 10000.0)
        self.assertEqual(_parse_bank_amount('10000,000'), 10000.0)
        self.assertEqual(_parse_bank_amount('0.500'), 0.5)
        self.assertEqual(_parse_bank_amount('50.000'), 50000.0)
        self.assertEqual(_parse_bank_amount('1.000.000'), 1000000.0)
        self.assertEqual(_parse_bank_amount('VND. 50,000'), 50000.0)
        self.assertEqual(_parse_bank_amount('50.000 vnđ.'), 50000.0)
        self.assertEqual(_parse_bank_amount('5e4'), 50000.0)
        self.assertEqual(_parse_bank_amount(True), 0)
        self.assertIsNone(parse_deposit_amount(10 ** 350))

    def test_bank_direction_currency_account_timestamp_and_field_glue(self):
        from routes.wallet import check_bank_transaction, bank_transaction_ref
        from app.utils.datetime_utils import utc_now, format_vn_datetime
        now = utc_now()
        old_vn = format_vn_datetime(now - timedelta(hours=2), with_seconds=True)
        fresh_vn = format_vn_datetime(now + timedelta(seconds=5), with_seconds=True)

        bad_txs = [
            {'description': 'NDADIR1234567', 'creditAmount': '50000', 'debitAmount': '50000', 'refNo': 'D1'},
            {'description': 'NDADIR1234567', 'creditAmount': '50000', 'type': 'OUT', 'refNo': 'D2'},
            {'description': 'NDADIR1234567', 'creditAmount': '50000', 'status': 'FAILED', 'refNo': 'D3'},
            {'description': 'NDADIR1234567', 'creditAmount': '50000', 'currency': 'USD', 'refNo': 'D4'},
            {'description': 'NDADIR1234567', 'creditAmount': '50000', 'accountNo': '9999999999', 'refNo': 'D5'},
            {'description': 'NDADIR1234567', 'creditAmount': '50000', 'transactionDate': old_vn, 'refNo': 'D6'},
            {'description': 'NDADIR', 'addDescription': '1234567', 'creditAmount': '50000', 'refNo': 'D7'},
        ]
        for btx in bad_txs:
            with self.subTest(ref=btx['refNo']):
                self.assertIsNone(check_bank_transaction('NDADIR1234567', 50000, [btx], min_created_at=now))

        good_tx = {
            'description': 'NDADIR1234567',
            'creditAmount': '50,000',
            'debitAmount': '0',
            'currency': 'VND',
            'accountNo': '0002092885414',
            'transactionDate': fresh_vn,
            'refNo': '0',
        }
        matched = check_bank_transaction('NDADIR1234567', 50000, [good_tx], min_created_at=now)
        self.assertIsNotNone(matched)
        # Sentinel '0' must fall back to canonical hash, not literal '0'.
        self.assertTrue(bank_transaction_ref(matched).startswith('H:'))

    def test_cancelled_and_admin_rejected_deposit_cannot_be_resurrected(self):
        from routes import wallet
        admin = self._user(role='admin')
        user = self._user()
        tx = self._deposit(user, 50000, 'NDAREJECT0001')
        with self.app.test_client() as client:
            self._login(client, admin)
            r = client.post(f'/admin/deposits/{tx.id}/mark-received', data={'manual_action': 'rejected'})
            self.assertEqual(r.status_code, 302)
            client.post('/auth/logout')
            self.db.session.expire_all()
            self.assertEqual(self.db.session.get(type(tx), tx.id).status, 'cancelled')

            bank = [{'description': 'NDAREJECT0001', 'creditAmount': '50,000', 'refNo': 'FT-REJ-1'}]
            self._login(client, user)
            with mock.patch.object(wallet, '_fetch_mb_bank_history', return_value=bank):
                r_poll = client.get(f'/wallet/api/check-payment/{tx.id}')
                self.assertEqual(r_poll.get_json()['status'], 'cancelled')
                r_api = client.post(f'/api/wallet/confirm-deposit/{tx.id}')
                self.assertEqual(r_api.status_code, 400)
                r_page = client.get(f'/wallet/deposit/confirm/{tx.id}')
                self.assertEqual(r_page.status_code, 200)
        # Direct helper calls must also refuse cancelled rows.
        self.assertIsNone(wallet.complete_wallet_transaction(self.db.session.get(type(tx), tx.id), source='manual'))
        self.assertEqual(self._balance(user.id), 0)

    def test_manual_approve_prevents_multi_code_replay_even_without_ref(self):
        from routes import wallet
        admin = self._user(role='admin')
        user = self._user()
        tx1 = self._deposit(user, 50000, 'NDAMULTIA0001')
        tx2 = self._deposit(user, 50000, 'NDAMULTIB0002')
        bank = [{'description': 'NDAMULTIA0001 NDAMULTIB0002', 'creditAmount': '50,000', 'refNo': 'FT-MULTI-99'}]

        # Case 1: Bank API unavailable during manual approval -> tx1 has transaction_ref=None.
        with self.app.test_client() as client, mock.patch.object(wallet, 'get_mb_bank_history_api_url', return_value=None):
            self._login(client, admin)
            client.post(f'/admin/deposits/{tx1.id}/mark-received', data={'manual_action': 'received'})
        self.db.session.expire_all()
        self.assertEqual(self._balance(user.id), 50000)

        # Later bank returns the shared transfer -> auto-reconcile MUST NOT credit tx2!
        with mock.patch.object(wallet, '_fetch_mb_bank_history', return_value=bank):
            credited = wallet.reconcile_all_pending_transactions()
        self.assertEqual(credited, 0)
        self.assertEqual(self._balance(user.id), 50000)

    def test_manual_approve_attaches_bank_ref_and_blocks_duplicate_manual_approve(self):
        from routes import wallet
        from models import WalletTransaction
        admin = self._user(role='admin')
        user = self._user()
        tx1 = self._deposit(user, 50000, 'NDAREFATT0001')
        tx2 = self._deposit(user, 50000, 'NDAREFATT0002')
        bank = [{'description': 'NDAREFATT0001 NDAREFATT0002', 'creditAmount': '50,000', 'refNo': 'FT-ATT-88'}]

        with self.app.test_client() as client, \
                mock.patch.object(wallet, 'get_mb_bank_history_api_url', return_value='https://bank.invalid/token123'), \
                mock.patch.object(wallet, '_fetch_mb_bank_history', return_value=bank):
            self._login(client, admin)
            client.post(f'/admin/deposits/{tx1.id}/mark-received', data={'manual_action': 'received'})
            self.db.session.expire_all()
            self.assertEqual(self.db.session.get(WalletTransaction, tx1.id).transaction_ref, 'FT-ATT-88')
            # Second manual approve on tx2 sharing the exact same bank ref must be blocked!
            client.post(f'/admin/deposits/{tx2.id}/mark-received', data={'manual_action': 'received'})
        self.db.session.expire_all()
        self.assertEqual(self._balance(user.id), 50000)
        self.assertFalse(self.db.session.get(WalletTransaction, tx2.id).credited)

    def test_bank_outage_does_not_expire_elapsed_pending_deposit(self):
        from routes import wallet
        from models import WalletTransaction
        user = self._user()
        tx = self._deposit(user, 50000, 'NDAOUTAGEEXP1', expired_delta_min=-2)
        with self.app.test_client() as client, mock.patch.object(wallet, '_fetch_mb_bank_history', return_value=None):
            self._login(client, user)
            r = client.get(f'/wallet/api/check-payment/{tx.id}')
            data = r.get_json()
            self.assertEqual(data['status'], 'pending')
            self.assertIs(data['bank_available'], False)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(WalletTransaction, tx.id).status, 'pending')

    def test_cancel_checks_bank_and_credits_if_already_paid(self):
        from routes import wallet
        from models import WalletTransaction
        user = self._user()
        tx = self._deposit(user, 50000, 'NDACANCELPAID')
        bank = [{'description': 'NDACANCELPAID', 'creditAmount': '50,000', 'refNo': 'FT-CAN-PAID'}]
        with self.app.test_client() as client, \
                mock.patch.object(wallet, 'get_mb_bank_history_api_url', return_value='https://bank.invalid/token123'), \
                mock.patch.object(wallet, '_fetch_mb_bank_history', return_value=bank):
            self._login(client, user)
            r = client.post(f'/wallet/deposit/cancel/{tx.id}')
            self.assertEqual(r.status_code, 302)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(WalletTransaction, tx.id).status, 'completed')
        self.assertEqual(self._balance(user.id), 50000)

    def test_admin_edit_balance_original_bounds_and_fix_negative_balance_safe(self):
        admin = self._user(role='admin')
        target = self._user(balance=100000)
        neg_user = self._user(balance=-5000)
        form = {
            'username': target.username,
            'email': target.email,
            'role': 'user',
            'is_active': 'y',
            'comment_token_concurrency_limit': '3',
            'password': '',
            'confirm_password': '',
        }
        with self.app.test_client() as client:
            self._login(client, admin)
            # Negative/huge balance_original must be rejected, not inflate balance past 10B.
            client.post(f'/admin/users/edit/{target.id}', data={**form, 'balance': '1000', 'balance_original': '-1e12'})
            self.assertEqual(self._balance(target.id), 100000)

            # fix_negative_balance must zero neg_user and NEVER confiscate target's legitimate balance even if run twice.
            client.post('/admin/users/fix-negative-balance')
            client.post('/admin/users/fix-negative-balance')
            self.assertEqual(self._balance(neg_user.id), 0)
            self.assertEqual(self._balance(target.id), 100000)

    def test_preorder_cannot_be_double_refunded_across_telegram_and_web(self):
        from models import Order, OrderItem, Product
        from api import refund_preorder_remaining
        from telegram_bot import services as tg_services
        admin = self._user(role='admin')
        buyer = self._user(balance=0)
        prod = Product(name='PreProd', price=10000, cost_price=0, stock=0)
        self.db.session.add(prod)
        self.db.session.flush()
        order = Order(user_id=buyer.id, total_amount=20000, status='pending', is_preorder=True, preorder_status='waiting')
        self.db.session.add(order)
        self.db.session.flush()
        self.db.session.add(OrderItem(order_id=order.id, product_id=prod.id, product_name='PreProd', quantity=2, price_at_purchase=10000))
        self.db.session.commit()

        # Refund via Telegram first.
        ok, _ = tg_services.refund_order(admin, order.id)
        self.assertTrue(ok)
        self.assertEqual(self._balance(buyer.id), 20000)

        # Web preorder refund must return 0 and NOT double-refund!
        self.db.session.expire_all()
        order = self.db.session.get(Order, order.id)
        self.assertEqual(refund_preorder_remaining(order), 0)
        self.db.session.commit()
        self.assertEqual(self._balance(buyer.id), 20000)

    def test_telegram_link_blocked_during_pending_topup_and_unlink_never_bricks_email(self):
        from telegram_bot import services as tg_services
        web_u = self._user(balance=50000)
        tg = {'id': 777001, 'username': 'u777001', 'first_name': 'Test'}
        auto_u = tg_services.get_user(tg, chat_id=777001)
        # Creating a pending top-up on auto_u must block linking to web_u until resolved.
        res, err = tg_services.create_topup(auto_u, 50000, chat_id=777001)
        self.assertIsNotNone(res, err)
        ok, msg = tg_services.login_web_account(tg, web_u.username, 'Pass12345!')
        self.assertFalse(ok)
        self.assertIn('nạp tiền', msg)

        # Cancel top-up, then link succeeds (auto_u kept because it has WalletTransaction).
        self.assertTrue(tg_services.cancel_topup(auto_u, res['tx'].id))
        ok, _ = tg_services.login_web_account(tg, web_u.username, 'Pass12345!')
        self.assertTrue(ok)

        # Unlink and call get_user again -> must NOT crash with UNIQUE users.email!
        self.assertEqual(tg_services.unlink_account(tg), web_u.id)
        recreated = tg_services.get_user(tg, chat_id=777001)
        self.assertEqual(recreated.id, auto_u.id)

        # Calling unlink_account while on auto-user must be a safe no-op.
        self.assertIsNone(tg_services.unlink_account(tg))

        # Telegram adjust_balance must reject NaN/Inf.
        admin = self._user(role='admin')
        self.assertIsNone(tg_services.adjust_balance(admin, web_u.id, float('nan')))
        self.assertIsNone(tg_services.adjust_balance(admin, web_u.id, float('inf')))
        self.assertEqual(self._balance(web_u.id), 50000)

    def test_telegram_late_payment_notifies_after_expired_and_never_duplicates(self):
        from routes import wallet
        from telegram_bot.bot import Bot, _clean_topup_input
        from telegram_bot.models import TelegramTopup
        self.assertEqual(_clean_topup_input('50000.5'), '50000.5')
        self.assertIsNone(wallet.parse_deposit_amount(_clean_topup_input('50000.5')))
        self.assertEqual(_clean_topup_input('100.000đ'), '100000')

        user = self._user()
        tx = self._deposit(user, 50000, 'NDALATETG0001', status='expired', expired_delta_min=-5)
        topup = TelegramTopup(wallet_tx_id=tx.id, chat_id=888001, notified=False, qr_message_id=9001)
        self.db.session.add(topup)
        self.db.session.commit()

        sent = []
        bot = Bot(self.app, '123456:fake-token-for-unit-test-only-0000000000')
        bot.client.call_async = lambda method, **kw: sent.append((method, kw))

        # 1. Expired notification fires once.
        bot._notify_topup(self.db.session.get(TelegramTopup, topup.id))
        self.assertEqual(sum(1 for m, _ in sent if m == 'sendMessage'), 1)
        self.assertIn('hết hạn', [kw.get('text', '') for m, kw in sent if m == 'sendMessage'][0])
        # Second poll while still expired must not resend.
        bot._notify_topup(self.db.session.get(TelegramTopup, topup.id))
        self.assertEqual(sum(1 for m, _ in sent if m == 'sendMessage'), 1)

        # 2. Late payment arrives -> completed -> MUST notify success once!
        self.assertIsNotNone(wallet.complete_wallet_transaction(tx, source='auto', transaction_ref='FT-LATE-TG-1'))
        self.db.session.commit()
        sent.clear()
        bot._notify_topup(self.db.session.get(TelegramTopup, topup.id))
        msgs = [kw.get('text', '') for m, kw in sent if m == 'sendMessage']
        self.assertEqual(len(msgs), 1)
        self.assertIn('Nạp tiền thành công', msgs[0])
        # Re-running _notify_topup must NOT send a duplicate success notice!
        bot._notify_topup(self.db.session.get(TelegramTopup, topup.id))
        self.assertEqual(sum(1 for m, _ in sent if m == 'sendMessage'), 1)

    def test_partial_unique_index_blocks_duplicate_credited_bank_ref(self):
        from sqlalchemy.exc import IntegrityError
        user = self._user()
        tx1 = self._deposit(user, 50000, 'NDADUPREF0001')
        tx2 = self._deposit(user, 50000, 'NDADUPREF0002')
        self.db.session.execute(
            self.db.text("UPDATE wallet_transactions SET status='completed', credited=1, transaction_ref='FT-UNIQ-1' WHERE id=:id"),
            {'id': tx1.id},
        )
        self.db.session.commit()
        with self.assertRaises(IntegrityError):
            self.db.session.execute(
                self.db.text("UPDATE wallet_transactions SET status='completed', credited=1, transaction_ref='FT-UNIQ-1' WHERE id=:id"),
                {'id': tx2.id},
            )
            self.db.session.commit()
        self.db.session.rollback()


if __name__ == '__main__':
    unittest.main()
