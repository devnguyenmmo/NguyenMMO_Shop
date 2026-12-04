"""Comprehensive security and regression tests for Milestone M2 deliverables."""

import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from datetime import timedelta
from unittest.mock import MagicMock, patch

from sqlalchemy import create_engine, inspect, text

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def _load_app_module(name='shop_m2_test'):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'app.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _extract_csrf_from_html(html: str) -> str:
    import re
    m = re.search(r'<meta\s+name=["\']csrf-token["\']\s+content=["\']([^"\']+)["\']', html)
    if m:
        return m.group(1)
    m = re.search(r'name=["\']csrf_token["\'][^>]*value=["\']([^"\']+)["\']', html)
    return m.group(1) if m else ''


class M2SecurityCoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.db_path = Path(cls.tmpdir.name) / 'm2_test.db'
        cls.env_patch = patch.dict(os.environ, {
            'DATABASE_URL': f'sqlite:///{cls.db_path}',
            'SECRET_KEY': 'm2-core-test-secret-key-0123456789',
            'TELEGRAM_BOT_TOKEN': '',
            'ENABLE_DEV_SEED': '0',
            'PREFERRED_URL_SCHEME': 'http',
        })
        cls.env_patch.start()
        cls.app_mod = _load_app_module('shop_app_m2_core')
        cls.app = cls.app_mod.create_app()
        cls.app.config.update(
            TESTING=True,
            WTF_CSRF_ENABLED=True,
            RATE_LIMIT_ENABLED=True,
        )
        from models import db
        cls.db = db
        with cls.app.app_context():
            db.create_all()

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            cls.db.session.remove()
            cls.db.engine.dispose()
        cls.env_patch.stop()
        cls.tmpdir.cleanup()

    def setUp(self):
        from utils.rate_limit import limiter
        limiter.reset()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = True
        self.app.config['RATE_LIMIT_ENABLED'] = True

    def tearDown(self):
        with self.app.app_context():
            self.db.session.rollback()
            self.db.session.remove()

    _seq = 0

    def _create_user(self, role='user', password='StrongPass123!', active=True, balance=0.0):
        from models import User
        with self.app.app_context():
            M2SecurityCoreTests._seq += 1
            n = M2SecurityCoreTests._seq
            u = User(
                username=f'm2user_{n}',
                email=f'm2user_{n}@example.test',
                role=role,
                is_active=active,
                balance=balance,
            )
            u.set_password(password)
            self.db.session.add(u)
            self.db.session.commit()
            return {'id': u.id, 'username': u.username, 'email': u.email, 'session_version': u.session_version}

    def _get_user(self, user_id):
        from models import User
        with self.app.app_context():
            u = self.db.session.get(User, user_id)
            return {
                'id': u.id,
                'username': u.username,
                'email': u.email,
                'role': u.role,
                'is_active': u.is_active,
                'session_version': u.session_version,
                'discount_percent': u.discount_percent,
                'pw_ok_old': u.check_password('OldPass123!'),
                'pw_ok_new': u.check_password('NewStrongPass123!'),
            }

    def _login_with_csrf(self, client, username, password, environ_base=None):
        kw = {'environ_base': environ_base} if environ_base else {}
        page = client.get('/auth/login', **kw)
        csrf = _extract_csrf_from_html(page.get_data(as_text=True))
        return client.post(
            '/auth/login',
            data={'username': username, 'password': password, 'csrf_token': csrf},
            follow_redirects=False,
            **kw,
        )

    # ------------------------------------------------------------------
    # 1. OTP Password-Reset Bypass & Hardening
    # ------------------------------------------------------------------
    def test_email_helper_csprng_no_hardcoded_creds_and_timeout(self):
        src = (ROOT / 'utils' / 'email_helper.py').read_text(encoding='utf-8')
        self.assertNotIn('duyanhgpt', src)
        self.assertNotIn('naypdtfphkuoutri', src)
        self.assertNotIn('import random', src)
        self.assertIn('secrets.randbelow', src)

        from utils.email_helper import generate_otp, send_verification_email
        otp = generate_otp()
        self.assertTrue(100000 <= otp <= 999999)

        with patch.dict(os.environ, {'SMTP_USER': '', 'SMTP_USERNAME': '', 'SMTP_PASS': '', 'SMTP_PASSWORD': ''}):
            self.assertFalse(send_verification_email('a@example.test', str(otp)))

        mock_smtp = MagicMock()
        mock_server = mock_smtp.return_value.__enter__.return_value
        with patch.dict(os.environ, {'SMTP_USER': 'sender@example.test', 'SMTP_PASS': 'secret-pass'}), \
                patch('utils.email_helper.smtplib.SMTP', mock_smtp):
            ok = send_verification_email('user@example.test', '123456', purpose='reset_password')
        self.assertTrue(ok)
        mock_smtp.assert_called_once()
        self.assertEqual(mock_smtp.call_args.kwargs.get('timeout'), 10)
        mock_server.starttls.assert_called_once()

    def test_otp_password_reset_bypass_blocked_and_single_use_consumed(self):
        from models import EmailVerification
        from app.utils.datetime_utils import utc_now

        victim = self._create_user(password='OldPass123!')
        with self.app.app_context():
            # Seed a historical already-verified reset row (the old bypass vector)
            old_row = EmailVerification(
                email=victim['email'],
                otp_code='******',
                purpose='reset_password',
                is_verified=True,
                expires_at=utc_now() + timedelta(minutes=5),
            )
            old_row.set_otp('111111')
            old_row.is_verified = True
            self.db.session.add(old_row)
            self.db.session.commit()

        c = self.app.test_client()
        login_page = c.get('/auth/login')
        csrf = _extract_csrf_from_html(login_page.get_data(as_text=True))

        # Attacker triggers send_otp_only=true -> must NOT set reset_password_data
        with patch('routes.auth.send_verification_email', return_value=True):
            r = c.post(
                '/auth/forgot-password',
                data={'email': victim['email'], 'send_otp_only': 'true', 'csrf_token': csrf},
            )
        self.assertEqual(r.status_code, 200)
        with c.session_transaction() as sess:
            self.assertIn('reset_otp_pending', sess)
            self.assertNotIn('reset_password_data', sess)

        # Direct POST to /auth/reset-password must fail!
        r_bypass = c.post(
            '/auth/reset-password',
            data={'password': 'HackedPass123!', 'confirm_password': 'HackedPass123!', 'csrf_token': csrf},
            follow_redirects=False,
        )
        self.assertEqual(r_bypass.status_code, 302)
        self.assertIn('/auth/forgot-password', r_bypass.headers['Location'])
        self.assertTrue(self._get_user(victim['id'])['pw_ok_old'])

        # Verify EmailVerification stored hashed OTP and not plaintext
        with self.app.app_context():
            latest = EmailVerification.query.filter_by(
                email=victim['email'], purpose='reset_password', is_verified=False
            ).order_by(EmailVerification.id.desc()).first()
            self.assertIsNotNone(latest)
            self.assertEqual(latest.otp_code, '******')
            self.assertTrue(latest.otp_hash)
            latest_id = latest.id

        # 5 wrong guesses lock out the OTP row and persist attempts
        for _ in range(5):
            r_bad = c.post(
                '/auth/verify-reset-password',
                data={'otp_code': '000000', 'csrf_token': csrf},
                environ_base={'REMOTE_ADDR': '198.51.100.77'},
            )
            self.assertEqual(r_bad.status_code, 200)
        with self.app.app_context():
            latest_refreshed = self.db.session.get(EmailVerification, latest_id)
            self.assertEqual(latest_refreshed.attempts, 5)
            ok_after_lock, _ = latest_refreshed.verify('000000')
            self.assertFalse(ok_after_lock)

        # Now test standard form POST flow on /auth/forgot-password with real OTP
        captured = []
        with patch('routes.auth.send_verification_email', side_effect=lambda e, code, purpose='reset_password': captured.append(code) or True):
            r_std = c.post(
                '/auth/forgot-password',
                data={'email': victim['email'], 'csrf_token': csrf},
                environ_base={'REMOTE_ADDR': '198.51.100.78'},
                follow_redirects=False,
            )
        self.assertEqual(r_std.status_code, 302)
        self.assertIn('/auth/verify-reset-password', r_std.headers['Location'])
        self.assertEqual(len(captured), 1)
        real_otp = captured[0]

        # Wrong guess with valid session fails, then real OTP succeeds
        c.post('/auth/verify-reset-password', data={'otp_code': '999999', 'csrf_token': csrf}, environ_base={'REMOTE_ADDR': '198.51.100.79'})
        r_ok = c.post(
            '/auth/verify-reset-password',
            data={'otp_code': real_otp, 'csrf_token': csrf},
            environ_base={'REMOTE_ADDR': '198.51.100.79'},
            follow_redirects=False,
        )
        self.assertEqual(r_ok.status_code, 302)
        self.assertIn('/auth/reset-password', r_ok.headers['Location'])

        # Expired reset window is rejected
        with c.session_transaction() as sess:
            orig_data = dict(sess['reset_password_data'])
            sess['reset_password_data'] = {**orig_data, 'expires_at': time.time() - 10}
        r_exp = c.get('/auth/reset-password', follow_redirects=False)
        self.assertEqual(r_exp.status_code, 302)
        self.assertIn('/auth/forgot-password', r_exp.headers['Location'])

        # Restore valid reset session and complete reset
        with c.session_transaction() as sess:
            sess['reset_password_data'] = orig_data
        old_ver = victim['session_version']
        r_done = c.post(
            '/auth/reset-password',
            data={'password': 'NewStrongPass123!', 'confirm_password': 'NewStrongPass123!', 'csrf_token': csrf},
            follow_redirects=False,
        )
        self.assertEqual(r_done.status_code, 302)
        self.assertIn('/auth/login', r_done.headers['Location'])

        u_after = self._get_user(victim['id'])
        self.assertTrue(u_after['pw_ok_new'])
        self.assertEqual(u_after['session_version'], old_ver + 1)
        # All reset_password rows consumed atomically
        with self.app.app_context():
            self.assertEqual(
                EmailVerification.query.filter_by(email=victim['email'], purpose='reset_password').count(),
                0,
            )

        # Replay of reset_password with saved session data must fail
        with c.session_transaction() as sess:
            sess['reset_password_data'] = orig_data
        r_replay = c.post(
            '/auth/reset-password',
            data={'password': 'ReplayPass123!', 'confirm_password': 'ReplayPass123!', 'csrf_token': csrf},
            follow_redirects=False,
        )
        self.assertEqual(r_replay.status_code, 302)
        self.assertTrue(self._get_user(victim['id'])['pw_ok_new'])

    def test_forgot_password_enumeration_parity_and_resend_post_only(self):
        c1 = self.app.test_client()
        c2 = self.app.test_client()
        csrf1 = _extract_csrf_from_html(c1.get('/auth/login').get_data(as_text=True))
        csrf2 = _extract_csrf_from_html(c2.get('/auth/login').get_data(as_text=True))
        user = self._create_user()

        with patch('routes.auth.send_verification_email', return_value=True):
            r_real = c1.post('/auth/forgot-password', data={'email': user['email'], 'send_otp_only': 'true', 'csrf_token': csrf1}, environ_base={'REMOTE_ADDR': '198.51.100.81'})
            r_fake = c2.post('/auth/forgot-password', data={'email': 'nonexistent@example.test', 'send_otp_only': 'true', 'csrf_token': csrf2}, environ_base={'REMOTE_ADDR': '198.51.100.82'})
        self.assertEqual(r_real.status_code, r_fake.status_code)
        self.assertEqual(r_real.get_json(), r_fake.get_json())
        self.assertEqual('Set-Cookie' in r_real.headers, 'Set-Cookie' in r_fake.headers)

        # GET resend-otp must be 405
        self.assertEqual(c1.get('/auth/resend-otp/reset_password').status_code, 405)

    # ------------------------------------------------------------------
    # 2. Session Rotation, ApiKey, Secrets & Migrations
    # ------------------------------------------------------------------
    def test_session_version_rotation_invalidates_old_sessions(self):
        user = self._create_user(password='Pass12345!')
        admin = self._create_user(role='admin', password='AdminPass123!')

        # Client A and Client B both log in as user
        ca = self.app.test_client()
        cb = self.app.test_client()
        self.assertEqual(self._login_with_csrf(ca, user['username'], 'Pass12345!').status_code, 302)
        self.assertEqual(self._login_with_csrf(cb, user['username'], 'Pass12345!').status_code, 302)
        self.assertEqual(ca.get('/account/').status_code, 200)
        self.assertEqual(cb.get('/account/').status_code, 200)

        # Client A changes password -> Client A stays logged in, Client B is kicked out
        csrf_a = _extract_csrf_from_html(ca.get('/account/change-password').get_data(as_text=True))
        r_pw = ca.post('/account/change-password', data={
            'current_password': 'Pass12345!',
            'new_password': 'NewPass12345!',
            'confirm_new_password': 'NewPass12345!',
            'csrf_token': csrf_a,
        }, follow_redirects=False)
        self.assertEqual(r_pw.status_code, 302)
        self.assertEqual(ca.get('/account/').status_code, 200)
        self.assertEqual(cb.get('/account/', follow_redirects=False).status_code, 302)

        # Logout rotates session_version too (copied cookie cannot be reused)
        ca_cookie = ca.get_cookie('session').value
        csrf_a2 = _extract_csrf_from_html(ca.get('/account/').get_data(as_text=True))
        self.assertEqual(ca.post('/auth/logout', data={'csrf_token': csrf_a2}, follow_redirects=False).status_code, 302)
        cc = self.app.test_client()
        cc.set_cookie('session', ca_cookie)
        self.assertEqual(cc.get('/account/', follow_redirects=False).status_code, 302)

        # Admin toggle_user_status & edit_user rotate session
        cd = self.app.test_client()
        self.assertEqual(self._login_with_csrf(cd, user['username'], 'NewPass12345!').status_code, 302)
        self.assertEqual(cd.get('/account/').status_code, 200)

        c_admin = self.app.test_client()
        self.assertEqual(self._login_with_csrf(c_admin, admin['username'], 'AdminPass123!').status_code, 302)
        csrf_adm = _extract_csrf_from_html(c_admin.get('/admin/users').get_data(as_text=True))
        # Lock then unlock user -> old session cd must be invalidated
        c_admin.post(f'/admin/users/toggle-status/{user["id"]}', data={'csrf_token': csrf_adm})
        self.assertEqual(cd.get('/account/', follow_redirects=False).status_code, 302)
        c_admin.post(f'/admin/users/toggle-status/{user["id"]}', data={'csrf_token': csrf_adm})
        self.assertEqual(cd.get('/account/', follow_redirects=False).status_code, 302)

    def test_load_user_unversioned_only_in_testing_with_v1(self):
        from models import User
        user = self._create_user()
        c = self.app.test_client()
        with c.session_transaction() as sess:
            sess['_user_id'] = str(user['id'])
        self.assertEqual(c.get('/account/').status_code, 200)

        # When TESTING is False, unversioned _user_id is rejected
        self.app.config['TESTING'] = False
        try:
            self.assertEqual(c.get('/account/', follow_redirects=False).status_code, 302)
        finally:
            self.app.config['TESTING'] = True

        # After rotate_session (version=2), unversioned _user_id is rejected even in TESTING
        with self.app.app_context():
            u = self.db.session.get(User, user['id'])
            u.rotate_session()
            self.db.session.commit()
        self.assertEqual(c.get('/account/', follow_redirects=False).status_code, 302)

    def test_api_key_fast_hash_expiry_and_one_time_display(self):
        from models import ApiKey
        from app.utils.datetime_utils import utc_now

        raw = ApiKey.generate_key()
        user = self._create_user(password='Pass12345!')
        with self.app.app_context():
            hashed = ApiKey.hash_key(raw)
            self.assertTrue(hashed.startswith('hmac_sha256$'))
            self.assertNotIn('scrypt:', hashed)

            expired_key = ApiKey(
                user_id=user['id'],
                key_hash=hashed,
                key_prefix=raw[:16],
                key_value=None,
                name='exp',
                is_active=True,
                expires_at=utc_now() - timedelta(seconds=10),
            )
            self.db.session.add(expired_key)
            self.db.session.commit()
            self.assertFalse(expired_key.verify_key(raw))

            # Legacy scrypt hash still supported
            from werkzeug.security import generate_password_hash
            legacy = ApiKey(user_id=user['id'], key_hash=generate_password_hash(raw), key_prefix=raw[:16], name='legacy', is_active=True)
            self.assertTrue(legacy.verify_key(raw))

        # Web create_api_key stores key_value=None and displays raw_key once only
        c = self.app.test_client()
        self._login_with_csrf(c, user['username'], 'Pass12345!')
        csrf = _extract_csrf_from_html(c.get('/account/').get_data(as_text=True))
        r_create = c.post('/account/api-keys/create', data={'csrf_token': csrf}, follow_redirects=True)
        html_once = r_create.get_data(as_text=True)
        with self.app.app_context():
            created = ApiKey.query.filter_by(user_id=user['id'], name='Token 2').first()
            self.assertIsNotNone(created)
            self.assertIsNone(created.key_value)
            prefix = created.key_prefix
            created_id = created.id

        self.assertIn(prefix, html_once)

        # Subsequent GET /account/ must NOT contain full raw_key
        import re
        m = re.search(r'id="newlyCreatedTokenCode">([^<]+)<', html_once)
        self.assertIsNotNone(m)
        full_token = m.group(1).strip()
        with self.app.app_context():
            self.assertTrue(self.db.session.get(ApiKey, created_id).verify_key(full_token))
        html_second = c.get('/account/').get_data(as_text=True)
        self.assertNotIn(full_token, html_second)
        self.assertIn(prefix, html_second)

    def test_secret_key_fail_closed_seed_gating_and_startup_columns(self):
        # Fail-closed SECRET_KEY for postgresql and production
        with patch.dict(os.environ, {'DATABASE_URL': 'postgresql://u:p@host/db', 'SECRET_KEY': ''}):
            with self.assertRaisesRegex(RuntimeError, 'SECRET_KEY'):
                self.app_mod.create_app()
        with patch.dict(os.environ, {'DATABASE_URL': f'sqlite:///{self.db_path}', 'SECRET_KEY': '', 'FLASK_ENV': 'production'}):
            with self.assertRaisesRegex(RuntimeError, 'SECRET_KEY'):
                self.app_mod.create_app()

        # seed_data has no hardcoded admin123/user123 literals
        app_src = (ROOT / 'app.py').read_text(encoding='utf-8')
        self.assertNotIn('admin123', app_src)
        self.assertNotIn('user123', app_src)

        # Cookie durations configured
        self.assertEqual(self.app.config['PERMANENT_SESSION_LIFETIME'], timedelta(hours=24))
        self.assertEqual(self.app.config['REMEMBER_COOKIE_DURATION'], timedelta(days=14))

        # ensure_startup_columns adds all M2 columns on legacy schema with 1 inspect() call
        eng = create_engine('sqlite://')
        try:
            with eng.begin() as conn:
                conn.execute(text('CREATE TABLE products (id INTEGER PRIMARY KEY)'))
                conn.execute(text('CREATE TABLE categories (id INTEGER PRIMARY KEY)'))
                conn.execute(text('CREATE TABLE users (id INTEGER PRIMARY KEY)'))
                conn.execute(text('CREATE TABLE email_verifications (id INTEGER PRIMARY KEY)'))
                conn.execute(text('CREATE TABLE api_keys (id INTEGER PRIMARY KEY)'))
            from contextlib import nullcontext
            from types import SimpleNamespace
            fake_app = SimpleNamespace(app_context=nullcontext)
            with patch.object(self.app_mod, 'db', SimpleNamespace(engine=eng, text=text)), \
                    patch('sqlalchemy.inspect', wraps=inspect) as spy_inspect:
                self.app_mod.ensure_startup_columns(fake_app)
                spy_inspect.assert_called_once_with(eng)
            self.assertIn('session_version', {c['name'] for c in inspect(eng).get_columns('users')})
            self.assertTrue({'attempts', 'otp_hash', 'reset_token_hash'} <= {c['name'] for c in inspect(eng).get_columns('email_verifications')})
            self.assertTrue({'expires_at', 'scopes'} <= {c['name'] for c in inspect(eng).get_columns('api_keys')})
        finally:
            eng.dispose()

    # ------------------------------------------------------------------
    # 3. Auth, Password Policy, Admin Guards, Discounts, Weather
    # ------------------------------------------------------------------
    def test_valid_logins_never_lock_out_and_failed_logins_do_429(self):
        user = self._create_user(password='Pass12345!')
        for i in range(25):
            c = self.app.test_client()
            r = self._login_with_csrf(c, user['username'], 'Pass12345!', environ_base={'REMOTE_ADDR': f'198.51.100.{10 + i}'})
            self.assertEqual(r.status_code, 302)

        for i in range(21):
            c = self.app.test_client()
            self._login_with_csrf(c, user['username'], 'WrongPass123!', environ_base={'REMOTE_ADDR': f'198.51.101.{10 + i}'})
        c_final = self.app.test_client()
        r_locked = self._login_with_csrf(c_final, user['username'], 'Pass12345!', environ_base={'REMOTE_ADDR': '198.51.101.200'})
        self.assertEqual(r_locked.status_code, 429)
        self.assertTrue(r_locked.headers.get('Retry-After'))

    def test_password_policy_and_admin_self_and_last_admin_guards(self):
        admin = self._create_user(role='admin', password='AdminPass123!')
        c = self.app.test_client()
        self._login_with_csrf(c, admin['username'], 'AdminPass123!')
        csrf = _extract_csrf_from_html(c.get('/admin/users/add').get_data(as_text=True))

        # add_user rejects empty or short password
        r_no_pw = c.post('/admin/users/add', data={
            'username': 'newuser1', 'email': 'newuser1@example.test',
            'password': '', 'role': 'user', 'comment_token_concurrency_limit': '3',
            'is_active': 'y', 'csrf_token': csrf,
        })
        self.assertEqual(r_no_pw.status_code, 200)
        from models import User
        with self.app.app_context():
            self.assertIsNone(User.query.filter_by(username='newuser1').first())

        r_short_pw = c.post('/admin/users/add', data={
            'username': 'newuser2', 'email': 'newuser2@example.test',
            'password': '1234567', 'role': 'user', 'comment_token_concurrency_limit': '3',
            'is_active': 'y', 'csrf_token': csrf,
        })
        self.assertEqual(r_short_pw.status_code, 200)
        with self.app.app_context():
            self.assertIsNone(User.query.filter_by(username='newuser2').first())

        # edit_user blocks self-demotion and self-deactivation
        c.post(f'/admin/users/edit/{admin["id"]}', data={
            'username': admin['username'], 'email': admin['email'],
            'password': '', 'role': 'user', 'comment_token_concurrency_limit': '3',
            'is_active': 'y', 'csrf_token': csrf,
        })
        self.assertEqual(self._get_user(admin['id'])['role'], 'admin')

        c.post(f'/admin/users/edit/{admin["id"]}', data={
            'username': admin['username'], 'email': admin['email'],
            'password': '', 'role': 'admin', 'comment_token_concurrency_limit': '3',
            'csrf_token': csrf,
        })
        self.assertTrue(self._get_user(admin['id'])['is_active'])

        # Ensure only 1 active admin exists in DB, then create admin2 and verify toggle works
        with self.app.app_context():
            for other_adm in User.query.filter(User.role == 'admin', User.id != admin['id']).all():
                other_adm.is_active = False
            self.db.session.commit()

        admin2 = self._create_user(role='admin', password='AdminPass123!')
        c2 = self.app.test_client()
        self._login_with_csrf(c2, admin2['username'], 'AdminPass123!')
        csrf2 = _extract_csrf_from_html(c2.get('/admin/users').get_data(as_text=True))
        c2.post(f'/admin/users/toggle-status/{admin["id"]}', data={'csrf_token': csrf2})
        self.assertFalse(self._get_user(admin['id'])['is_active'])
        c2.post(f'/admin/users/toggle-status/{admin["id"]}', data={'csrf_token': csrf2})
        self.assertTrue(self._get_user(admin['id'])['is_active'])

        # RegisterForm & ChangePasswordForm & BuyProductForm boundaries
        from forms import RegisterForm, ChangePasswordForm, BuyProductForm
        self.app.config['WTF_CSRF_ENABLED'] = False
        try:
            with self.app.app_context():
                bf = BuyProductForm(data={'quantity': 10001})
                self.assertFalse(bf.validate())
                bf_ok = BuyProductForm(data={'quantity': 10000})
                self.assertTrue(bf_ok.validate())
                rf_short = RegisterForm(data={'username': 'abc_new', 'email': 'abc@example.test', 'password': '1234567', 'confirm_password': '1234567'})
                self.assertFalse(rf_short.validate())
                cpf_short = ChangePasswordForm(data={'current_password': 'OldPass123!', 'new_password': '1234567', 'confirm_new_password': '1234567'})
                self.assertFalse(cpf_short.validate())
        finally:
            self.app.config['WTF_CSRF_ENABLED'] = True

    def test_discounts_and_weather_validation_masking_and_caching(self):
        user = self._create_user(password='Pass12345!')
        admin = self._create_user(role='admin', password='AdminPass123!')
        c = self.app.test_client()
        self._login_with_csrf(c, user['username'], 'Pass12345!')
        csrf = _extract_csrf_from_html(c.get('/').get_data(as_text=True))

        # Non-dict JSON & negative/NaN total rejected with 400
        self.assertEqual(c.post('/admin/discounts/api/validate', json=[1, 2], headers={'X-CSRFToken': csrf}).status_code, 400)
        self.assertEqual(c.post('/admin/discounts/api/validate', json={'code': 'X', 'order_total': -10}, headers={'X-CSRFToken': csrf}).status_code, 400)
        self.assertEqual(c.post('/admin/discounts/api/validate', json={'code': 'X', 'order_total': 'NaN'}, headers={'X-CSRFToken': csrf}).status_code, 400)

        # Admin set_user_discount rejects NaN
        ca = self.app.test_client()
        self._login_with_csrf(ca, admin['username'], 'AdminPass123!')
        csrf_a = _extract_csrf_from_html(ca.get('/admin/discounts/').get_data(as_text=True))
        ca.post('/admin/discounts/users/set', data={'username': user['username'], 'discount_percent': 'nan', 'csrf_token': csrf_a})
        self.assertEqual(self._get_user(user['id'])['discount_percent'], 0)

        # Weather validation & error masking & caching
        self.assertEqual(c.get('/api/weather/forecast?lat=999&lon=10').status_code, 400)
        self.assertEqual(c.get('/api/weather/forecast?lat=nan&lon=10').status_code, 400)
        self.assertEqual(c.get('/api/weather/24hours?lat=10&lon=10&date=2026-01-01%26injected=1').status_code, 400)

        with patch('routes.main.requests.get', side_effect=RuntimeError('SECRET_INTERNAL_TRACEBACK')):
            r_err = c.get('/api/weather/location')
        self.assertEqual(r_err.status_code, 500)
        self.assertNotIn('SECRET_INTERNAL_TRACEBACK', r_err.get_data(as_text=True))

        fake_resp = MagicMock()
        fake_resp.json.return_value = {
            'hourly': {'time': ['2026-01-01T00:00'], 'temperature_2m': [25.0], 'weather_code': [0], 'precipitation': [0.0], 'wind_speed_10m': [5.0]}
        }
        with patch('routes.main.requests.get', return_value=fake_resp) as mock_get:
            r1 = c.get('/api/weather/forecast?lat=0.0&lon=0.0&hours=1')
            r2 = c.get('/api/weather/forecast?lat=0.0&lon=0.0&hours=1')
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(mock_get.call_count, 1)

    def test_admin_catalog_bounded_accounts(self):
        from models import Product, Category, AccountItem
        admin = self._create_user(role='admin', password='AdminPass123!')
        with self.app.app_context():
            cat = Category(name='BoundedCat')
            self.db.session.add(cat)
            self.db.session.flush()
            prod = Product(name='BoundedProd', price=100, cost_price=0, stock=250, category_id=cat.id, category='BoundedCat')
            self.db.session.add(prod)
            self.db.session.flush()
            for i in range(250):
                self.db.session.add(AccountItem(product_id=prod.id, account_data=f'uid_{i}|pw_{i}'))
            self.db.session.commit()

        c = self.app.test_client()
        self._login_with_csrf(c, admin['username'], 'AdminPass123!')
        html = c.get('/admin/catalog').get_data(as_text=True)
        # Default page size is 100 -> uid_0 (oldest, since ordered desc) is not rendered in initial 100-row slice
        self.assertIn('uid_249|pw_249', html)
        self.assertNotIn('uid_0|pw_0', html)

    # ------------------------------------------------------------------
    # 4. CSRF, Bearer Contract, Headers, Open Redirect & XSS
    # ------------------------------------------------------------------
    def test_csrf_and_bearer_contract_on_api_and_tools(self):
        from models import ApiKey
        user = self._create_user(password='Pass12345!')
        raw_key = ApiKey.generate_key()
        with self.app.app_context():
            api_key = ApiKey(
                user_id=user['id'],
                key_hash=ApiKey.hash_key(raw_key),
                key_prefix=raw_key[:16],
                key_value=None,
                name='m2-bearer',
                is_active=True,
            )
            self.db.session.add(api_key)
            self.db.session.commit()

        # 1. Cookie-authenticated POST /api/orders without X-CSRFToken -> 400 JSON
        c = self.app.test_client()
        self._login_with_csrf(c, user['username'], 'Pass12345!')
        r_no_csrf = c.post('/api/orders', json={'product_id': 1, 'quantity': 1})
        self.assertEqual(r_no_csrf.status_code, 400)
        self.assertFalse(r_no_csrf.get_json()['success'])

        # 2. Cookie-authenticated POST /tools/chat-ai without X-CSRFToken -> 400
        r_tools_no_csrf = c.post('/tools/chat-ai', json={'message': 'hi'})
        self.assertEqual(r_tools_no_csrf.status_code, 400)

        # 3. Invalid Bearer header + valid session cookie -> MUST return 401 (never fall back to cookie)
        r_bad_bearer = c.post(
            '/api/orders',
            json={'product_id': 1, 'quantity': 1},
            headers={'Authorization': 'Bearer invalid-token-1234567890'},
        )
        self.assertEqual(r_bad_bearer.status_code, 401)

        # 4. Valid Bearer header + valid session cookie on isolated app -> load_user returns None, g.api_user is Bearer user, CSRF skipped
        other_user = self._create_user(password='Pass12345!')
        bearer_app = self.app_mod.create_app()
        bearer_app.config.update(TESTING=True, WTF_CSRF_ENABLED=True, RATE_LIMIT_ENABLED=True)
        from flask import g, request as fl_request
        from flask_login import current_user as fl_user
        captured = {}

        @bearer_app.after_request
        def _capture_bearer_state(resp):
            if fl_request.path == '/api/orders' and fl_request.headers.get('Authorization', '').startswith('Bearer '):
                captured['is_cookie_auth'] = fl_user.is_authenticated
                captured['api_user_id'] = getattr(g, 'api_user', None).id if getattr(g, 'api_user', None) else None
                captured['bearer_only'] = getattr(g, '_bearer_auth_only', False)
            return resp

        c_other = bearer_app.test_client()
        self._login_with_csrf(c_other, other_user['username'], 'Pass12345!')
        r_bearer_ok = c_other.post(
            '/api/orders',
            json={'product_id': 999999, 'quantity': 1},
            headers={'Authorization': f'Bearer {raw_key}'},
        )
        # CSRF must NOT block valid Bearer requests (no 400 CSRF / 401 / 403); non-existent product reaches 404
        self.assertNotIn(r_bearer_ok.status_code, (400, 401, 403))
        self.assertEqual(r_bearer_ok.status_code, 404)
        self.assertFalse(captured['is_cookie_auth'])
        self.assertEqual(captured['api_user_id'], user['id'])
        self.assertTrue(captured['bearer_only'])

        # 5. Unauthenticated POST /api/orders (no cookie, no Bearer, no CSRF) -> 401
        c_anon = self.app.test_client()
        r_anon = c_anon.post('/api/orders', json={'product_id': 1, 'quantity': 1}, environ_base={'REMOTE_ADDR': '198.51.100.199'})
        self.assertEqual(r_anon.status_code, 401)

    def test_post_only_logout_and_lang_open_redirects_and_xss_sinks(self):
        user = self._create_user(password='Pass12345!')
        admin = self._create_user(role='admin', password='AdminPass123!')

        # Open redirect blocked on /auth/login?next=/\evil.com
        c = self.app.test_client()
        csrf = _extract_csrf_from_html(c.get('/auth/login').get_data(as_text=True))
        r_login = c.post(
            '/auth/login?next=/\\evil.com',
            data={'username': user['username'], 'password': 'Pass12345!', 'csrf_token': csrf},
            follow_redirects=False,
        )
        self.assertEqual(r_login.status_code, 302)
        self.assertEqual(r_login.headers['Location'], '/')

        # GET /auth/logout -> 405; POST /auth/logout without CSRF -> 400; with CSRF -> 302
        self.assertEqual(c.get('/auth/logout').status_code, 405)
        self.assertEqual(c.post('/auth/logout').status_code, 400)
        csrf_u = _extract_csrf_from_html(c.get('/').get_data(as_text=True))
        self.assertTrue(csrf_u)
        self.assertEqual(c.post('/auth/logout', data={'csrf_token': csrf_u}, follow_redirects=False).status_code, 302)

        # Admin notification link_url rejects javascript: XSS and admin referrer redirects block external host
        ca = self.app.test_client()
        self._login_with_csrf(ca, admin['username'], 'AdminPass123!')
        csrf_a = _extract_csrf_from_html(ca.get('/admin/notifications').get_data(as_text=True))
        ca.post('/admin/notifications', data={
            'title': 'Notice 1',
            'body': 'Body 1',
            'link_url': 'javascript:alert(1)',
            'is_active': 'on',
            'csrf_token': csrf_a,
        })
        from models import SiteNotification
        with self.app.app_context():
            self.assertIsNone(SiteNotification.query.filter_by(title='Notice 1').first())

        r_ref = ca.post(
            '/admin/users/fix-negative-balance',
            data={'csrf_token': csrf_a},
            headers={'Referer': 'https://evil.example/phish'},
            follow_redirects=False,
        )
        self.assertEqual(r_ref.status_code, 302)
        self.assertEqual(r_ref.headers['Location'], '/admin/users')

        # Template XSS sinks fixed
        home_src = (ROOT / 'templates' / 'home.html').read_text(encoding='utf-8')
        self.assertNotIn('errDiv.innerHTML = errorMsg', home_src)
        self.assertIn('errDiv.textContent = errorMsg', home_src)
        self.assertIn("'X-CSRFToken': csrfToken", home_src)

        prod_src = (ROOT / 'templates' / 'products' / 'index.html').read_text(encoding='utf-8')
        self.assertIn("'X-CSRFToken': csrfToken", prod_src)

        disc_src = (ROOT / 'templates' / 'admin' / 'discounts.html').read_text(encoding='utf-8')
        self.assertNotIn('href="javascript:void(0)"', disc_src)
        self.assertNotIn('onclick="confirmDelete(', disc_src)

        notif_src = (ROOT / 'templates' / 'admin' / 'notifications.html').read_text(encoding='utf-8')
        self.assertNotIn('onsubmit="return confirm(', notif_src)

        users_src = (ROOT / 'templates' / 'admin' / 'users.html').read_text(encoding='utf-8')
        self.assertNotIn('onsubmit="return confirm(', users_src)

        tools_mgmt_src = (ROOT / 'templates' / 'admin' / 'tools_management.html').read_text(encoding='utf-8')
        self.assertNotIn('onsubmit="return confirm(', tools_mgmt_src)
        self.assertNotIn('onclick="return confirm(', tools_mgmt_src)

        orders_src = (ROOT / 'templates' / 'admin' / 'orders.html').read_text(encoding='utf-8')
        self.assertNotIn('onsubmit="return confirm(', orders_src)

        order_detail_src = (ROOT / 'templates' / 'admin' / 'order_detail.html').read_text(encoding='utf-8')
        self.assertNotIn('onsubmit="return confirm(', order_detail_src)

        wallet_history_src = (ROOT / 'templates' / 'wallet' / 'history.html').read_text(encoding='utf-8')
        self.assertNotIn('onclick="showQRModal(', wallet_history_src)

    def test_admin_discounts_and_tools_management_escape_username_no_inline_confirm(self):
        from models import User, UserToolVip
        admin = self._create_user(role='admin', password='AdminPass123!')
        payload = "x');alert(1);//"
        with self.app.app_context():
            u_xss = User(
                username=payload,
                email='xss_probe@example.test',
                role='user',
                is_active=True,
                discount_percent=10.0,
            )
            u_xss.set_password('StrongPass123!')
            self.db.session.add(u_xss)
            self.db.session.flush()
            self.db.session.add(UserToolVip(user_id=u_xss.id, tool_key='check_cmt'))
            self.db.session.commit()

        ca = self.app.test_client()
        self._login_with_csrf(ca, admin['username'], 'AdminPass123!')

        r_disc = ca.get('/admin/discounts/')
        self.assertEqual(r_disc.status_code, 200)
        html_disc = r_disc.get_data(as_text=True)
        self.assertNotIn('onsubmit="return confirm(', html_disc)
        self.assertIn('data-confirm="Bỏ giảm giá cho x&#39;);alert(1);//?"', html_disc)
        self.assertIn('js-confirm-form', html_disc)

        r_tools = ca.get('/admin/tools-management')
        self.assertEqual(r_tools.status_code, 200)
        html_tools = r_tools.get_data(as_text=True)
        self.assertNotIn('onsubmit="return confirm(', html_tools)
        self.assertNotIn('onclick="return confirm(', html_tools)
        self.assertIn('data-confirm="Xóa x&#39;);alert(1);// khỏi VIP Check CMT?"', html_tools)
        self.assertIn('js-confirm-form', html_tools)

    def test_weather_forecast_rejects_non_integer_days_and_hours(self):
        c = self.app.test_client()
        for qs in ('days=abc', 'hours=xyz', 'days=', 'hours='):
            resp = c.get(f'/api/weather/forecast?lat=10&lon=10&{qs}')
            self.assertEqual(resp.status_code, 400, msg=f'Expected 400 for {qs}')
            data = resp.get_json()
            self.assertFalse(data['success'])

    def test_reset_session_rejects_nan_and_non_int_and_seed_data_guarded(self):
        from models import EmailVerification
        from app.utils.datetime_utils import utc_now

        victim = self._create_user(password='OldPass123!')
        with self.app.app_context():
            ev = EmailVerification(
                email=victim['email'],
                otp_code='******',
                purpose='reset_password',
                is_verified=True,
                expires_at=utc_now() + timedelta(minutes=5),
            )
            ev.set_otp('654321')
            ev.is_verified = True
            raw_token = ev.issue_reset_token()
            self.db.session.add(ev)
            self.db.session.commit()
            ev_id = ev.id

        for bad_name, bad_patch in (
            ('nan_expires', {'expires_at': float('nan')}),
            ('bool_expires', {'expires_at': True}),
            ('list_vid', {'verification_id': [ev_id]}),
            ('bool_vid', {'verification_id': True}),
        ):
            c = self.app.test_client()
            with c.session_transaction() as sess:
                payload = {
                    'email': victim['email'],
                    'verification_id': ev_id,
                    'reset_token': raw_token,
                    'expires_at': time.time() + 300,
                }
                payload.update(bad_patch)
                sess['reset_password_data'] = payload
            resp = c.get('/auth/reset-password', follow_redirects=False)
            self.assertEqual(resp.status_code, 302, msg=bad_name)
            self.assertIn('/auth/forgot-password', resp.headers['Location'], msg=bad_name)

        with patch.dict(os.environ, {'ENABLE_DEV_SEED': '0'}):
            with self.app.app_context():
                with self.assertRaisesRegex(RuntimeError, 'ENABLE_DEV_SEED'):
                    self.app_mod.seed_data()


if __name__ == '__main__':
    unittest.main()
