"""Tests: giới hạn tần suất theo IP (chống DoS), proxy trust, security headers, giới hạn kích thước request."""
import os
import sys
import tempfile
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

_DB_FD, _DB_PATH = tempfile.mkstemp(suffix='.db')
os.close(_DB_FD)
os.environ['DATABASE_URL'] = f'sqlite:///{_DB_PATH}'
os.environ.setdefault('SECRET_KEY', 'test-secret')


class FixedWindowLimiterTest(unittest.TestCase):
    def test_blocks_after_limit_and_resets_after_window(self):
        from utils.rate_limit import FixedWindowLimiter
        lim = FixedWindowLimiter()
        for _ in range(3):
            self.assertTrue(lim.hit('k', 3, 60, now=100.0)[0])
        ok, retry = lim.hit('k', 3, 60, now=110.0)
        self.assertFalse(ok)
        self.assertGreaterEqual(retry, 1)
        self.assertTrue(lim.hit('k', 3, 60, now=161.0)[0])  # cửa sổ mới

    def test_memory_is_bounded_under_many_ips(self):
        from utils.rate_limit import FixedWindowLimiter
        lim = FixedWindowLimiter(max_keys=100)
        for i in range(500):
            lim.hit(f'ip{i}', 10, 60, now=1000.0)
        self.assertLessEqual(len(lim._buckets), 100)
        # Sau khi các cửa sổ cũ hết hạn, key mới lại được nhận.
        self.assertTrue(lim.hit('fresh', 10, 60, now=2000.0)[0])

    def test_max_keys_full_with_active_keys_evicts_lru_without_self_dos(self):
        from utils.rate_limit import FixedWindowLimiter
        lim = FixedWindowLimiter(max_keys=100)
        for i in range(100):
            ok, _ = lim.hit(f'active_{i}', 10, 60, now=1000.0)
            self.assertTrue(ok)
        # Chạm lại active_0 để nó trở thành mới nhất (MRU), không bị evict đầu tiên.
        self.assertTrue(lim.hit('active_0', 10, 60, now=1000.5)[0])

        for j in range(50):
            ok, retry = lim.hit(f'new_{j}', 10, 60, now=1001.0)
            self.assertTrue(ok, f'new_{j} must never be self-DoSed when max_keys is reached')
            self.assertEqual(retry, 0)

        self.assertLessEqual(len(lim._buckets), 100)
        self.assertIn('active_0', lim._buckets)
        self.assertNotIn('active_1', lim._buckets)

    def test_expired_buckets_swept_before_active_buckets(self):
        from utils.rate_limit import FixedWindowLimiter
        lim = FixedWindowLimiter(max_keys=100)
        for i in range(50):
            self.assertTrue(lim.hit(f'short_{i}', 10, 10, now=1000.0)[0])
        for i in range(50):
            self.assertTrue(lim.hit(f'long_{i}', 10, 3600, now=1000.0)[0])

        # Tại t=1020, 50 short buckets đã hết hạn, 50 long buckets vẫn còn hiệu lực.
        for j in range(40):
            self.assertTrue(lim.hit(f'fresh_{j}', 10, 60, now=1020.0)[0])
        for i in range(50):
            self.assertIn(f'long_{i}', lim._buckets)

    def test_thread_safe_concurrent_hits(self):
        from utils.rate_limit import FixedWindowLimiter
        lim = FixedWindowLimiter(max_keys=1000)
        allowed_count = 0
        count_lock = threading.Lock()
        barrier = threading.Barrier(8)

        def worker():
            nonlocal allowed_count
            local_allowed = 0
            barrier.wait()
            for _ in range(20):
                ok, _ = lim.hit('shared_key', 50, 60, now=5000.0)
                if ok:
                    local_allowed += 1
            with count_lock:
                allowed_count += local_allowed

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(allowed_count, 50)

    def test_hit_with_headers_presets_and_general_limit(self):
        from utils.rate_limit import BUCKETS, FixedWindowLimiter, GENERAL_LIMIT, check_request, limiter
        limiter.reset()
        lim = FixedWindowLimiter()
        ok, retry, hdrs = lim.hit_with_headers('k', 2, 60, now=10.0)
        self.assertTrue(ok)
        self.assertEqual(retry, 0)
        self.assertEqual(hdrs['X-RateLimit-Limit'], '2')
        self.assertEqual(hdrs['X-RateLimit-Remaining'], '1')
        self.assertNotIn('Retry-After', hdrs)

        lim.hit_with_headers('k', 2, 60, now=11.0)
        ok, retry, hdrs = lim.hit_with_headers('k', 2, 60, now=12.0)
        self.assertFalse(ok)
        self.assertGreaterEqual(retry, 1)
        self.assertEqual(hdrs['Retry-After'], str(retry))
        self.assertEqual(hdrs['X-RateLimit-Remaining'], '0')

        self.assertEqual(GENERAL_LIMIT, (300, 60))
        for expected in (
            'money', 'register', 'auth', 'uploads', 'weather',
            'account_time_count', 'telegram_login', 'telegram_webhook',
            'telegram', 'payment_poll', 'tools_api', 'tools',
        ):
            self.assertIn(expected, BUCKETS)

        # Kiểm tra thứ tự rule register đứng trước auth, uploads/weather đứng trước tools
        for _ in range(BUCKETS['register'][0]):
            self.assertTrue(check_request('198.51.100.1', 'POST', '/auth/register')[0])
        blocked, _, group = check_request('198.51.100.1', 'POST', '/auth/register')
        self.assertFalse(blocked)
        self.assertEqual(group, 'register')

    def test_mixed_ttl_evicts_expired_buckets_before_active_even_within_sweep_interval(self):
        from utils.rate_limit import FixedWindowLimiter
        lim = FixedWindowLimiter(max_keys=100)
        for i in range(50):
            self.assertTrue(lim.hit(f'register:{i}', 10, 3600, now=1000.0)[0])
        for i in range(50):
            self.assertTrue(lim.hit(f'auth:{i}', 10, 60, now=1000.0)[0])
        # Trigger sweep right before auth:* expires, then insert 49 new keys within 1.0s after expiry.
        self.assertTrue(lim.hit('sweep', 10, 60, now=1059.5)[0])
        for j in range(49):
            self.assertTrue(lim.hit(f'new:{j}', 10, 60, now=1060.2 + j * 0.001)[0])
        reg = sum(1 for k in lim._buckets if k.startswith('register:'))
        auth = sum(1 for k in lim._buckets if k.startswith('auth:'))
        self.assertEqual(reg, 49)
        self.assertEqual(auth, 0)

    def test_backward_now_and_disabled_bucket_validation(self):
        from unittest.mock import patch
        from utils.rate_limit import FixedWindowLimiter, hit

        lim = FixedWindowLimiter()
        self.assertTrue(lim.hit('bk', 2, 60, now=1000.0)[0])
        self.assertTrue(lim.hit('bk', 2, 60, now=1001.0)[0])
        ok, retry = lim.hit('bk', 2, 60, now=1005.0)
        self.assertFalse(ok)
        self.assertLessEqual(retry, 60)

        # Backward timestamp resets window cleanly instead of producing retry_after > window
        self.assertEqual(lim.remaining('bk', 2, 60, now=500.0), 2)
        ok_back, retry_back = lim.hit('bk', 2, 60, now=500.0)
        self.assertTrue(ok_back)
        self.assertEqual(retry_back, 0)
        self.assertTrue(lim.hit('bk', 2, 60, now=501.0)[0])
        ok_over, retry_over = lim.hit('bk', 2, 60, now=502.0)
        self.assertFalse(ok_over)
        self.assertLessEqual(retry_over, 60)

        with patch.dict(os.environ, {'RATE_LIMIT_ENABLED': '0'}):
            with self.assertRaises(KeyError):
                hit('k', bucket='nonexistent')
            with self.assertRaises(ValueError):
                hit('k')
            self.assertEqual(hit('k', bucket='auth'), (True, 0))


class AppProtectionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_file_location('shop_app_protect', os.path.join(ROOT, 'app.py'))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        from models import db
        cls.app = module.create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        assert cls.app.config['SQLALCHEMY_DATABASE_URI'].startswith('sqlite:')
        with cls.app.app_context():
            db.create_all()

    def setUp(self):
        from utils.rate_limit import limiter
        limiter.reset()

    def test_security_headers_present(self):
        with self.app.test_client() as c:
            # Spoofed X-Forwarded-Proto from untrusted peer or when TRUST_PROXY_HEADERS is disabled must NOT emit HSTS
            untrusted = c.get(
                '/auth/login',
                environ_base={'REMOTE_ADDR': '198.51.100.10'},
                headers={'X-Forwarded-Proto': 'https'},
            )
            self.assertEqual(untrusted.headers.get('X-Content-Type-Options'), 'nosniff')
            self.assertEqual(untrusted.headers.get('X-Frame-Options'), 'SAMEORIGIN')
            self.assertEqual(untrusted.headers.get('Cross-Origin-Opener-Policy'), 'same-origin')
            self.assertIn("default-src 'self'", untrusted.headers.get('Content-Security-Policy', ''))
            self.assertNotIn('Strict-Transport-Security', untrusted.headers)
            self.assertNotIn('Server-Timing', untrusted.headers)

            # Trusted proxy (127.0.0.1 with TRUST_PROXY_HEADERS=True) emits HSTS
            self.app.config['TRUST_PROXY_HEADERS'] = True
            try:
                trusted = c.get(
                    '/auth/login',
                    environ_base={'REMOTE_ADDR': '127.0.0.1'},
                    headers={'X-Forwarded-Proto': 'https'},
                )
                self.assertIn('max-age', trusted.headers.get('Strict-Transport-Security', ''))
                still_untrusted = c.get(
                    '/auth/login',
                    environ_base={'REMOTE_ADDR': '198.51.100.10'},
                    headers={'X-Forwarded-Proto': 'https'},
                )
                self.assertNotIn('Strict-Transport-Security', still_untrusted.headers)
            finally:
                self.app.config.pop('TRUST_PROXY_HEADERS', None)

    def test_payment_poll_flood_gets_429_but_other_ip_is_fine(self):
        with self.app.test_client() as c:
            codes = [
                c.get('/wallet/api/check-payment/1', environ_base={'REMOTE_ADDR': '203.0.113.7'}).status_code
                for _ in range(245)
            ]
            self.assertIn(429, codes)
            self.assertEqual(codes[:240].count(429), 0)
            other = c.get('/wallet/api/check-payment/1', environ_base={'REMOTE_ADDR': '203.0.113.8'})
            self.assertNotEqual(other.status_code, 429)
            blocked = c.get('/wallet/api/check-payment/1', environ_base={'REMOTE_ADDR': '203.0.113.7'})
            self.assertEqual(blocked.status_code, 429)
            self.assertTrue(blocked.headers.get('Retry-After'))
            self.assertFalse(blocked.get_json()['success'])

    def test_spoofed_proxy_headers_cannot_bypass_rate_limit(self):
        with self.app.test_client() as c:
            codes = []
            for idx in range(35):
                r = c.post(
                    '/auth/login',
                    environ_base={'REMOTE_ADDR': '198.51.100.50'},
                    headers={
                        'CF-Connecting-IP': f'192.0.2.{idx + 1}',
                        'X-Real-IP': f'192.0.2.{idx + 100}',
                        'X-Forwarded-For': f'192.0.2.{idx + 200}',
                    },
                )
                codes.append(r.status_code)
            self.assertIn(429, codes)
            self.assertEqual(codes[:30].count(429), 0)

    def test_trusted_proxy_mode_uses_cf_and_rightmost_untrusted_xff(self):
        self.app.config['TRUST_PROXY_HEADERS'] = True
        self.app.config['TRUSTED_PROXY_CIDRS'] = ['127.0.0.1/8', '10.0.0.0/8']
        try:
            with self.app.test_client() as c:
                # X-Forwarded-For giả ở bên trái (9.9.9.9) phải bị bỏ qua, lấy hop untrusted ngoài cùng bên phải (198.51.100.2).
                for _ in range(30):
                    r = c.post(
                        '/auth/login',
                        environ_base={'REMOTE_ADDR': '10.0.0.5'},
                        headers={'X-Forwarded-For': '9.9.9.9, 198.51.100.2, 10.0.0.9'},
                    )
                    self.assertNotEqual(r.status_code, 429)
                blocked = c.post(
                    '/auth/login',
                    environ_base={'REMOTE_ADDR': '10.0.0.5'},
                    headers={'X-Forwarded-For': '8.8.8.8, 198.51.100.2, 10.0.0.9'},
                )
                self.assertEqual(blocked.status_code, 429)
                self.assertTrue(blocked.headers.get('Retry-After'))

                other_client = c.post(
                    '/auth/login',
                    environ_base={'REMOTE_ADDR': '10.0.0.5'},
                    headers={'X-Forwarded-For': '9.9.9.9, 198.51.100.3, 10.0.0.9'},
                )
                self.assertNotEqual(other_client.status_code, 429)
        finally:
            self.app.config.pop('TRUST_PROXY_HEADERS', None)
            self.app.config.pop('TRUSTED_PROXY_CIDRS', None)

    def test_static_files_are_not_rate_limited(self):
        with self.app.test_client() as c:
            codes = {
                c.get('/static/css/style.css', environ_base={'REMOTE_ADDR': '203.0.113.9'}).status_code
                for _ in range(350)
            }
        self.assertNotIn(429, codes)

    def test_api_docs_hide_admin_endpoints_from_public(self):
        from models import db, User
        with self.app.test_client() as c:
            html = c.get('/api-docs/').get_data(as_text=True)
        for secret in ('Tạo user mới', '/api/users/&lt;id&gt;/toggle-status', 'Tạo sản phẩm (Admin)',
                       '/api/orders/all', 'admin123', '/api/stats'):
            self.assertNotIn(secret, html, secret)
        with self.app.app_context():
            if not User.query.filter_by(username='docsadmin').first():
                u = User(username='docsadmin', email='docsadmin@test.local', role='admin', is_active=True, balance=0)
                u.set_password('pass12345')
                db.session.add(u)
                db.session.commit()
        self.app.config['RATE_LIMIT_ENABLED'] = False
        try:
            with self.app.test_client() as c:
                c.post('/auth/login', data={'username': 'docsadmin', 'password': 'pass12345'})
                html = c.get('/api-docs/').get_data(as_text=True)
        finally:
            self.app.config['RATE_LIMIT_ENABLED'] = True
        self.assertIn('Tạo user mới', html)
        self.assertIn('/api/orders/all', html)

    def test_oversized_request_rejected(self):
        with self.app.test_client() as c:
            r = c.post('/api/auth/login', data=b'x' * (33 * 1024 * 1024), content_type='application/json')
        self.assertEqual(r.status_code, 413)

    def test_tools_api_get_cookie_token_allows_240_and_blocks_241(self):
        with self.app.test_client() as c:
            ip = '203.0.113.77'
            for idx in range(240):
                r = c.post('/tools/api/get-cookie-token', json={}, environ_base={'REMOTE_ADDR': ip})
                self.assertNotEqual(r.status_code, 429, f'Blocked early at request {idx + 1}')
            blocked = c.post('/tools/api/get-cookie-token', json={}, environ_base={'REMOTE_ADDR': ip})
            self.assertEqual(blocked.status_code, 429)
            self.assertTrue(blocked.headers.get('Retry-After'))
            self.assertFalse(blocked.get_json()['success'])
            other = c.post('/tools/api/get-cookie-token', json={}, environ_base={'REMOTE_ADDR': '203.0.113.78'})
            self.assertNotEqual(other.status_code, 429)

    def test_bearer_admin_exempt_from_tools_api_429_while_non_admin_and_invalid_blocked(self):
        from models import db, User, ApiKey
        admin_raw = 'adm_rl_key_' + 'a' * 32
        user_raw = 'usr_rl_key_' + 'b' * 32
        with self.app.app_context():
            admin = User.query.filter_by(username='rl_bearer_admin').first()
            if not admin:
                admin = User(username='rl_bearer_admin', email='rl_bearer_admin@test.local', role='admin', is_active=True, balance=0)
                admin.set_password('AdminPass123!')
                db.session.add(admin)
                db.session.flush()
            if not ApiKey.query.filter_by(key_prefix=admin_raw[:16]).first():
                db.session.add(ApiKey(
                    user_id=admin.id,
                    key_hash=ApiKey.hash_key(admin_raw),
                    key_prefix=admin_raw[:16],
                    key_value=None,
                    name='rl-admin-key',
                    is_active=True,
                ))
            normal = User.query.filter_by(username='rl_bearer_user').first()
            if not normal:
                normal = User(username='rl_bearer_user', email='rl_bearer_user@test.local', role='user', is_active=True, balance=0)
                normal.set_password('UserPass123!')
                db.session.add(normal)
                db.session.flush()
            if not ApiKey.query.filter_by(key_prefix=user_raw[:16]).first():
                db.session.add(ApiKey(
                    user_id=normal.id,
                    key_hash=ApiKey.hash_key(user_raw),
                    key_prefix=user_raw[:16],
                    key_value=None,
                    name='rl-user-key',
                    is_active=True,
                ))
            db.session.commit()

        with self.app.test_client() as c:
            # 1. Exhaust tools_api bucket on one IP using admin Bearer -> request #241..250 still NOT 429.
            admin_ip = '203.0.113.81'
            for idx in range(250):
                r = c.post(
                    '/tools/api/get-cookie-token',
                    json={},
                    headers={'Authorization': f'Bearer {admin_raw}'},
                    environ_base={'REMOTE_ADDR': admin_ip},
                )
                self.assertNotEqual(r.status_code, 429, f'Admin Bearer blocked at request {idx + 1}')

            # 2. Non-admin Bearer IS blocked after 240 requests.
            user_ip = '203.0.113.82'
            for _ in range(240):
                c.post(
                    '/tools/api/get-cookie-token',
                    json={},
                    headers={'Authorization': f'Bearer {user_raw}'},
                    environ_base={'REMOTE_ADDR': user_ip},
                )
            r_user_241 = c.post(
                '/tools/api/get-cookie-token',
                json={},
                headers={'Authorization': f'Bearer {user_raw}'},
                environ_base={'REMOTE_ADDR': user_ip},
            )
            self.assertEqual(r_user_241.status_code, 429)

            # 3. Invalid Bearer IS blocked with 429 (not allowed through).
            r_invalid = c.post(
                '/tools/api/get-cookie-token',
                json={},
                headers={'Authorization': 'Bearer invalid_key_' + 'z' * 24},
                environ_base={'REMOTE_ADDR': user_ip},
            )
            self.assertEqual(r_invalid.status_code, 429)

    def test_get_cookie_token_template_has_429_retry_after_backoff(self):
        with open(os.path.join(ROOT, 'templates', 'tools', 'get_cookie_token.html'), encoding='utf-8') as f:
            src = f.read()
        self.assertIn('response.status !== 429', src)
        self.assertIn('Retry-After', src)
        self.assertIn('waitIfRateLimited', src)


if __name__ == '__main__':
    unittest.main()
