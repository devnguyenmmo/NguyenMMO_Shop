"""Milestone M3 tests: JSON REST API (/api/v1) & Telegram Hardening."""

from __future__ import annotations

from datetime import timedelta
import hashlib
import hmac
import time
from unittest.mock import patch
from urllib.parse import urlencode

import pytest
from sqlalchemy import event

from tests.security_e2e_helpers import (
    IsolatedShopApp,
    create_api_key_for_user,
    get_csrf_token,
    login_web_user,
    seed_category_and_product,
    seed_user,
)


def _sign_telegram_login(bot_token: str, fields: dict) -> dict:
    payload = {k: str(v) for k, v in fields.items() if k != 'hash'}
    check_str = '\n'.join(f'{k}={v}' for k, v in sorted(payload.items()))
    secret_key = hashlib.sha256(bot_token.encode('utf-8')).digest()
    payload['hash'] = hmac.new(secret_key, check_str.encode('utf-8'), hashlib.sha256).hexdigest()
    return payload


# =============================================================================
# 1. JSON REST API Auth, Bearer, Scopes, Logout & Register Hardening
# =============================================================================


def test_api_login_mints_hashed_bearer_key_no_key_value_and_logout_revokes():
    from models import ApiKey

    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'm3_login_u', 'm3_login_u@example.test', 'StrongPass123!')

        r_login = env.client.post(
            '/api/auth/login',
            json={'username': user['username'], 'password': 'StrongPass123!'},
        )
        assert r_login.status_code == 200
        body = r_login.get_json()
        assert body['success'] is True
        raw_token = body['data']['token']
        assert isinstance(raw_token, str) and raw_token.startswith('sk_live_')

        with env.app.app_context():
            key_row = ApiKey.query.filter_by(user_id=user['id']).first()
            assert key_row is not None
            assert key_row.key_value is None
            assert key_row.key_hash.startswith(('hmac_sha256$', 'sha256$'))
            assert key_row.expires_at is not None
            assert 'read' in (key_row.scopes or '') and 'write' in (key_row.scopes or '')

        cookieless = env.app.test_client()
        # ?token= query param MUST be rejected with 401
        r_query = cookieless.get(f'/api/auth/me?token={raw_token}')
        assert r_query.status_code == 401
        assert raw_token not in r_query.get_data(as_text=True)

        # Authorization: Bearer works without CSRF
        r_me = cookieless.get('/api/auth/me', headers={'Authorization': f'Bearer {raw_token}'})
        assert r_me.status_code == 200
        assert r_me.get_json()['data']['id'] == user['id']

        # Logout via Bearer revokes the token
        r_out = cookieless.post('/api/auth/logout', headers={'Authorization': f'Bearer {raw_token}'})
        assert r_out.status_code == 200

        r_after = cookieless.get('/api/auth/me', headers={'Authorization': f'Bearer {raw_token}'})
        assert r_after.status_code == 401


def test_api_key_scopes_and_banned_user_enforcement():
    from models import ApiKey, User, db

    with IsolatedShopApp() as env:
        admin = seed_user(env.app, 'm3_scope_adm', 'm3_scope_adm@example.test', 'AdminPass123!', role='admin')
        prod = seed_category_and_product(env.app, price=10.0)

        read_key = ApiKey.generate_key()
        rw_admin_user_key = ApiKey.generate_key()
        with env.app.app_context():
            db.session.add_all([
                ApiKey(
                    user_id=admin['id'],
                    key_prefix=read_key[:16],
                    key_hash=ApiKey.hash_key(read_key),
                    name='read-only',
                    scopes='read',
                    is_active=True,
                ),
                ApiKey(
                    user_id=admin['id'],
                    key_prefix=rw_admin_user_key[:16],
                    key_hash=ApiKey.hash_key(rw_admin_user_key),
                    name='rw-no-admin',
                    scopes='read,write',
                    is_active=True,
                ),
            ])
            db.session.commit()

        c = env.app.test_client()
        # Read-only key can GET user endpoints, cannot POST write, cannot access admin
        assert c.get('/api/products', headers={'Authorization': f'Bearer {read_key}'}).status_code == 200
        assert c.post(
            '/api/orders',
            json={'product_id': prod['product_id'], 'quantity': 1},
            headers={'Authorization': f'Bearer {read_key}'},
        ).status_code == 403
        assert c.get('/api/users', headers={'Authorization': f'Bearer {read_key}'}).status_code == 403

        # read,write key without admin scope is rejected on admin routes
        assert c.get('/api/users', headers={'Authorization': f'Bearer {rw_admin_user_key}'}).status_code == 403
        assert c.get('/api/auth/me', headers={'Authorization': f'Bearer {rw_admin_user_key}'}).status_code == 200

        # Banning user immediately invalidates Bearer keys
        with env.app.app_context():
            u = db.session.get(User, admin['id'])
            u.is_active = False
            db.session.commit()
        assert c.get('/api/auth/me', headers={'Authorization': f'Bearer {rw_admin_user_key}'}).status_code == 401


def test_api_register_rate_limit_parity_and_password_policy():
    with IsolatedShopApp() as env:
        seed_user(env.app, 'ExistingApiU', 'existing_api@example.test', 'StrongPass123!')

        # Non-dict JSON rejected cleanly (400)
        for bad in ('[]', 'null', '"str"', '123', '{bad'):
            r = env.client.post('/api/auth/register', data=bad, content_type='application/json')
            assert r.status_code == 400

        # Short & >128 passwords rejected
        assert env.client.post(
            '/api/auth/register',
            json={'username': 'shortpwu', 'email': 'short@example.test', 'password': '1234567'},
        ).status_code == 400
        assert env.client.post(
            '/api/auth/register',
            json={'username': 'longpwu', 'email': 'long@example.test', 'password': 'A' * 129},
        ).status_code == 400

        # Duplicate username vs duplicate email return identical neutral error message
        r_dup_u = env.client.post(
            '/api/auth/register',
            json={'username': 'existingapiu', 'email': 'other1@example.test', 'password': 'StrongPass123!'},
            environ_base={'REMOTE_ADDR': '198.51.100.5'},
        )
        r_dup_e = env.client.post(
            '/api/auth/register',
            json={'username': 'brandnewu', 'email': 'EXISTING_API@example.test', 'password': 'StrongPass123!'},
            environ_base={'REMOTE_ADDR': '198.51.100.6'},
        )
        assert r_dup_u.status_code == 409 and r_dup_e.status_code == 409
        assert r_dup_u.get_json()['message'] == r_dup_e.get_json()['message']

        # Burst registration triggers 429 + Retry-After
        hit_429 = None
        for i in range(10):
            r = env.client.post(
                '/api/auth/register',
                json={'username': f'reg_burst_{i}', 'email': f'reg_burst_{i}@example.test', 'password': 'StrongPass123!'},
                environ_base={'REMOTE_ADDR': '198.51.100.7'},
            )
            if r.status_code == 429:
                hit_429 = r
                break
        assert hit_429 is not None
        assert int(hit_429.headers.get('Retry-After', '0')) >= 1


def test_api_docs_route_never_exposes_key_value():
    from models import ApiKey, db

    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'docs_u', 'docs_u@example.test', 'StrongPass123!')
        with env.app.app_context():
            db.session.add(ApiKey(
                user_id=user['id'],
                key_prefix='sk_live_LEGACY12',
                key_hash=ApiKey.hash_key('sk_live_LEGACY1234567890'),
                key_value='SHOULD_NEVER_BE_RENDERED_KEY_VALUE',
                name='legacy',
                is_active=True,
            ))
            db.session.commit()
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
        html = env.client.get('/api-docs/').get_data(as_text=True)
        assert 'SHOULD_NEVER_BE_RENDERED_KEY_VALUE' not in html


# =============================================================================
# 2. API RBAC, Pagination, N+1, Time-Count Cache, Budget & Error Masking
# =============================================================================


def test_api_pagination_bounds_and_my_orders_no_n_plus_1():
    from models import AccountItem, Order, OrderItem, db

    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'nplus1_u', 'nplus1_u@example.test', 'StrongPass123!')
        prod = seed_category_and_product(env.app, price=10.0, stock_items=[])
        key = create_api_key_for_user(env.app, user['id'], name='n1')

        def _create_order(idx):
            with env.app.app_context():
                o = Order(user_id=user['id'], total_amount=10.0, status='delivered')
                db.session.add(o)
                db.session.flush()
                oi = OrderItem(
                    order_id=o.id,
                    product_id=prod['product_id'],
                    product_name=prod['product_name'],
                    quantity=1,
                    price_at_purchase=10.0,
                )
                db.session.add(oi)
                db.session.flush()
                db.session.add(AccountItem(
                    product_id=prod['product_id'],
                    account_data=f'uid_{idx}|pw_{idx}',
                    is_sold=True,
                    order_item_id=oi.id,
                ))
                db.session.commit()

        # Invalid pagination rejected with 400
        hdrs = {'Authorization': f'Bearer {key}'}
        for qs in ('per_page=0', 'per_page=-1', 'per_page=101', 'per_page=abc', 'page=0', 'page=10001'):
            assert env.client.get(f'/api/orders/my-orders?{qs}', headers=hdrs).status_code == 400
            assert env.client.get(f'/api/products?{qs}', headers=hdrs).status_code == 400

        # Measure SQL query count for 1 order vs 10 orders
        _create_order(0)
        q_counts = []
        with env.app.app_context():
            def _count_sql(conn, cursor, statement, parameters, context, executemany):
                q_counts.append(statement)

            event.listen(db.engine, 'before_cursor_execute', _count_sql)
            try:
                assert env.client.get('/api/orders/my-orders?per_page=50', headers=hdrs).status_code == 200
                q_counts.clear()
                r1 = env.client.get('/api/orders/my-orders?per_page=50', headers=hdrs)
                assert r1.status_code == 200
                count_1 = len(q_counts)

                for i in range(1, 10):
                    _create_order(i)
                q_counts.clear()
                r10 = env.client.get('/api/orders/my-orders?per_page=50', headers=hdrs)
                assert r10.status_code == 200
                assert len(r10.get_json()['data']['items']) == 10
                count_10 = len(q_counts)
            finally:
                event.remove(db.engine, 'before_cursor_execute', _count_sql)

        # Constant query count (no O(N) scaling with number of orders)
        assert count_10 <= count_1 + 1, f'N+1 detected: 1 order={count_1} queries, 10 orders={count_10} queries'


def test_account_time_count_cache_and_fb_live_check_budget():
    import api as api_mod
    from models import AccountItem, Product, db

    with IsolatedShopApp() as env:
        prod = seed_category_and_product(env.app, price=10.0, stock_items=['1001|pw|12:00 01/01/2026'])
        pid = prod['product_id']

        api_mod._ACCOUNT_TIME_COUNT_CACHE.clear()
        with patch.object(api_mod, 'account_age_hours', wraps=api_mod.account_age_hours) as age_spy:
            r1 = env.client.get(f'/api/products/{pid}/account-time-count?min_hours=0&max_hours=999999')
            r2 = env.client.get(f'/api/products/{pid}/account-time-count?min_hours=0&max_hours=999999')
            assert r1.status_code == 200 and r2.status_code == 200
            assert r1.get_json()['data']['count'] == 1
            assert r2.get_json()['data']['count'] == 1
            assert age_spy.call_count == 1

        # FB UID live check budget in get_accounts_for_sale stops cleanly on deadline
        with env.app.app_context():
            p = db.session.get(Product, pid)
            p.check_live_when_selling = True
            for i in range(25):
                db.session.add(AccountItem(product_id=pid, account_data=f'{2000 + i}|pw'))
            db.session.commit()

            mono_calls = [0]

            def _fake_monotonic():
                mono_calls[0] += 1
                # First call sets deadline, second call exceeds deadline immediately
                return 100.0 if mono_calls[0] == 1 else 200.0

            with patch.object(api_mod.time, 'monotonic', side_effect=_fake_monotonic), \
                    patch.object(api_mod, 'check_accounts_live_and_classify', side_effect=AssertionError('Should not check past budget')):
                sale = api_mod.get_accounts_for_sale(p, 5)
            assert sale['success'] is False
            assert sale['code'] == 'NOT_ENOUGH_LIVE_ACCOUNTS'


def test_api_500_responses_mask_raw_exception_details():
    with IsolatedShopApp() as env:
        admin = seed_user(env.app, 'mask_adm', 'mask_adm@example.test', 'AdminPass123!', role='admin')
        prod = seed_category_and_product(env.app, price=10.0)
        key = create_api_key_for_user(env.app, admin['id'], name='mask-key')
        hdrs = {'Authorization': f'Bearer {key}'}

        with patch('api.append_record', side_effect=RuntimeError('SECRET_DISK_PATH=/var/secret/ip.txt')):
            r_ip = env.client.post(
                '/api/ip-quality/push',
                json={'ip': '1.2.3.4', 'status': 'LIVE'},
                headers=hdrs,
            )
            assert r_ip.status_code == 500
            assert 'SECRET_DISK_PATH' not in r_ip.get_data(as_text=True)

        with patch('api.get_accounts_for_sale', side_effect=RuntimeError('SECRET_ORDER_SQL=postgres://pass@host')):
            r_ord = env.client.post(
                '/api/orders',
                json={'product_id': prod['product_id'], 'quantity': 1},
                headers=hdrs,
            )
            assert r_ord.status_code == 500
            assert 'SECRET_ORDER_SQL' not in r_ord.get_data(as_text=True)


# =============================================================================
# 3. Telegram Bot & Login Widget Hardening
# =============================================================================


def test_telegram_login_300s_window_nonce_replay_and_admin_bot_link_guard():
    from models import AuditLog
    import telegram_bot
    from telegram_bot.bot import Bot
    from telegram_bot.models import TelegramLink
    import telegram_bot.services as S

    bot_token = '123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi'
    with IsolatedShopApp(
        env_overrides={
            'TELEGRAM_BOT_TOKEN': bot_token,
            'TELEGRAM_ALLOW_IN_TESTS': '1',
            'TELEGRAM_ADMIN_IDS': '999001',
        }
    ) as env:
        telegram_bot.reset_login_nonces()
        now = int(time.time())

        # verify_login default max_age is 300s
        old_301 = _sign_telegram_login(bot_token, {'id': 5001, 'auth_date': now - 301, 'username': 'old'})
        assert telegram_bot.verify_login(bot_token, old_301) is False
        ok_250 = _sign_telegram_login(bot_token, {'id': 5001, 'auth_date': now - 250, 'username': 'ok'})
        assert telegram_bot.verify_login(bot_token, ok_250) is True

        # Single-use nonce rejects replay of /telegram/login
        c1 = env.app.test_client()
        c2 = env.app.test_client()
        qs = urlencode(ok_250)
        assert '/auth/login' not in c1.get(f'/telegram/login?{qs}', follow_redirects=False).headers.get('Location', '')
        assert '/auth/login' in c2.get(f'/telegram/login?{qs}', follow_redirects=False).headers.get('Location', '')

        # Unapproved Telegram ID cannot /login into an admin web account & audit warning is emitted
        adm = seed_user(env.app, 'tg_adm_web', 'tg_adm_web@example.test', 'AdminPass123!', role='admin')
        with env.app.app_context():
            ok_adm, msg_adm = S.login_web_account({'id': 777001, 'username': 'stranger'}, adm['username'], 'AdminPass123!')
            assert ok_adm is False
            assert 'admin' in msg_adm.lower()
            assert TelegramLink.query.filter_by(user_id=adm['id']).first() is None
            warn_log = AuditLog.query.filter_by(action='telegram.admin_link_attempt').first()
            assert warn_log is not None and warn_log.status == 'warning'

        # Bounded caches/sessions/locks
        bot = Bot(env.app, bot_token)
        try:
            with patch('telegram_bot.bot.MAX_SESSIONS', 5), patch('telegram_bot.bot.MAX_LOCKS', 5):
                for cid in range(12):
                    bot.session(cid)
                    bot._lock(cid)
                assert len(bot._sessions) <= 5
                assert len(bot._locks) <= 5
        finally:
            bot.stop()
