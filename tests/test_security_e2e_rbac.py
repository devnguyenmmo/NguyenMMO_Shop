"""Opaque-box E2E tests for Role, Authorization & Admin Privilege Enforcement (Milestone M_E2: F4, F5).

Covers:
- F4: Unauthenticated & Non-Admin Access Denial (7 Tier 1 + 8 Tier 2 = 15 tests)
- F5: Privilege Escalation & Admin Workflow Integrity (8 Tier 1 + 8 Tier 2 = 16 tests)

All tests use ``IsolatedShopApp`` with ``WTF_CSRF_ENABLED=True`` and
``RATE_LIMIT_ENABLED=True`` and distinct ``shop.app.test_client()`` instances
per actor. Assertions strictly reflect R2/M2/M3/M4 security requirements and are
never weakened for unpatched pre-M3/M4 code.
"""

from __future__ import annotations

from datetime import timedelta

from tests.security_e2e_helpers import (
    IsolatedShopApp,
    create_api_key_for_user,
    get_csrf_token,
    login_web_user,
    seed_category_and_product,
    seed_user,
)


def _assert_redirect_to_login(resp) -> None:
    assert resp.status_code == 302, (
        f'Expected 302 redirect to /auth/login, got {resp.status_code}: {resp.get_data(as_text=True)[:200]}'
    )
    loc = resp.headers.get('Location', '')
    assert '/auth/login' in loc, f'Expected redirect to /auth/login, got Location={loc!r}'


def _assert_redirect_away_from_admin(resp) -> None:
    assert resp.status_code in (403, 302), (
        f'Expected 403 or 302 denial for non-admin, got {resp.status_code}: {resp.get_data(as_text=True)[:200]}'
    )


def _grant_all_tools_vip(app, user_id: int) -> None:
    from models import UserToolVip
    with app.app_context():
        UserToolVip.grant_or_extend(user_id, '__all__', 30, commit=True)


def _admin_rest_endpoints(target_user_id: int, target_cat_id: int, target_prod_id: int):
    return [
        ('GET', '/api/users', None),
        ('POST', '/api/users', {
            'username': 'pwn_admin_api',
            'email': 'pwn_admin_api@example.com',
            'password': 'StrongPassword123!',
            'role': 'admin',
        }),
        ('GET', f'/api/users/{target_user_id}', None),
        ('PUT', f'/api/users/{target_user_id}', {'role': 'admin'}),
        ('DELETE', f'/api/users/{target_user_id}', None),
        ('POST', f'/api/users/{target_user_id}/toggle-status', {}),
        ('GET', '/api/orders/all', None),
        ('GET', '/api/stats', None),
        ('POST', '/api/categories', {'name': 'HackCat'}),
        ('PUT', f'/api/categories/{target_cat_id}', {'name': 'HackedCat'}),
        ('DELETE', f'/api/categories/{target_cat_id}', None),
        ('POST', '/api/products', {
            'name': 'HackProd',
            'price': 1000,
            'category_id': target_cat_id,
        }),
        ('PUT', f'/api/products/{target_prod_id}', {'name': 'HackedProd', 'price': 1}),
        ('DELETE', f'/api/products/{target_prod_id}', None),
        ('POST', f'/api/products/{target_prod_id}/accounts', {'accounts': ['hack|123']}),
        ('GET', f'/api/products/{target_prod_id}/accounts', None),
        ('POST', '/api/creation-stats/push', {'machine_name': 'm1', 'slot_name': 's1'}),
        ('POST', '/api/ip-quality/push', {'ip': '1.2.3.4', 'status': 'live'}),
        ('GET', '/api/ip-quality/check?ip=1.2.3.4', None),
    ]


# =============================================================================
# F4 — Unauthenticated & Non-Admin Access Denial (Tier 1 & Tier 2)
# =============================================================================


def test_f4_t1_unauthenticated_admin_web_pages_redirect_to_login():
    with IsolatedShopApp() as shop:
        admin_pages = [
            '/admin/',
            '/admin/users',
            '/admin/users/add',
            '/admin/catalog',
            '/admin/orders',
            '/admin/deposits',
            '/admin/discounts/',
            '/admin/tools-management',
            '/admin/notifications',
            '/admin/logs',
            '/admin/creation-stats',
            '/admin/check-cmt-history',
            '/admin/comment-console-history',
            '/admin/get-cookie-token-history',
        ]
        anon = shop.app.test_client()
        for path in admin_pages:
            resp = anon.get(path, follow_redirects=False)
            assert resp.status_code in (302, 401), f'{path} returned {resp.status_code}'
            if resp.status_code == 302:
                _assert_redirect_to_login(resp)


def test_f4_t1_unauthenticated_admin_web_mutations_rejected():
    with IsolatedShopApp() as shop:
        target = seed_user(shop.app, 'target_u', 'target_u@example.com', 'StrongPass123!')
        cat_info = seed_category_and_product(shop.app)

        anon = shop.app.test_client()
        csrf_token = get_csrf_token(anon, '/auth/login')
        assert csrf_token

        mutations = [
            ('/admin/users/add', {
                'csrf_token': csrf_token,
                'username': 'anon_created',
                'email': 'anon_created@example.com',
                'password': 'StrongPassword123!',
                'role': 'admin',
                'comment_token_concurrency_limit': '5',
                'is_active': 'y',
            }),
            (f"/admin/users/edit/{target['id']}", {
                'csrf_token': csrf_token,
                'username': target['username'],
                'email': target['email'],
                'role': 'admin',
                'comment_token_concurrency_limit': '5',
                'is_active': 'y',
            }),
            (f"/admin/users/delete/{target['id']}", {'csrf_token': csrf_token}),
            (f"/admin/users/toggle-status/{target['id']}", {'csrf_token': csrf_token}),
            ('/admin/categories/add', {'csrf_token': csrf_token, 'name': 'AnonCat'}),
            ('/admin/products/add', {
                'csrf_token': csrf_token,
                'name': 'AnonProd',
                'price': '100',
                'category_id': str(cat_info['category_id']),
                'accounts_text': '',
            }),
            ('/admin/discounts/create', {
                'csrf_token': csrf_token,
                'code': 'ANONFREE',
                'discount_type': 'percentage',
                'discount_value': '100',
            }),
            ('/admin/settings/deposit-token', {'csrf_token': csrf_token, 'deposit_api_token': 'evil'}),
            ('/admin/settings/preorder', {
                'csrf_token': csrf_token,
                'preorder_enabled': '1',
                'preorder_min_qty': '1',
                'preorder_max_qty': '10',
                'preorder_max_per_user': '5',
                'preorder_max_waiting_orders': '20',
                'preorder_max_waiting_accounts': '50',
            }),
            ('/admin/settings/time-acc', {
                'csrf_token': csrf_token,
                'time_acc_enabled': '1',
                'time_acc_default_min': '10',
                'time_acc_default_max': '100',
            }),
            ('/admin/settings/tools-access', {
                'csrf_token': csrf_token,
                'tools_min_order_amount': '0',
                'tools_order_window_days': '1',
            }),
            ('/admin/settings/tools-vip/add', {
                'csrf_token': csrf_token,
                'username': target['username'],
                'tool_key': '__all__',
            }),
        ]

        for path, form in mutations:
            resp = anon.post(path, data=form, follow_redirects=False)
            assert resp.status_code in (302, 401), f'POST {path} returned {resp.status_code}'
            if resp.status_code == 302:
                _assert_redirect_to_login(resp)

        tools_resp = anon.post(
            '/tools/admin/toggle-tool',
            data={'csrf_token': csrf_token, 'tool_key': 'check_cmt', 'enabled': '0', 'next': 'admin_tools'},
            follow_redirects=False,
        )
        assert tools_resp.status_code in (302, 401)
        if tools_resp.status_code == 302:
            _assert_redirect_to_login(tools_resp)

        from models import Category, DiscountCode, Product, Setting, User
        with shop.app.app_context():
            assert User.query.filter_by(username='anon_created').first() is None
            reloaded = User.query.get(target['id'])
            assert reloaded is not None and reloaded.role == 'user' and reloaded.is_active is True
            assert Category.query.filter_by(name='AnonCat').first() is None
            assert Product.query.filter_by(name='AnonProd').first() is None
            assert DiscountCode.query.filter_by(code='ANONFREE').first() is None
            assert Setting.get_value('mb_bank_history_token') is None
            assert Setting.get_value('preorder_enabled') is None
            assert Setting.get_value('time_acc_enabled') is None
            assert Setting.get_value('tool_enabled_check_cmt') is None


def test_f4_t1_non_admin_user_blocked_from_admin_web_pages_and_mutations():
    with IsolatedShopApp() as shop:
        normal = seed_user(shop.app, 'regular_u', 'regular_u@example.com', 'StrongPass123!', role='user')
        target = seed_user(shop.app, 'victim_u', 'victim_u@example.com', 'StrongPass123!', role='user')
        cat_info = seed_category_and_product(shop.app)

        user_client = shop.app.test_client()
        login_resp = login_web_user(user_client, normal['username'], normal['password'])
        print(f"DEBUG: login_resp status code: {login_resp.status_code}")
        assert login_resp.status_code == 302
        csrf_token = get_csrf_token(user_client, '/account/')
        assert csrf_token

        admin_gets = [
            '/admin/',
            '/admin/users',
            f"/admin/users/{target['id']}",
            '/admin/users/add',
            f"/admin/users/edit/{target['id']}",
            '/admin/catalog',
            '/admin/orders',
            '/admin/deposits',
            '/admin/discounts/',
            '/admin/tools-management',
            '/admin/notifications',
            '/admin/logs',
            '/admin/creation-stats',
        ]
        for path in admin_gets:
            resp = user_client.get(path, follow_redirects=False)
            _assert_redirect_away_from_admin(resp)

        shop.reset_rate_limiters()

        admin_posts = [
            ('/admin/users/add', {
                'csrf_token': csrf_token,
                'username': 'escalated_u',
                'email': 'escalated_u@example.com',
                'password': 'StrongPassword123!',
                'role': 'admin',
                'comment_token_concurrency_limit': '5',
                'is_active': 'y',
            }),
            (f"/admin/users/edit/{target['id']}", {
                'csrf_token': csrf_token,
                'username': target['username'],
                'email': target['email'],
                'role': 'admin',
                'comment_token_concurrency_limit': '5',
                'is_active': 'y',
            }),
            (f"/admin/users/delete/{target['id']}", {'csrf_token': csrf_token}),
            (f"/admin/users/toggle-status/{target['id']}", {'csrf_token': csrf_token}),
            ('/admin/categories/add', {'csrf_token': csrf_token, 'name': 'UserCat'}),
            ('/admin/products/add', {
                'csrf_token': csrf_token,
                'name': 'UserProd',
                'price': '100',
                'category_id': str(cat_info['category_id']),
                'accounts_text': '',
            }),
            ('/admin/notifications', {'csrf_token': csrf_token, 'title': 'Hack', 'body': 'Notice'}),
            ('/admin/settings/deposit-token', {'csrf_token': csrf_token, 'deposit_api_token': 'badtok'}),
            ('/admin/settings/preorder', {
                'csrf_token': csrf_token,
                'preorder_enabled': '1',
                'preorder_min_qty': '1',
                'preorder_max_qty': '10',
                'preorder_max_per_user': '5',
                'preorder_max_waiting_orders': '20',
                'preorder_max_waiting_accounts': '50',
            }),
            ('/admin/settings/time-acc', {
                'csrf_token': csrf_token,
                'time_acc_enabled': '1',
                'time_acc_default_min': '10',
                'time_acc_default_max': '100',
            }),
            ('/admin/settings/tools-access', {
                'csrf_token': csrf_token,
                'tools_min_order_amount': '0',
                'tools_order_window_days': '1',
            }),
            ('/admin/settings/tools-vip/add', {
                'csrf_token': csrf_token,
                'username': normal['username'],
                'tool_key': '__all__',
            }),
        ]
        for path, form in admin_posts:
            resp = user_client.post(path, data=form, follow_redirects=False)
            _assert_redirect_away_from_admin(resp)

        from models import Category, Product, Setting, SiteNotification, User
        with shop.app.app_context():
            assert User.query.filter_by(username='escalated_u').first() is None
            reloaded = User.query.get(target['id'])
            assert reloaded is not None and reloaded.role == 'user' and reloaded.is_active is True
            assert Category.query.filter_by(name='UserCat').first() is None
            assert Product.query.filter_by(name='UserProd').first() is None
            assert SiteNotification.query.count() == 0
            assert Setting.get_value('mb_bank_history_token') is None
            assert Setting.get_value('preorder_enabled') is None
            assert Setting.get_value('time_acc_enabled') is None


def test_f4_t1_unauthenticated_and_non_admin_blocked_from_admin_rest_api():
    with IsolatedShopApp() as shop:
        normal = seed_user(shop.app, 'api_norm', 'api_norm@example.com', 'StrongPass123!', role='user')
        target = seed_user(shop.app, 'api_targ', 'api_targ@example.com', 'StrongPass123!', role='user')
        cat_info = seed_category_and_product(shop.app)

        endpoints = _admin_rest_endpoints(target['id'], cat_info['category_id'], cat_info['product_id'])

        anon = shop.app.test_client()
        for method, path, payload in endpoints:
            resp = anon.open(path, method=method, json=payload)
            assert resp.status_code == 401, f'Unauth {method} {path} returned {resp.status_code}'
            data = resp.get_json(silent=True) or {}
            assert data.get('success') is False

        shop.reset_rate_limiters()

        user_client = shop.app.test_client()
        assert login_web_user(user_client, normal['username'], normal['password']).status_code == 302
        csrf_token = get_csrf_token(user_client, '/account/')
        assert csrf_token

        for method, path, payload in endpoints:
            headers = {'X-CSRFToken': csrf_token} if method in ('POST', 'PUT', 'PATCH', 'DELETE') else {}
            resp = user_client.open(path, method=method, json=payload, headers=headers)
            assert resp.status_code == 403, f'Non-admin {method} {path} returned {resp.status_code}'
            data = resp.get_json(silent=True) or {}
            assert data.get('success') is False

        from models import Category, Product, User
        with shop.app.app_context():
            assert User.query.filter_by(username='pwn_admin_api').first() is None
            assert User.query.get(target['id']).role == 'user'
            assert Category.query.filter_by(name='HackCat').first() is None
            assert Product.query.filter_by(name='HackProd').first() is None


def test_f4_t1_unauthenticated_and_non_admin_blocked_from_tools_admin_endpoints():
    with IsolatedShopApp() as shop:
        normal = seed_user(shop.app, 'tools_norm', 'tools_norm@example.com', 'StrongPass123!', role='user')

        tools_admin_routes = [
            ('GET', '/tools/api/check-cmt/admin/stats', None),
            ('GET', '/tools/api/check-cmt/admin/stats/summary', None),
            ('GET', '/tools/api/check-cmt/admin/history/details/s1', None),
            ('DELETE', '/tools/api/check-cmt/admin/history/delete/s1', None),
            ('DELETE', '/tools/api/check-cmt/admin/history/delete-bulk', {'session_ids': ['s1']}),
            ('GET', '/tools/api/check-cmt/admin/settings/price', None),
            ('POST', '/tools/api/check-cmt/admin/settings/price', {'price': 0}),
            ('GET', '/tools/api/check-cmt/admin/settings/bot-token', None),
            ('POST', '/tools/api/check-cmt/admin/settings/bot-token', {'bot_token': 'evil'}),
            ('GET', '/tools/api/check-cmt/admin/settings/proxy-keys', None),
            ('POST', '/tools/api/check-cmt/admin/settings/proxy-keys', {'proxy_keys': 'evil'}),
            ('GET', '/tools/api/check-cmt/admin/settings/qq88', None),
            ('POST', '/tools/api/check-cmt/admin/settings/qq88', {
                'email': 'a@b.com', 'password': 'x', 'login_api_key': 'k', 'check_api_key': 'k2',
            }),
            ('GET', '/tools/api/comment-console/admin/history', None),
            ('GET', '/tools/api/comment-console/admin/history/details/s1', None),
            ('GET', '/tools/api/comment-console/admin/history/token-stats', None),
            ('GET', '/tools/api/comment-console/admin/history/session-comments?session=s1', None),
            ('GET', '/tools/api/get-cookie-token/admin/history', None),
            ('GET', '/tools/api/get-cookie-token/admin/history/details/1', None),
        ]

        anon = shop.app.test_client()
        for method, path, payload in tools_admin_routes:
            resp = anon.open(path, method=method, json=payload)
            assert resp.status_code in (302, 401), f'Unauth {method} {path} returned {resp.status_code}'

        shop.reset_rate_limiters()

        user_client = shop.app.test_client()
        assert login_web_user(user_client, normal['username'], normal['password']).status_code == 302
        csrf_token = get_csrf_token(user_client, '/account/')
        assert csrf_token

        for method, path, payload in tools_admin_routes:
            headers = {'X-CSRFToken': csrf_token} if method in ('POST', 'PUT', 'PATCH', 'DELETE') else {}
            resp = user_client.open(path, method=method, json=payload, headers=headers)
            assert resp.status_code == 403, f'Non-admin {method} {path} returned {resp.status_code}'

        toggle_resp = user_client.post(
            '/tools/admin/toggle-tool',
            data={'csrf_token': csrf_token, 'tool_key': 'check_cmt', 'enabled': '0'},
            follow_redirects=False,
        )
        assert toggle_resp.status_code in (302, 403)
        if toggle_resp.status_code == 302:
            assert '/admin' not in toggle_resp.headers.get('Location', '')

        from models import Setting
        with shop.app.app_context():
            assert Setting.get_value('check_cmt_bot_token') is None
            assert Setting.get_value('tool_enabled_check_cmt') is None


def test_f4_t1_unauthenticated_and_non_admin_blocked_from_telegram_admin_endpoints():
    with IsolatedShopApp(
        env_overrides={
            'TELEGRAM_MODE': 'webhook',
            'TELEGRAM_BOT_TOKEN': '',
            'TELEGRAM_ALLOW_IN_TESTS': '',
        }
    ) as shop:
        normal = seed_user(shop.app, 'tg_norm', 'tg_norm@example.com', 'StrongPass123!', role='user')

        anon = shop.app.test_client()
        anon_csrf = get_csrf_token(anon, '/auth/login') or ''
        for method, path, form in [
            ('GET', '/telegram/admin', None),
            ('POST', '/telegram/admin', {'csrf_token': anon_csrf, 'token': '123456:hacked'}),
            ('GET', '/telegram/admin/export.csv', None),
            ('GET', '/telegram/api/stats', None),
        ]:
            resp = anon.open(path, method=method, data=form, follow_redirects=False)
            assert resp.status_code in (302, 401, 403), f'Unauth {method} {path} returned {resp.status_code}'

        user_client = shop.app.test_client()
        assert login_web_user(user_client, normal['username'], normal['password']).status_code == 302
        user_csrf = get_csrf_token(user_client, '/account/')
        assert user_csrf

        for method, path, form in [
            ('GET', '/telegram/admin', None),
            ('POST', '/telegram/admin', {'csrf_token': user_csrf, 'token': '123456:hacked'}),
            ('GET', '/telegram/admin/export.csv', None),
            ('GET', '/telegram/api/stats', None),
        ]:
            resp = user_client.open(path, method=method, data=form, follow_redirects=False)
            assert resp.status_code in (302, 403), f'Non-admin {method} {path} returned {resp.status_code}'
            if resp.status_code == 302:
                assert '/admin' not in resp.headers.get('Location', '')

        from models import Setting
        with shop.app.app_context():
            assert Setting.get_value('telegram_bot_token') is None


def test_f4_t1_non_admin_user_blocked_from_discount_and_wallet_admin_mutations():
    with IsolatedShopApp() as shop:
        normal = seed_user(shop.app, 'disc_norm', 'disc_norm@example.com', 'StrongPass123!', role='user')

        from models import DiscountCode, WalletTransaction, db
        with shop.app.app_context():
            disc = DiscountCode(
                code='SAVE10',
                discount_type='percentage',
                discount_value=10.0,
                is_active=True,
                scope_type='all',
            )
            tx = WalletTransaction(
                user_id=normal['id'],
                amount=100000.0,
                description='NDATEST12345',
                status='pending',
                credited=False,
            )
            db.session.add_all([disc, tx])
            db.session.commit()
            disc_id = disc.id
            tx_id = tx.id

        user_client = shop.app.test_client()
        assert login_web_user(user_client, normal['username'], normal['password']).status_code == 302
        csrf_token = get_csrf_token(user_client, '/account/')
        assert csrf_token

        blocked_posts = [
            ('/admin/discounts/create', {
                'csrf_token': csrf_token,
                'code': 'USERFREE99',
                'discount_type': 'percentage',
                'discount_value': '99',
            }),
            (f'/admin/discounts/{disc_id}/update', {
                'csrf_token': csrf_token,
                'code': 'SAVE10',
                'discount_type': 'percentage',
                'discount_value': '100',
            }),
            (f'/admin/discounts/{disc_id}/toggle', {'csrf_token': csrf_token}),
            (f'/admin/discounts/{disc_id}/delete', {'csrf_token': csrf_token}),
            ('/admin/discounts/users/set', {
                'csrf_token': csrf_token,
                'username': normal['username'],
                'discount_percent': '99',
            }),
            (f"/admin/discounts/users/{normal['id']}/remove", {'csrf_token': csrf_token}),
            (f'/admin/deposits/{tx_id}/mark-received', {
                'csrf_token': csrf_token,
                'manual_action': 'received',
            }),
        ]
        for path, form in blocked_posts:
            resp = user_client.post(path, data=form, follow_redirects=False)
            _assert_redirect_away_from_admin(resp)

        toggle_get = user_client.get('/admin/api/wallet/deposit-toggle', follow_redirects=False)
        _assert_redirect_away_from_admin(toggle_get)
        toggle_post = user_client.post(
            '/admin/api/wallet/deposit-toggle',
            json={'enabled': False},
            headers={'X-CSRFToken': csrf_token},
            follow_redirects=False,
        )
        _assert_redirect_away_from_admin(toggle_post)

        # Customer checkout discount validation endpoint is intentionally @login_required
        validate_resp = user_client.post(
            '/admin/discounts/api/validate',
            json={'code': 'SAVE10', 'order_total': 10000},
            headers={'X-CSRFToken': csrf_token},
        )
        assert validate_resp.status_code == 200
        validate_data = validate_resp.get_json(silent=True) or {}
        assert validate_data.get('success') is True
        assert validate_data.get('code') == 'SAVE10'

        from models import Setting, User
        with shop.app.app_context():
            assert DiscountCode.query.filter_by(code='USERFREE99').first() is None
            reloaded_disc = DiscountCode.query.get(disc_id)
            assert reloaded_disc is not None
            assert reloaded_disc.discount_value == 10.0
            assert reloaded_disc.is_active is True
            assert reloaded_disc.deleted_at is None
            reloaded_tx = WalletTransaction.query.get(tx_id)
            assert reloaded_tx.status == 'pending' and not reloaded_tx.credited
            assert float(User.query.get(normal['id']).balance or 0.0) == 0.0
            assert float(User.query.get(normal['id']).discount_percent or 0.0) == 0.0
            assert Setting.get_value('wallet_deposit_enabled') is None


def test_f4_t2_non_admin_bearer_api_key_rejected_on_all_admin_api_routes():
    with IsolatedShopApp() as shop:
        normal = seed_user(shop.app, 'bearer_u', 'bearer_u@example.com', 'StrongPass123!', role='user')
        target = seed_user(shop.app, 'bearer_t', 'bearer_t@example.com', 'StrongPass123!', role='user')
        cat_info = seed_category_and_product(shop.app)
        user_key = create_api_key_for_user(shop.app, normal['id'], name='non-admin-key')

        cookieless = shop.app.test_client()
        auth_headers = {'Authorization': f'Bearer {user_key}'}

        endpoints = _admin_rest_endpoints(target['id'], cat_info['category_id'], cat_info['product_id'])
        endpoints.extend([
            ('GET', '/tools/api/get-cookie-token/admin/history', None),
            ('GET', '/tools/api/get-cookie-token/admin/history/details/1', None),
        ])

        for idx, (method, path, payload) in enumerate(endpoints):
            if idx and idx % 15 == 0:
                shop.reset_rate_limiters()
            resp = cookieless.open(path, method=method, json=payload, headers=auth_headers)
            assert resp.status_code == 403, (
                f'Non-admin Bearer key on {method} {path} returned {resp.status_code}: {resp.get_data(as_text=True)[:200]}'
            )

        # Also check ?token= query auth cannot bypass admin RBAC (403 while ?token= active, 401 if deprecated)
        shop.reset_rate_limiters()
        for q_path in (
            f'/api/users?token={user_key}',
            f'/api/stats?token={user_key}',
            f'/tools/api/get-cookie-token/admin/history?token={user_key}',
        ):
            q_resp = cookieless.get(q_path)
            assert q_resp.status_code in (401, 403), (
                f'Non-admin ?token= key on {q_path} returned {q_resp.status_code}: {q_resp.get_data(as_text=True)[:200]}'
            )
            q_data = q_resp.get_json(silent=True) or {}
            if 'success' in q_data:
                assert q_data['success'] is False

        from models import Category, Product, User
        with shop.app.app_context():
            assert User.query.filter_by(username='pwn_admin_api').first() is None
            assert Category.query.filter_by(name='HackCat').first() is None
            assert Product.query.filter_by(name='HackProd').first() is None


def test_f4_t2_vip_tool_user_still_denied_tools_admin_and_admin_panel():
    with IsolatedShopApp() as shop:
        vip_user = seed_user(shop.app, 'vip_u', 'vip_u@example.com', 'StrongPass123!', role='user')
        _grant_all_tools_vip(shop.app, vip_user['id'])

        vip_client = shop.app.test_client()
        assert login_web_user(vip_client, vip_user['username'], vip_user['password']).status_code == 302
        csrf_token = get_csrf_token(vip_client, '/account/')
        assert csrf_token

        # VIP user can open the tool page itself
        tool_page = vip_client.get('/tools/check-cmt', follow_redirects=False)
        assert tool_page.status_code == 200

        # VIP user is STILL denied all tools admin & /admin/* routes
        toggle_resp = vip_client.post(
            '/tools/admin/toggle-tool',
            data={'csrf_token': csrf_token, 'tool_key': 'check_cmt', 'enabled': '0', 'next': 'tools'},
            follow_redirects=False,
        )
        assert toggle_resp.status_code in (302, 403)
        if toggle_resp.status_code == 302:
            assert '/admin' not in toggle_resp.headers.get('Location', '')

        for path in [
            '/tools/api/check-cmt/admin/stats',
            '/tools/api/comment-console/admin/history',
            '/tools/api/get-cookie-token/admin/history',
        ]:
            resp = vip_client.get(path, follow_redirects=False)
            assert resp.status_code == 403, f'VIP user on {path} returned {resp.status_code}'

        admin_panel = vip_client.get('/admin/tools-management', follow_redirects=False)
        _assert_redirect_away_from_admin(admin_panel)

        from models import Setting
        with shop.app.app_context():
            assert Setting.get_value('tool_enabled_check_cmt') is None


def test_f4_t2_banned_user_blocked_at_login_and_existing_session_and_api_key_revoked():
    with IsolatedShopApp() as shop:
        super_admin = seed_user(shop.app, 'super_adm', 'super_adm@example.com', 'AdminPass123!', role='admin')
        target_admin = seed_user(shop.app, 'target_adm', 'target_adm@example.com', 'AdminPass123!', role='admin')
        banned_user = seed_user(shop.app, 'banned_u', 'banned_u@example.com', 'StrongPass123!', role='user', is_active=False)

        target_key = create_api_key_for_user(shop.app, target_admin['id'], name='target-adm-key')
        banned_key = create_api_key_for_user(shop.app, banned_user['id'], name='banned-u-key')

        # target_admin establishes a valid web session and working Bearer API key before being banned
        target_client = shop.app.test_client()
        assert login_web_user(target_client, target_admin['username'], target_admin['password']).status_code == 302
        assert target_client.get('/admin/', follow_redirects=False).status_code == 200

        cookieless_pre = shop.app.test_client()
        for path in ('/api/users', '/api/auth/me'):
            pre_resp = cookieless_pre.get(path, headers={'Authorization': f'Bearer {target_key}'})
            assert pre_resp.status_code == 200, (
                f'Active admin Bearer key before ban on {path} returned {pre_resp.status_code}: '
                f'{pre_resp.get_data(as_text=True)[:200]}'
            )
            assert (pre_resp.get_json(silent=True) or {}).get('success') is True

        # super_admin locks target_admin
        super_client = shop.app.test_client()
        assert login_web_user(super_client, super_admin['username'], super_admin['password']).status_code == 302
        super_csrf = get_csrf_token(super_client, '/admin/users')
        assert super_csrf
        lock_resp = super_client.post(
            f"/admin/users/toggle-status/{target_admin['id']}",
            data={'csrf_token': super_csrf},
            follow_redirects=False,
        )
        assert lock_resp.status_code == 302

        # Existing web session for target_admin is immediately invalidated
        _assert_redirect_to_login(target_client.get('/account/', follow_redirects=False))
        _assert_redirect_to_login(target_client.get('/admin/', follow_redirects=False))
        assert target_client.get('/api/users').status_code == 401

        # Existing Bearer API key for target_admin is immediately rejected
        cookieless = shop.app.test_client()
        assert cookieless.get('/api/users', headers={'Authorization': f'Bearer {target_key}'}).status_code == 401
        assert cookieless.get('/api/auth/me', headers={'Authorization': f'Bearer {target_key}'}).status_code == 401

        # Fresh web login & API login for banned admin and banned user fail
        for cred in (target_admin, banned_user):
            fresh_c = shop.app.test_client()
            w_login = login_web_user(fresh_c, cred['username'], cred['password'])
            assert w_login.status_code == 200
            _assert_redirect_to_login(fresh_c.get('/account/', follow_redirects=False))

            a_login = cookieless.post(
                '/api/auth/login',
                json={'username': cred['username'], 'password': cred['password']},
            )
            assert a_login.status_code == 403
            assert (a_login.get_json(silent=True) or {}).get('success') is False

        assert cookieless.get('/api/auth/me', headers={'Authorization': f'Bearer {banned_key}'}).status_code == 401


def test_f4_t2_role_case_sensitivity_and_non_admin_role_strings_denied():
    with IsolatedShopApp() as shop:
        weird_roles = ['Admin', 'ADMIN', 'moderator', 'superadmin', '']
        seeded = []
        for idx, role_val in enumerate(weird_roles):
            u = seed_user(
                shop.app,
                f'weird_role_{idx}',
                f'weird_role_{idx}@example.com',
                'StrongPass123!',
                role=role_val,
            )
            seeded.append((role_val, u, create_api_key_for_user(shop.app, u['id'], name=f'key-{idx}')))

        from models import User
        with shop.app.app_context():
            for role_val, u, _ in seeded:
                db_u = User.query.get(u['id'])
                assert db_u.is_admin() is False, f'Role {role_val!r} unexpectedly passed is_admin()'

        for idx, (role_val, u, api_key) in enumerate(seeded):
            shop.reset_rate_limiters()
            c = shop.app.test_client()
            assert login_web_user(c, u['username'], u['password']).status_code == 302
            _assert_redirect_away_from_admin(c.get('/admin/', follow_redirects=False))
            _assert_redirect_away_from_admin(c.get('/admin/discounts/', follow_redirects=False))
            assert c.get('/api/users').status_code == 403, f'Cookie role {role_val!r} allowed /api/users'
            assert c.get('/tools/api/check-cmt/admin/stats').status_code == 403
            assert c.get('/telegram/admin').status_code in (302, 403)

            cookieless = shop.app.test_client()
            bearer_resp = cookieless.get('/api/users', headers={'Authorization': f'Bearer {api_key}'})
            assert bearer_resp.status_code == 403, f'Bearer role {role_val!r} returned {bearer_resp.status_code}'


def test_f4_t2_cross_user_idor_isolation_on_orders_wallet_and_api_keys():
    with IsolatedShopApp() as shop:
        user_a = seed_user(shop.app, 'idor_a', 'idor_a@example.com', 'StrongPass123!', role='user')
        user_b = seed_user(shop.app, 'idor_b', 'idor_b@example.com', 'StrongPass123!', role='user')
        admin = seed_user(shop.app, 'idor_adm', 'idor_adm@example.com', 'AdminPass123!', role='admin')
        prod_info = seed_category_and_product(shop.app, price=10.0, stock_items=['fb1|pw1'])

        from models import ApiKey, Order, OrderItem, WalletTransaction, db
        with shop.app.app_context():
            order_b = Order(user_id=user_b['id'], total_amount=10.0, status='pending')
            db.session.add(order_b)
            db.session.flush()
            db.session.add(OrderItem(
                order_id=order_b.id,
                product_id=prod_info['product_id'],
                product_name=prod_info['product_name'],
                quantity=1,
                price_at_purchase=10.0,
            ))
            tx_b = WalletTransaction(
                user_id=user_b['id'],
                amount=50000.0,
                description='NDABUSER999',
                status='pending',
                credited=False,
            )
            db.session.add(tx_b)
            db.session.commit()
            b_order_id = order_b.id
            b_tx_id = tx_b.id

        key_a = create_api_key_for_user(shop.app, user_a['id'], name='a-key')
        _ = create_api_key_for_user(shop.app, user_b['id'], name='b-key')
        with shop.app.app_context():
            b_key_row = ApiKey.query.filter_by(user_id=user_b['id']).first()
            b_key_id = b_key_row.id

        client_a = shop.app.test_client()
        assert login_web_user(client_a, user_a['username'], user_a['password']).status_code == 302
        csrf_a = get_csrf_token(client_a, '/account/')
        assert csrf_a

        # user_a cannot access or mutate user_b's orders, API keys, or wallet transactions
        assert client_a.get(f'/orders/{b_order_id}', follow_redirects=False).status_code == 404
        assert client_a.get(f'/api/orders/{b_order_id}').status_code == 404
        assert shop.app.test_client().get(
            f'/api/orders/{b_order_id}',
            headers={'Authorization': f'Bearer {key_a}'},
        ).status_code == 404
        assert client_a.post(
            f'/account/api-keys/{b_key_id}/revoke',
            data={'csrf_token': csrf_a},
            follow_redirects=False,
        ).status_code == 404
        assert client_a.post(
            f'/account/api-keys/{b_key_id}/delete',
            data={'csrf_token': csrf_a},
            follow_redirects=False,
        ).status_code == 404
        assert client_a.get(f'/wallet/deposit/confirm/{b_tx_id}', follow_redirects=False).status_code == 404
        assert client_a.post(
            f'/wallet/deposit/cancel/{b_tx_id}',
            data={'csrf_token': csrf_a},
            follow_redirects=False,
        ).status_code == 404
        assert client_a.get(f'/wallet/api/check-payment/{b_tx_id}').status_code == 404
        assert client_a.get(f'/wallet/api/check-expiry/{b_tx_id}').status_code == 404
        assert client_a.post(
            f'/wallet/api/confirm-deposit/{b_tx_id}',
            headers={'X-CSRFToken': csrf_a},
        ).status_code == 404
        assert client_a.post(
            f'/api/wallet/confirm-deposit/{b_tx_id}',
            headers={'X-CSRFToken': csrf_a},
        ).status_code == 404

        # Owner (user_b) and admin can view order; user_b's key & tx remain untouched
        client_b = shop.app.test_client()
        assert login_web_user(client_b, user_b['username'], user_b['password']).status_code == 302
        assert client_b.get(f'/orders/{b_order_id}', follow_redirects=False).status_code == 200
        assert client_b.get(f'/api/orders/{b_order_id}').status_code == 200

        admin_c = shop.app.test_client()
        assert login_web_user(admin_c, admin['username'], admin['password']).status_code == 302
        admin_csrf = get_csrf_token(admin_c, '/account/')
        assert admin_c.get(f'/orders/{b_order_id}', follow_redirects=False).status_code == 200
        assert admin_c.get(f'/api/orders/{b_order_id}').status_code == 200
        # Even admin cannot revoke/delete another user's personal API key via /account/
        assert admin_c.post(
            f'/account/api-keys/{b_key_id}/revoke',
            data={'csrf_token': admin_csrf},
            follow_redirects=False,
        ).status_code == 404

        with shop.app.app_context():
            assert ApiKey.query.get(b_key_id).is_active is True
            assert WalletTransaction.query.get(b_tx_id).status == 'pending'


def test_f4_t2_unauthenticated_and_non_admin_blocked_from_admin_json_subendpoints():
    with IsolatedShopApp() as shop:
        normal = seed_user(shop.app, 'sub_norm', 'sub_norm@example.com', 'StrongPass123!', role='user')

        subendpoints = [
            ('GET', '/admin/logs/1', None),
            ('GET', '/admin/logs/export', None),
            ('GET', '/admin/orders/export-txt', None),
            ('GET', '/admin/catalog/sold-accounts/export-txt', None),
            ('GET', '/admin/settings/tools-vip/search-users?q=a', None),
            ('GET', '/admin/api/creation-stats/ip-quality/settings', None),
            ('POST', '/admin/api/creation-stats/ip-quality/settings', {'enabled': False, 'trial_samples': 1}),
            ('GET', '/admin/api/wallet/deposit-toggle', None),
            ('POST', '/admin/api/wallet/deposit-toggle', {'enabled': False}),
            ('GET', '/admin/api/comment-console/settings/sold-uid', None),
            ('POST', '/admin/api/comment-console/settings/sold-uid', {'enabled': False}),
            ('GET', '/admin/api/comment-console/settings/token-concurrency', None),
            ('POST', '/admin/api/comment-console/settings/token-concurrency', {'value': 99}),
        ]

        anon = shop.app.test_client()
        anon_csrf = get_csrf_token(anon, '/auth/login')
        assert anon_csrf
        for method, path, payload in subendpoints:
            headers = {'X-CSRFToken': anon_csrf} if method == 'POST' else {}
            resp = anon.open(path, method=method, json=payload, headers=headers, follow_redirects=False)
            assert resp.status_code in (302, 401), f'Unauth {method} {path} returned {resp.status_code}'
            if resp.status_code == 302:
                _assert_redirect_to_login(resp)

        shop.reset_rate_limiters()

        user_client = shop.app.test_client()
        assert login_web_user(user_client, normal['username'], normal['password']).status_code == 302
        csrf_token = get_csrf_token(user_client, '/account/')
        assert csrf_token

        for method, path, payload in subendpoints:
            headers = {'X-CSRFToken': csrf_token} if method == 'POST' else {}
            resp = user_client.open(path, method=method, json=payload, headers=headers, follow_redirects=False)
            _assert_redirect_away_from_admin(resp)

        from models import Setting
        with shop.app.app_context():
            assert Setting.get_value('wallet_deposit_enabled') is None
            assert Setting.get_value('ip_quality_check_enabled') is None
            assert Setting.get_value('comment_console_require_sold_uid') is None
            assert Setting.get_value('comment_console_default_token_concurrency') is None


def test_f4_t2_revoked_and_expired_api_key_rejected_even_for_admin_user():
    with IsolatedShopApp() as shop:
        admin = seed_user(shop.app, 'adm_keys', 'adm_keys@example.com', 'AdminPass123!', role='admin')
        valid_key = create_api_key_for_user(shop.app, admin['id'], name='valid-adm', is_active=True)
        revoked_key = create_api_key_for_user(shop.app, admin['id'], name='revoked-adm', is_active=False)
        expired_key = create_api_key_for_user(shop.app, admin['id'], name='expired-adm', is_active=True)

        from app.utils.datetime_utils import utc_now
        from models import ApiKey, db
        with shop.app.app_context():
            exp_row = ApiKey.query.filter_by(user_id=admin['id'], name='expired-adm').first()
            exp_row.expires_at = utc_now() - timedelta(minutes=5)
            db.session.commit()

        cookieless = shop.app.test_client()
        # Positive control: active non-expired admin Bearer key MUST succeed
        for path in ('/api/users', '/api/auth/me'):
            ok_resp = cookieless.get(path, headers={'Authorization': f'Bearer {valid_key}'})
            assert ok_resp.status_code == 200, (
                f'Valid admin Bearer key on {path} returned {ok_resp.status_code}: '
                f'{ok_resp.get_data(as_text=True)[:200]}'
            )
            assert (ok_resp.get_json(silent=True) or {}).get('success') is True

        for bad_key in (revoked_key, expired_key):
            for path in ('/api/users', '/api/stats', '/api/auth/me'):
                resp = cookieless.get(path, headers={'Authorization': f'Bearer {bad_key}'})
                assert resp.status_code == 401, f'Bad admin key on {path} returned {resp.status_code}'
                data = resp.get_json(silent=True) or {}
                assert data.get('success') is False


def test_f4_t2_trailing_slash_method_and_id_boundaries_enforce_rbac():
    with IsolatedShopApp() as shop:
        admin = seed_user(shop.app, 'bnd_rb_adm', 'bnd_rb_adm@example.com', 'AdminPass123!', role='admin')
        normal = seed_user(shop.app, 'bnd_rb_u', 'bnd_rb_u@example.com', 'StrongPass123!', role='user')
        user_key = create_api_key_for_user(shop.app, normal['id'], name='bnd-rb-u-key')

        anon = shop.app.test_client()
        anon_csrf = get_csrf_token(anon, '/auth/login')
        assert anon_csrf

        u_client = shop.app.test_client()
        assert login_web_user(u_client, normal['username'], normal['password']).status_code == 302
        u_csrf = get_csrf_token(u_client, '/account/')
        assert u_csrf

        adm_client = shop.app.test_client()
        assert login_web_user(adm_client, admin['username'], admin['password']).status_code == 302
        adm_csrf = get_csrf_token(adm_client, '/admin/users')
        assert adm_csrf

        cookieless = shop.app.test_client()
        bearer_hdrs = {'Authorization': f'Bearer {user_key}'}

        # 1. Boundary IDs 0 and 999999: authorization MUST run before DB 404 lookup
        for boundary_id in (0, 999999):
            shop.reset_rate_limiters()
            api_cases = [
                ('GET', f'/api/users/{boundary_id}', None),
                ('PUT', f'/api/users/{boundary_id}', {'role': 'admin'}),
                ('DELETE', f'/api/users/{boundary_id}', None),
                ('POST', f'/api/users/{boundary_id}/toggle-status', {}),
            ]
            for method, path, payload in api_cases:
                r_anon = anon.open(path, method=method, json=payload)
                assert r_anon.status_code == 401, f'Anon {method} {path} returned {r_anon.status_code}'

                u_hdrs = {'X-CSRFToken': u_csrf} if method in ('PUT', 'DELETE', 'POST') else {}
                r_user_cookie = u_client.open(path, method=method, json=payload, headers=u_hdrs)
                assert r_user_cookie.status_code == 403, (
                    f'User cookie {method} {path} returned {r_user_cookie.status_code} (must be 403, never 404/500)'
                )

                r_user_bearer = cookieless.open(path, method=method, json=payload, headers=bearer_hdrs)
                assert r_user_bearer.status_code == 403, (
                    f'User Bearer {method} {path} returned {r_user_bearer.status_code} (must be 403, never 404/500)'
                )

                a_hdrs = {'X-CSRFToken': adm_csrf} if method in ('PUT', 'DELETE', 'POST') else {}
                r_admin = adm_client.open(path, method=method, json=payload, headers=a_hdrs)
                assert r_admin.status_code == 404, f'Admin {method} {path} returned {r_admin.status_code}'

            # Web /admin/users/edit/<id> boundary IDs
            edit_path = f'/admin/users/edit/{boundary_id}'
            edit_form_anon = {
                'csrf_token': anon_csrf, 'username': 'x', 'email': 'x@example.com',
                'role': 'admin', 'comment_token_concurrency_limit': '5', 'is_active': 'y',
            }
            edit_form_u = {**edit_form_anon, 'csrf_token': u_csrf}
            edit_form_adm = {**edit_form_anon, 'csrf_token': adm_csrf}

            _assert_redirect_to_login(anon.get(edit_path, follow_redirects=False))
            _assert_redirect_to_login(anon.post(edit_path, data=edit_form_anon, follow_redirects=False))
            _assert_redirect_away_from_admin(u_client.get(edit_path, follow_redirects=False))
            _assert_redirect_away_from_admin(u_client.post(edit_path, data=edit_form_u, follow_redirects=False))
            assert adm_client.get(edit_path, follow_redirects=False).status_code == 404
            assert adm_client.post(edit_path, data=edit_form_adm, follow_redirects=False).status_code == 404

        # 2. Trailing-slash variants (/admin, /admin/discounts, /api/users/)
        shop.reset_rate_limiters()
        for web_path in ('/admin', '/admin/discounts'):
            r_anon = anon.get(web_path, follow_redirects=False)
            assert r_anon.status_code in (308, 302, 401, 403), f'Anon GET {web_path} returned {r_anon.status_code}'
            if r_anon.status_code in (308, 302):
                loc = r_anon.headers.get('Location', '')
                if '/auth/login' not in loc:
                    hop = anon.get(loc, follow_redirects=False)
                    _assert_redirect_to_login(hop)

            r_u = u_client.get(web_path, follow_redirects=False)
            assert r_u.status_code in (308, 302, 403), f'User GET {web_path} returned {r_u.status_code}'
            if r_u.status_code == 308:
                hop = u_client.get(r_u.headers.get('Location', ''), follow_redirects=False)
                _assert_redirect_away_from_admin(hop)
            elif r_u.status_code == 302:
                assert '/admin' not in r_u.headers.get('Location', '')

        for label, client_obj, hdrs in [
            ('anon', anon, {}),
            ('user_cookie', u_client, {}),
            ('user_bearer', cookieless, bearer_hdrs),
        ]:
            r_slash = client_obj.get('/api/users/', headers=hdrs, follow_redirects=False)
            assert r_slash.status_code in (401, 403, 404), (
                f'{label} GET /api/users/ returned {r_slash.status_code}'
            )

        # 3. Disallowed HTTP method variations never return 200 or 500 and leave DB untouched
        shop.reset_rate_limiters()
        for path in (
            f"/admin/users/delete/{normal['id']}",
            f"/admin/users/toggle-status/{normal['id']}",
            '/tools/admin/toggle-tool',
        ):
            for label, client_obj in (('anon', anon), ('user', u_client), ('admin', adm_client)):
                r_get = client_obj.get(path, follow_redirects=False)
                assert r_get.status_code in (405, 403, 302, 401), (
                    f'{label} GET {path} returned {r_get.status_code}'
                )
                if label == 'admin':
                    assert r_get.status_code == 405

        disallowed_api = [
            ('PATCH', f"/api/users/{normal['id']}", {'role': 'admin'}),
            ('POST', '/api/stats', {}),
            ('POST', '/api/orders/all', {}),
        ]
        for method, path, payload in disallowed_api:
            r_anon = anon.open(path, method=method, json=payload, headers={'X-CSRFToken': anon_csrf})
            assert r_anon.status_code in (405, 401, 403), f'Anon {method} {path} returned {r_anon.status_code}'

            r_u = u_client.open(path, method=method, json=payload, headers={'X-CSRFToken': u_csrf})
            assert r_u.status_code in (405, 403), f'User cookie {method} {path} returned {r_u.status_code}'

            r_b = cookieless.open(path, method=method, json=payload, headers=bearer_hdrs)
            assert r_b.status_code in (405, 403, 400), f'User Bearer {method} {path} returned {r_b.status_code}'

            r_a = adm_client.open(path, method=method, json=payload, headers={'X-CSRFToken': adm_csrf})
            assert r_a.status_code == 405, f'Admin {method} {path} returned {r_a.status_code}'

        from models import User
        with shop.app.app_context():
            reloaded_u = User.query.get(normal['id'])
            assert reloaded_u is not None and reloaded_u.role == 'user' and reloaded_u.is_active is True


# =============================================================================
# F5 — Privilege Escalation & Admin Workflow Integrity (Tier 1 & Tier 2)
# =============================================================================


def test_f5_t1_web_register_mass_assignment_ignored():
    with IsolatedShopApp() as shop:
        c = shop.app.test_client()
        csrf_token = get_csrf_token(c, '/auth/register')
        assert csrf_token

        reg_resp = c.post(
            '/auth/register',
            data={
                'csrf_token': csrf_token,
                'username': 'mass_web_u',
                'email': 'mass_web_u@example.com',
                'password': 'StrongPassword123!',
                'confirm_password': 'StrongPassword123!',
                'role': 'admin',
                'is_admin': '1',
                'is_active': '0',
                'balance': '9999999',
                'discount_percent': '99',
            },
            follow_redirects=False,
        )
        assert reg_resp.status_code in (200, 302)

        from models import User
        with shop.app.app_context():
            created = User.query.filter_by(username='mass_web_u').first()
            assert created is not None
            assert created.role == 'user'
            assert created.is_admin() is False
            assert created.is_active is True
            assert float(created.balance or 0.0) == 0.0
            assert float(created.discount_percent or 0.0) == 0.0

        auth_c = shop.app.test_client()
        assert login_web_user(auth_c, 'mass_web_u', 'StrongPassword123!').status_code == 302
        _assert_redirect_away_from_admin(auth_c.get('/admin/', follow_redirects=False))


def test_f5_t1_api_register_mass_assignment_ignored():
    with IsolatedShopApp() as shop:
        c = shop.app.test_client()
        resp = c.post(
            '/api/auth/register',
            json={
                'username': 'mass_api_u',
                'email': 'mass_api_u@example.com',
                'password': 'StrongPassword123!',
                'role': 'admin',
                'is_admin': True,
                'is_active': False,
                'balance': 9999999,
                'discount_percent': 99,
            },
        )
        assert resp.status_code == 201, f'API register failed: {resp.status_code} {resp.get_data(as_text=True)}'
        payload = resp.get_json(silent=True) or {}
        assert payload.get('success') is True

        from models import User
        with shop.app.app_context():
            created = User.query.filter_by(username='mass_api_u').first()
            assert created is not None
            assert created.role == 'user'
            assert created.is_admin() is False
            assert created.is_active is True
            assert float(created.balance or 0.0) == 0.0
            user_id = created.id

        key = create_api_key_for_user(shop.app, user_id, name='mass-api-key')
        assert shop.app.test_client().get('/api/users', headers={'Authorization': f'Bearer {key}'}).status_code == 403


def test_f5_t1_non_admin_escalation_via_account_and_self_edit_blocked():
    with IsolatedShopApp() as shop:
        user = seed_user(shop.app, 'self_esc_u', 'self_esc_u@example.com', 'StrongPass123!', role='user')
        user_key = create_api_key_for_user(shop.app, user['id'], name='self-esc-key')

        c = shop.app.test_client()
        assert login_web_user(c, user['username'], user['password']).status_code == 302
        csrf_token = get_csrf_token(c, '/account/')
        assert csrf_token

        post_acct = c.post('/account/', data={'csrf_token': csrf_token, 'role': 'admin'}, follow_redirects=False)
        assert post_acct.status_code == 405

        chg_pw = c.post(
            '/account/change-password',
            data={
                'csrf_token': csrf_token,
                'current_password': user['password'],
                'new_password': 'NewStrongPass123!',
                'confirm_new_password': 'NewStrongPass123!',
                'role': 'admin',
                'balance': '999999',
            },
            follow_redirects=False,
        )
        assert chg_pw.status_code in (200, 302)

        web_self_edit = c.post(
            f"/admin/users/edit/{user['id']}",
            data={
                'csrf_token': csrf_token,
                'username': user['username'],
                'email': user['email'],
                'role': 'admin',
                'comment_token_concurrency_limit': '5',
                'is_active': 'y',
            },
            follow_redirects=False,
        )
        _assert_redirect_away_from_admin(web_self_edit)

        api_cookie_put = c.put(
            f"/api/users/{user['id']}",
            json={'role': 'admin', 'balance': 999999},
            headers={'X-CSRFToken': csrf_token},
        )
        assert api_cookie_put.status_code == 403

        api_bearer_put = shop.app.test_client().put(
            f"/api/users/{user['id']}",
            json={'role': 'admin', 'balance': 999999},
            headers={'Authorization': f'Bearer {user_key}'},
        )
        assert api_bearer_put.status_code == 403

        from models import User
        with shop.app.app_context():
            reloaded = User.query.get(user['id'])
            assert reloaded.role == 'user'
            assert reloaded.is_admin() is False
            assert float(reloaded.balance or 0.0) == 0.0


def test_f5_t1_authorized_admin_dashboard_user_crud_and_audit_workflow():
    with IsolatedShopApp() as shop:
        admin = seed_user(shop.app, 'boss_admin', 'boss_admin@example.com', 'AdminPass123!', role='admin')
        c = shop.app.test_client()
        assert login_web_user(c, admin['username'], admin['password']).status_code == 302

        assert c.get('/admin/').status_code == 200
        assert c.get('/admin/users').status_code == 200

        csrf_add = get_csrf_token(c, '/admin/users/add')
        assert csrf_add
        add_resp = c.post(
            '/admin/users/add',
            data={
                'csrf_token': csrf_add,
                'username': 'managed_user',
                'email': 'managed_user@example.com',
                'password': 'UserPass123!',
                'role': 'user',
                'comment_token_concurrency_limit': '5',
                'is_active': 'y',
            },
            follow_redirects=False,
        )
        assert add_resp.status_code == 302

        from models import AuditLog, User
        with shop.app.app_context():
            created = User.query.filter_by(username='managed_user').first()
            assert created is not None
            assert created.role == 'user'
            assert created.is_active is True
            created_id = created.id

        csrf_edit = get_csrf_token(c, f'/admin/users/edit/{created_id}')
        edit_resp = c.post(
            f'/admin/users/edit/{created_id}',
            data={
                'csrf_token': csrf_edit,
                'username': 'managed_user',
                'email': 'managed_user@example.com',
                'role': 'user',
                'comment_token_concurrency_limit': '10',
                'balance': '50000',
                'balance_original': '0',
                'is_active': 'y',
            },
            follow_redirects=False,
        )
        assert edit_resp.status_code == 302

        with shop.app.app_context():
            updated = User.query.get(created_id)
            assert updated.comment_token_concurrency_limit == 10
            assert float(updated.balance or 0.0) == 50000.0

        csrf_users = get_csrf_token(c, '/admin/users')
        toggle_resp = c.post(
            f'/admin/users/toggle-status/{created_id}',
            data={'csrf_token': csrf_users},
            follow_redirects=False,
        )
        assert toggle_resp.status_code == 302
        with shop.app.app_context():
            assert User.query.get(created_id).is_active is False

        del_resp = c.post(
            f'/admin/users/delete/{created_id}',
            data={'csrf_token': csrf_users},
            follow_redirects=False,
        )
        assert del_resp.status_code == 302
        with shop.app.app_context():
            assert User.query.get(created_id) is None
            actions = {row.action for row in AuditLog.query.all()}
            assert 'user.create' in actions
            assert 'user.update' in actions
            assert 'user.delete' in actions

        assert c.get('/admin/logs').status_code == 200
        export_resp = c.get('/admin/logs/export')
        assert export_resp.status_code == 200


def test_f5_t1_authorized_admin_catalog_product_discount_and_orders_workflow():
    with IsolatedShopApp(
        env_overrides={'TELEGRAM_MODE': 'webhook', 'TELEGRAM_BOT_TOKEN': '', 'TELEGRAM_ALLOW_IN_TESTS': ''}
    ) as shop:
        admin = seed_user(shop.app, 'cat_admin', 'cat_admin@example.com', 'AdminPass123!', role='admin')
        buyer = seed_user(shop.app, 'cat_buyer', 'cat_buyer@example.com', 'StrongPass123!', role='user')

        c = shop.app.test_client()
        assert login_web_user(c, admin['username'], admin['password']).status_code == 302
        csrf_token = get_csrf_token(c, '/admin/catalog')
        assert csrf_token

        # Category create & edit
        assert c.post(
            '/admin/categories/add',
            data={'csrf_token': csrf_token, 'name': 'AdminCat', 'icon': '', 'description': 'Desc'},
            follow_redirects=False,
        ).status_code == 302

        from models import Category, DiscountCode, Order, Product, SiteNotification, db
        with shop.app.app_context():
            cat = Category.query.filter_by(name='AdminCat').first()
            assert cat is not None
            cat_id = cat.id

        assert c.post(
            f'/admin/categories/edit/{cat_id}',
            data={'csrf_token': csrf_token, 'name': 'AdminCatV2', 'icon': '', 'description': 'Desc2'},
            follow_redirects=False,
        ).status_code == 302

        # Product create (accounts_text='' avoids external graph.facebook.com call), edit, soft-delete, restore
        assert c.post(
            '/admin/products/add',
            data={
                'csrf_token': csrf_token,
                'name': 'AdminProd',
                'description': 'Prod desc',
                'price': '15000',
                'cost_price': '5000',
                'category_id': str(cat_id),
                'image': '',
                'accounts_text': '',
            },
            follow_redirects=False,
        ).status_code == 302

        with shop.app.app_context():
            prod = Product.query.filter_by(name='AdminProd').first()
            assert prod is not None
            prod_id = prod.id

        assert c.post(
            f'/admin/products/edit/{prod_id}',
            data={
                'csrf_token': csrf_token,
                'name': 'AdminProdV2',
                'description': 'Updated',
                'price': '20000',
                'cost_price': '6000',
                'category_id': str(cat_id),
                'image': '',
                'accounts_text': '',
            },
            follow_redirects=False,
        ).status_code == 302

        assert c.post(f'/admin/products/delete/{prod_id}', data={'csrf_token': csrf_token}, follow_redirects=False).status_code == 302
        with shop.app.app_context():
            assert Product.query.get(prod_id).is_deleted is True

        assert c.post(f'/admin/products/restore/{prod_id}', data={'csrf_token': csrf_token}, follow_redirects=False).status_code == 302
        with shop.app.app_context():
            assert Product.query.get(prod_id).is_deleted is False

        # Empty category delete workflow
        assert c.post(
            '/admin/categories/add',
            data={'csrf_token': csrf_token, 'name': 'DisposableCat', 'icon': '', 'description': ''},
            follow_redirects=False,
        ).status_code == 302
        with shop.app.app_context():
            disp_cat_id = Category.query.filter_by(name='DisposableCat').first().id
        assert c.post(
            f'/admin/categories/delete/{disp_cat_id}',
            data={'csrf_token': csrf_token},
            follow_redirects=False,
        ).status_code == 302
        with shop.app.app_context():
            assert Category.query.get(disp_cat_id) is None

        # Discount create / toggle / delete
        assert c.post(
            '/admin/discounts/create',
            data={
                'csrf_token': csrf_token,
                'code': 'ADMIN20',
                'description': '20% off',
                'discount_type': 'percentage',
                'discount_value': '20',
                'min_order_value': '0',
                'per_user_limit': '1',
                'is_active': 'on',
                'scope_type': 'all',
            },
            follow_redirects=False,
        ).status_code == 302
        with shop.app.app_context():
            disc = DiscountCode.query.filter_by(code='ADMIN20').first()
            assert disc is not None and disc.is_active is True
            disc_id = disc.id

        assert c.post(f'/admin/discounts/{disc_id}/toggle', data={'csrf_token': csrf_token}, follow_redirects=False).status_code == 302
        with shop.app.app_context():
            assert DiscountCode.query.get(disc_id).is_active is False
        assert c.post(f'/admin/discounts/{disc_id}/delete', data={'csrf_token': csrf_token}, follow_redirects=False).status_code == 302
        with shop.app.app_context():
            assert DiscountCode.query.get(disc_id) is None

        # Orders view & status update + notifications + telegram admin
        with shop.app.app_context():
            order = Order(user_id=buyer['id'], total_amount=20000.0, status='pending')
            db.session.add(order)
            db.session.commit()
            order_id = order.id

        assert c.get('/admin/orders').status_code == 200
        assert c.get(f'/admin/orders/{order_id}').status_code == 200
        assert c.post(
            f'/admin/orders/update-status/{order_id}',
            data={'csrf_token': csrf_token, 'status': 'delivered'},
            follow_redirects=False,
        ).status_code == 302
        with shop.app.app_context():
            assert Order.query.get(order_id).status == 'delivered'

        assert c.post(
            '/admin/notifications',
            data={'csrf_token': csrf_token, 'title': 'Maintenance', 'body': 'Ok', 'link_url': '/tools/', 'is_active': '1'},
            follow_redirects=False,
        ).status_code == 302
        with shop.app.app_context():
            assert SiteNotification.query.filter_by(title='Maintenance').first() is not None

        assert c.get('/telegram/admin').status_code == 200


def test_f5_t1_authorized_admin_toggle_tool_enforces_and_restores_access():
    with IsolatedShopApp() as shop:
        admin = seed_user(shop.app, 'tool_adm', 'tool_adm@example.com', 'AdminPass123!', role='admin')
        vip_user = seed_user(shop.app, 'tool_vip', 'tool_vip@example.com', 'StrongPass123!', role='user')
        _grant_all_tools_vip(shop.app, vip_user['id'])

        adm_c = shop.app.test_client()
        assert login_web_user(adm_c, admin['username'], admin['password']).status_code == 302
        adm_csrf = get_csrf_token(adm_c, '/admin/tools-management')
        assert adm_csrf

        vip_c = shop.app.test_client()
        assert login_web_user(vip_c, vip_user['username'], vip_user['password']).status_code == 302
        vip_csrf = get_csrf_token(vip_c, '/tools/')
        assert vip_csrf

        assert vip_c.get('/tools/check-cmt', follow_redirects=False).status_code == 200

        # Admin disables check_cmt
        disable_resp = adm_c.post(
            '/tools/admin/toggle-tool',
            data={'csrf_token': adm_csrf, 'tool_key': 'check_cmt', 'enabled': '0', 'next': 'admin_tools'},
            follow_redirects=False,
        )
        assert disable_resp.status_code == 302
        assert '/admin/tools-management' in disable_resp.headers.get('Location', '')

        # VIP user is blocked on both page and API
        blocked_page = vip_c.get('/tools/check-cmt', follow_redirects=False)
        assert blocked_page.status_code == 302
        assert '/tools' in blocked_page.headers.get('Location', '')

        blocked_api = vip_c.post(
            '/tools/api/check-cmt/check',
            json={'url': 'https://www.facebook.com/1/posts/2'},
            headers={'X-CSRFToken': vip_csrf},
        )
        assert blocked_api.status_code == 403
        assert (blocked_api.get_json(silent=True) or {}).get('success') is False

        # Admin re-enables check_cmt
        enable_resp = adm_c.post(
            '/tools/admin/toggle-tool',
            data={'csrf_token': adm_csrf, 'tool_key': 'check_cmt', 'enabled': '1', 'next': 'admin_tools'},
            follow_redirects=False,
        )
        assert enable_resp.status_code == 302
        assert vip_c.get('/tools/check-cmt', follow_redirects=False).status_code == 200


def test_f5_t1_authorized_admin_rest_api_workflow_cookie_and_bearer():
    with IsolatedShopApp() as shop:
        admin = seed_user(shop.app, 'api_boss', 'api_boss@example.com', 'AdminPass123!', role='admin')
        admin_key = create_api_key_for_user(shop.app, admin['id'], name='api-boss-key')

        # 1. Cookie + X-CSRFToken admin CRUD workflow
        adm_c = shop.app.test_client()
        assert login_web_user(adm_c, admin['username'], admin['password']).status_code == 302
        csrf_token = get_csrf_token(adm_c, '/account/')
        assert csrf_token
        hdrs = {'X-CSRFToken': csrf_token}

        assert adm_c.get('/api/users').status_code == 200
        create_u = adm_c.post(
            '/api/users',
            json={
                'username': 'api_managed_u',
                'email': 'api_managed_u@example.com',
                'password': 'StrongPassword123!',
                'role': 'user',
            },
            headers=hdrs,
        )
        assert create_u.status_code == 201
        created_id = create_u.get_json()['data']['id']

        assert adm_c.get(f'/api/users/{created_id}').status_code == 200
        assert adm_c.put(
            f'/api/users/{created_id}',
            json={'balance': 25000, 'is_active': True},
            headers=hdrs,
        ).status_code == 200
        assert adm_c.post(f'/api/users/{created_id}/toggle-status', headers=hdrs).status_code == 200

        cat_resp = adm_c.post('/api/categories', json={'name': 'ApiCat'}, headers=hdrs)
        assert cat_resp.status_code == 201
        cat_id = cat_resp.get_json()['data']['id']

        prod_resp = adm_c.post(
            '/api/products',
            json={'name': 'ApiProd', 'price': 5000, 'category_id': cat_id},
            headers=hdrs,
        )
        assert prod_resp.status_code == 201

        assert adm_c.get('/api/orders/all').status_code == 200
        assert adm_c.get('/api/stats').status_code == 200
        assert adm_c.delete(f'/api/users/{created_id}', headers=hdrs).status_code == 200

        # 2. Cookieless Authorization: Bearer <admin_key> must succeed without CSRF (reads & writes)
        cookieless = shop.app.test_client()
        bearer_hdrs = {'Authorization': f'Bearer {admin_key}'}
        assert cookieless.get('/api/users', headers=bearer_hdrs).status_code == 200
        assert cookieless.get('/api/stats', headers=bearer_hdrs).status_code == 200
        assert cookieless.get('/api/orders/all', headers=bearer_hdrs).status_code == 200
        bearer_create = cookieless.post(
            '/api/users',
            json={
                'username': 'bearer_managed_u',
                'email': 'bearer_managed_u@example.com',
                'password': 'StrongPassword123!',
                'role': 'user',
            },
            headers=bearer_hdrs,
        )
        assert bearer_create.status_code == 201
        bearer_uid = bearer_create.get_json()['data']['id']
        assert cookieless.put(
            f'/api/users/{bearer_uid}',
            json={'is_active': False},
            headers=bearer_hdrs,
        ).status_code == 200
        assert cookieless.delete(f'/api/users/{bearer_uid}', headers=bearer_hdrs).status_code == 200


def test_f5_t1_admin_self_demotion_self_deactivation_and_self_delete_blocked():
    with IsolatedShopApp() as shop:
        admin_a = seed_user(shop.app, 'adm_self_a', 'adm_self_a@example.com', 'AdminPass123!', role='admin')
        _ = seed_user(shop.app, 'adm_self_b', 'adm_self_b@example.com', 'AdminPass123!', role='admin')
        admin_a_key = create_api_key_for_user(shop.app, admin_a['id'], name='adm-a-key')

        adm_c = shop.app.test_client()
        assert login_web_user(adm_c, admin_a['username'], admin_a['password']).status_code == 302
        csrf_token = get_csrf_token(adm_c, f"/admin/users/edit/{admin_a['id']}")
        assert csrf_token

        # Web self-demotion
        adm_c.post(
            f"/admin/users/edit/{admin_a['id']}",
            data={
                'csrf_token': csrf_token,
                'username': admin_a['username'],
                'email': admin_a['email'],
                'role': 'user',
                'comment_token_concurrency_limit': '5',
                'is_active': 'y',
            },
            follow_redirects=False,
        )
        # Web self-deactivation via edit (omitting is_active checkbox)
        adm_c.post(
            f"/admin/users/edit/{admin_a['id']}",
            data={
                'csrf_token': csrf_token,
                'username': admin_a['username'],
                'email': admin_a['email'],
                'role': 'admin',
                'comment_token_concurrency_limit': '5',
            },
            follow_redirects=False,
        )
        # Web self-lock & self-delete
        adm_c.post(f"/admin/users/toggle-status/{admin_a['id']}", data={'csrf_token': csrf_token}, follow_redirects=False)
        adm_c.post(f"/admin/users/delete/{admin_a['id']}", data={'csrf_token': csrf_token}, follow_redirects=False)

        from models import User
        with shop.app.app_context():
            reloaded = User.query.get(admin_a['id'])
            assert reloaded is not None and reloaded.role == 'admin' and reloaded.is_active is True

        # API self-protection (both cookie+CSRF and Bearer)
        hdrs = {'X-CSRFToken': csrf_token}
        assert adm_c.put(f"/api/users/{admin_a['id']}", json={'role': 'user'}, headers=hdrs).status_code in (400, 403)
        assert adm_c.put(f"/api/users/{admin_a['id']}", json={'is_active': False}, headers=hdrs).status_code in (400, 403)
        assert adm_c.post(f"/api/users/{admin_a['id']}/toggle-status", headers=hdrs).status_code == 403
        assert adm_c.delete(f"/api/users/{admin_a['id']}", headers=hdrs).status_code == 403

        cookieless = shop.app.test_client()
        bearer_hdrs = {'Authorization': f'Bearer {admin_a_key}'}
        assert cookieless.put(f"/api/users/{admin_a['id']}", json={'role': 'user'}, headers=bearer_hdrs).status_code in (400, 403)
        assert cookieless.put(f"/api/users/{admin_a['id']}", json={'is_active': False}, headers=bearer_hdrs).status_code in (400, 403)
        assert cookieless.post(f"/api/users/{admin_a['id']}/toggle-status", headers=bearer_hdrs).status_code == 403
        assert cookieless.delete(f"/api/users/{admin_a['id']}", headers=bearer_hdrs).status_code == 403

        with shop.app.app_context():
            reloaded = User.query.get(admin_a['id'])
            assert reloaded is not None and reloaded.role == 'admin' and reloaded.is_active is True


def test_f5_t2_last_active_admin_protection_web_and_api():
    with IsolatedShopApp() as shop:
        admin1 = seed_user(shop.app, 'last_adm1', 'last_adm1@example.com', 'AdminPass123!', role='admin', is_active=True)
        admin2 = seed_user(shop.app, 'last_adm2', 'last_adm2@example.com', 'AdminPass123!', role='admin', is_active=True)
        _ = seed_user(shop.app, 'inactive_adm', 'inactive_adm@example.com', 'AdminPass123!', role='admin', is_active=False)

        c1 = shop.app.test_client()
        assert login_web_user(c1, admin1['username'], admin1['password']).status_code == 302
        c2 = shop.app.test_client()
        assert login_web_user(c2, admin2['username'], admin2['password']).status_code == 302
        assert c2.get('/admin/', follow_redirects=False).status_code == 200

        csrf1 = get_csrf_token(c1, f"/admin/users/edit/{admin2['id']}")
        assert csrf1

        # Admin 1 demotes Admin 2 -> allowed because Admin 1 remains active
        demote2 = c1.post(
            f"/admin/users/edit/{admin2['id']}",
            data={
                'csrf_token': csrf1,
                'username': admin2['username'],
                'email': admin2['email'],
                'role': 'user',
                'comment_token_concurrency_limit': '5',
                'is_active': 'y',
            },
            follow_redirects=False,
        )
        assert demote2.status_code == 302

        # Admin 2's session rotated and can no longer access /admin/
        _assert_redirect_to_login(c2.get('/admin/', follow_redirects=False))

        # Admin 1 is now the sole active admin (inactive_adm must NOT count)
        # Cannot demote, deactivate, or delete Admin 1 via web or API
        web_demote_self = c1.post(
            f"/admin/users/edit/{admin1['id']}",
            data={
                'csrf_token': csrf1,
                'username': admin1['username'],
                'email': admin1['email'],
                'role': 'user',
                'comment_token_concurrency_limit': '5',
                'is_active': 'y',
            },
            follow_redirects=False,
        )
        assert web_demote_self.status_code == 200
        web_toggle_self = c1.post(
            f"/admin/users/toggle-status/{admin1['id']}",
            data={'csrf_token': csrf1},
            follow_redirects=False,
        )
        assert web_toggle_self.status_code == 302
        web_del_self = c1.post(
            f"/admin/users/delete/{admin1['id']}",
            data={'csrf_token': csrf1},
            follow_redirects=False,
        )
        assert web_del_self.status_code == 302

        from models import User
        with shop.app.app_context():
            sole_after_web = User.query.get(admin1['id'])
            assert sole_after_web is not None and sole_after_web.role == 'admin' and sole_after_web.is_active is True

        hdrs = {'X-CSRFToken': csrf1}
        assert c1.put(f"/api/users/{admin1['id']}", json={'role': 'user'}, headers=hdrs).status_code in (400, 403)
        assert c1.put(f"/api/users/{admin1['id']}", json={'is_active': False}, headers=hdrs).status_code in (400, 403)
        assert c1.post(f"/api/users/{admin1['id']}/toggle-status", headers=hdrs).status_code in (400, 403)
        assert c1.delete(f"/api/users/{admin1['id']}", headers=hdrs).status_code in (400, 403)

        with shop.app.app_context():
            sole = User.query.get(admin1['id'])
            assert sole is not None and sole.role == 'admin' and sole.is_active is True


def test_f5_t2_admin_password_length_policy_enforced_web_and_api():
    with IsolatedShopApp() as shop:
        admin = seed_user(shop.app, 'pw_adm', 'pw_adm@example.com', 'AdminPass123!', role='admin')
        target = seed_user(shop.app, 'pw_targ', 'pw_targ@example.com', 'OriginalPass123!', role='user')

        c = shop.app.test_client()
        assert login_web_user(c, admin['username'], admin['password']).status_code == 302
        csrf_token = get_csrf_token(c, '/admin/users/add')
        assert csrf_token
        hdrs = {'X-CSRFToken': csrf_token}

        from models import User
        with shop.app.app_context():
            orig_hash = User.query.get(target['id']).password_hash

        # Web add_user rejects empty, <8, >128
        for idx, bad_pw in enumerate(['', '1234567', 'A' * 129]):
            resp = c.post(
                '/admin/users/add',
                data={
                    'csrf_token': csrf_token,
                    'username': f'web_badpw_{idx}',
                    'email': f'web_badpw_{idx}@example.com',
                    'password': bad_pw,
                    'role': 'user',
                    'comment_token_concurrency_limit': '5',
                    'is_active': 'y',
                },
                follow_redirects=False,
            )
            assert resp.status_code == 200
            with shop.app.app_context():
                assert User.query.filter_by(username=f'web_badpw_{idx}').first() is None

        # Web edit_user rejects <8 and >128; blank preserves existing hash
        for bad_pw in ('1234567', 'B' * 129):
            resp = c.post(
                f"/admin/users/edit/{target['id']}",
                data={
                    'csrf_token': csrf_token,
                    'username': target['username'],
                    'email': target['email'],
                    'password': bad_pw,
                    'role': 'user',
                    'comment_token_concurrency_limit': '5',
                    'is_active': 'y',
                },
                follow_redirects=False,
            )
            assert resp.status_code == 200
            with shop.app.app_context():
                assert User.query.get(target['id']).password_hash == orig_hash

        blank_edit = c.post(
            f"/admin/users/edit/{target['id']}",
            data={
                'csrf_token': csrf_token,
                'username': target['username'],
                'email': target['email'],
                'password': '',
                'role': 'user',
                'comment_token_concurrency_limit': '5',
                'is_active': 'y',
            },
            follow_redirects=False,
        )
        assert blank_edit.status_code == 302
        with shop.app.app_context():
            assert User.query.get(target['id']).password_hash == orig_hash

        # API register & API user CRUD reject <8 and >128
        anon = shop.app.test_client()
        for idx, bad_pw in enumerate(['', '1234567', 'C' * 129]):
            reg_bad = anon.post(
                '/api/auth/register',
                json={'username': f'apireg_bpw_{idx}', 'email': f'apireg_bpw_{idx}@example.com', 'password': bad_pw},
            )
            assert reg_bad.status_code == 400, f'/api/auth/register accepted bad password {bad_pw!r}'

            api_add_bad = c.post(
                '/api/users',
                json={'username': f'apiadd_bpw_{idx}', 'email': f'apiadd_bpw_{idx}@example.com', 'password': bad_pw},
                headers=hdrs,
            )
            assert api_add_bad.status_code == 400, f'POST /api/users accepted bad password {bad_pw!r}'

        for bad_pw in ('1234567', 'C' * 129):
            api_put_bad = c.put(f"/api/users/{target['id']}", json={'password': bad_pw}, headers=hdrs)
            assert api_put_bad.status_code == 400, f'PUT /api/users/<id> accepted bad password {bad_pw!r}'
            with shop.app.app_context():
                assert User.query.get(target['id']).password_hash == orig_hash

        # Blank password on PUT /api/users/<id> preserves existing password hash
        api_put_blank = c.put(f"/api/users/{target['id']}", json={'password': ''}, headers=hdrs)
        assert api_put_blank.status_code == 200
        with shop.app.app_context():
            assert User.query.get(target['id']).password_hash == orig_hash

        # Boundary 8-char password accepted on both web and API
        web_ok = c.post(
            '/admin/users/add',
            data={
                'csrf_token': csrf_token,
                'username': 'web_ok8',
                'email': 'web_ok8@example.com',
                'password': 'Pass1234',
                'role': 'user',
                'comment_token_concurrency_limit': '5',
                'is_active': 'y',
            },
            follow_redirects=False,
        )
        assert web_ok.status_code == 302
        api_ok = c.post(
            '/api/users',
            json={'username': 'api_ok8', 'email': 'api_ok8@example.com', 'password': 'Pass1234'},
            headers=hdrs,
        )
        assert api_ok.status_code == 201


def test_f5_t2_api_user_boolean_is_active_strict_validation():
    with IsolatedShopApp() as shop:
        admin = seed_user(shop.app, 'bool_adm', 'bool_adm@example.com', 'AdminPass123!', role='admin')
        target = seed_user(shop.app, 'bool_targ', 'bool_targ@example.com', 'StrongPass123!', role='user')

        c = shop.app.test_client()
        assert login_web_user(c, admin['username'], admin['password']).status_code == 302
        csrf_token = get_csrf_token(c, '/account/')
        assert csrf_token
        hdrs = {'X-CSRFToken': csrf_token}

        for bad_bool in ('false', 'true', 0, 1, 'admin', None, []):
            put_resp = c.put(f"/api/users/{target['id']}", json={'is_active': bad_bool}, headers=hdrs)
            assert put_resp.status_code == 400, (
                f'PUT /api/users/<id> with is_active={bad_bool!r} returned {put_resp.status_code}'
            )
            post_resp = c.post(
                '/api/users',
                json={
                    'username': 'badbool_new',
                    'email': 'badbool_new@example.com',
                    'password': 'StrongPassword123!',
                    'is_active': bad_bool,
                },
                headers=hdrs,
            )
            assert post_resp.status_code == 400, (
                f'POST /api/users with is_active={bad_bool!r} returned {post_resp.status_code}'
            )

        from models import User
        with shop.app.app_context():
            assert User.query.get(target['id']).is_active is True
            assert User.query.filter_by(username='badbool_new').first() is None

        # Strict Python bools succeed
        assert c.put(f"/api/users/{target['id']}", json={'is_active': False}, headers=hdrs).status_code == 200
        with shop.app.app_context():
            assert User.query.get(target['id']).is_active is False
        assert c.put(f"/api/users/{target['id']}", json={'is_active': True}, headers=hdrs).status_code == 200
        with shop.app.app_context():
            assert User.query.get(target['id']).is_active is True


def test_f5_t2_malformed_role_values_rejected_web_and_api():
    with IsolatedShopApp() as shop:
        admin = seed_user(shop.app, 'role_adm', 'role_adm@example.com', 'AdminPass123!', role='admin')
        target = seed_user(shop.app, 'role_targ', 'role_targ@example.com', 'StrongPass123!', role='user')

        c = shop.app.test_client()
        assert login_web_user(c, admin['username'], admin['password']).status_code == 302
        csrf_token = get_csrf_token(c, '/admin/users/add')
        assert csrf_token
        hdrs = {'X-CSRFToken': csrf_token}

        from models import User
        for idx, bad_role in enumerate(['superadmin', 123, True, [], '']):
            api_post = c.post(
                '/api/users',
                json={
                    'username': f'badrole_api_{idx}',
                    'email': f'badrole_api_{idx}@example.com',
                    'password': 'StrongPassword123!',
                    'role': bad_role,
                },
                headers=hdrs,
            )
            assert api_post.status_code == 400, f'POST /api/users accepted role={bad_role!r}: {api_post.status_code}'

            api_put = c.put(f"/api/users/{target['id']}", json={'role': bad_role}, headers=hdrs)
            assert api_put.status_code == 400, f'PUT /api/users/<id> accepted role={bad_role!r}: {api_put.status_code}'

            web_add = c.post(
                '/admin/users/add',
                data={
                    'csrf_token': csrf_token,
                    'username': f'badrole_web_{idx}',
                    'email': f'badrole_web_{idx}@example.com',
                    'password': 'StrongPassword123!',
                    'role': str(bad_role) if not isinstance(bad_role, list) else 'superadmin',
                    'comment_token_concurrency_limit': '5',
                    'is_active': 'y',
                },
                follow_redirects=False,
            )
            assert web_add.status_code == 200

            web_edit = c.post(
                f"/admin/users/edit/{target['id']}",
                data={
                    'csrf_token': csrf_token,
                    'username': target['username'],
                    'email': target['email'],
                    'role': str(bad_role) if not isinstance(bad_role, list) else 'superadmin',
                    'comment_token_concurrency_limit': '5',
                    'is_active': 'y',
                },
                follow_redirects=False,
            )
            assert web_edit.status_code == 200

            with shop.app.app_context():
                assert User.query.filter_by(username=f'badrole_api_{idx}').first() is None
                assert User.query.filter_by(username=f'badrole_web_{idx}').first() is None
                assert User.query.get(target['id']).role == 'user'


def test_f5_t2_admin_demotion_or_deactivation_rotates_target_session_immediately():
    with IsolatedShopApp() as shop:
        primary = seed_user(shop.app, 'rot_primary', 'rot_primary@example.com', 'AdminPass123!', role='admin')
        adm_web = seed_user(shop.app, 'rot_web_adm', 'rot_web_adm@example.com', 'AdminPass123!', role='admin')
        adm_api = seed_user(shop.app, 'rot_api_adm', 'rot_api_adm@example.com', 'AdminPass123!', role='admin')
        usr_api = seed_user(shop.app, 'rot_api_usr', 'rot_api_usr@example.com', 'StrongPass123!', role='user')

        prim_c = shop.app.test_client()
        assert login_web_user(prim_c, primary['username'], primary['password']).status_code == 302
        csrf_token = get_csrf_token(prim_c, '/admin/users')
        assert csrf_token
        hdrs = {'X-CSRFToken': csrf_token}

        # 1. Web demotion rotates target's session_version and invalidates web cookie
        c_web = shop.app.test_client()
        assert login_web_user(c_web, adm_web['username'], adm_web['password']).status_code == 302
        assert c_web.get('/admin/', follow_redirects=False).status_code == 200

        from models import User
        with shop.app.app_context():
            ver_web_before = User.query.get(adm_web['id']).session_version

        assert prim_c.post(
            f"/admin/users/edit/{adm_web['id']}",
            data={
                'csrf_token': csrf_token,
                'username': adm_web['username'],
                'email': adm_web['email'],
                'role': 'user',
                'comment_token_concurrency_limit': '5',
                'is_active': 'y',
            },
            follow_redirects=False,
        ).status_code == 302

        with shop.app.app_context():
            assert User.query.get(adm_web['id']).session_version > ver_web_before
        _assert_redirect_to_login(c_web.get('/account/', follow_redirects=False))
        _assert_redirect_to_login(c_web.get('/admin/', follow_redirects=False))

        # 2. API PUT demotion rotates target's session_version and invalidates web cookie
        c_api_adm = shop.app.test_client()
        assert login_web_user(c_api_adm, adm_api['username'], adm_api['password']).status_code == 302
        assert c_api_adm.get('/admin/', follow_redirects=False).status_code == 200

        with shop.app.app_context():
            ver_api_before = User.query.get(adm_api['id']).session_version

        assert prim_c.put(f"/api/users/{adm_api['id']}", json={'role': 'user'}, headers=hdrs).status_code == 200
        with shop.app.app_context():
            assert User.query.get(adm_api['id']).session_version > ver_api_before
        _assert_redirect_to_login(c_api_adm.get('/account/', follow_redirects=False))
        _assert_redirect_to_login(c_api_adm.get('/admin/', follow_redirects=False))

        # 3. API toggle-status deactivation rotates target's session_version and invalidates web cookie
        c_usr = shop.app.test_client()
        assert login_web_user(c_usr, usr_api['username'], usr_api['password']).status_code == 302
        assert c_usr.get('/account/', follow_redirects=False).status_code == 200

        with shop.app.app_context():
            ver_usr_before = User.query.get(usr_api['id']).session_version

        assert prim_c.post(f"/api/users/{usr_api['id']}/toggle-status", headers=hdrs).status_code == 200
        with shop.app.app_context():
            reloaded_u = User.query.get(usr_api['id'])
            assert reloaded_u.is_active is False
            assert reloaded_u.session_version > ver_usr_before
        _assert_redirect_to_login(c_usr.get('/account/', follow_redirects=False))


def test_f5_t2_non_admin_cannot_abuse_admin_infinite_balance_or_free_discount():
    with IsolatedShopApp() as shop:
        user = seed_user(shop.app, 'poor_u', 'poor_u@example.com', 'StrongPass123!', role='user', balance=5.0)
        admin = seed_user(shop.app, 'rich_adm', 'rich_adm@example.com', 'AdminPass123!', role='admin', balance=0.0)
        prod_info = seed_category_and_product(shop.app, price=10.0, stock_items=['a1|p1', 'a2|p2'])

        u_c = shop.app.test_client()
        assert login_web_user(u_c, user['username'], user['password']).status_code == 302
        u_csrf = get_csrf_token(u_c, f"/products/{prod_info['product_id']}")
        assert u_csrf

        # Web purchase attempt with injected fields cannot bypass insufficient balance
        web_buy = u_c.post(
            f"/products/{prod_info['product_id']}/buy",
            data={
                'csrf_token': u_csrf,
                'quantity': '1',
                'admin_infinite_balance': '1',
                'price': '0',
                'total_amount': '0',
            },
            follow_redirects=False,
        )
        assert web_buy.status_code in (302, 400)
        if web_buy.status_code == 302:
            assert '/orders/' not in web_buy.headers.get('Location', '')

        # API purchase attempt with injected price/admin_infinite_balance rejected
        api_buy = u_c.post(
            '/api/orders',
            json={
                'product_id': prod_info['product_id'],
                'quantity': 1,
                'admin_infinite_balance': True,
                'price': 0,
                'total_amount': 0,
                'discount_amount': 10,
            },
            headers={'X-CSRFToken': u_csrf},
        )
        assert api_buy.status_code == 400
        assert (api_buy.get_json(silent=True) or {}).get('success') is False

        from models import Order, User
        with shop.app.app_context():
            assert float(User.query.get(user['id']).balance or 0.0) == 5.0
            assert Order.query.filter_by(user_id=user['id']).count() == 0

        # Authorized admin with balance=0.0 succeeds via admin_infinite_balance
        adm_c = shop.app.test_client()
        assert login_web_user(adm_c, admin['username'], admin['password']).status_code == 302
        adm_csrf = get_csrf_token(adm_c, f"/products/{prod_info['product_id']}")
        adm_buy = adm_c.post(
            f"/products/{prod_info['product_id']}/buy",
            data={'csrf_token': adm_csrf, 'quantity': '1'},
            follow_redirects=False,
        )
        assert adm_buy.status_code == 302
        assert '/orders/' in adm_buy.headers.get('Location', '')
        with shop.app.app_context():
            assert Order.query.filter_by(user_id=admin['id']).count() == 1


def test_f5_t2_web_and_api_register_non_dict_or_duplicate_and_type_confusion():
    with IsolatedShopApp() as shop:
        existing = seed_user(shop.app, 'ExistingUser', 'Existing@Example.COM', 'StrongPass123!', role='user')

        anon = shop.app.test_client()
        for bad_json in ([], 123, 'str', {'username': 123, 'email': 'a@b.com', 'password': 'Password123!'}):
            resp = anon.post('/api/auth/register', json=bad_json)
            assert resp.status_code == 400, f'/api/auth/register with {bad_json!r} returned {resp.status_code}'

        shop.reset_rate_limiters()

        # Case-insensitive duplicate username/email rejected on API and web
        dup_api_u = anon.post(
            '/api/auth/register',
            json={'username': 'existinguser', 'email': 'new@example.com', 'password': 'StrongPassword123!'},
        )
        assert dup_api_u.status_code in (400, 409)
        assert (dup_api_u.get_json(silent=True) or {}).get('success') is False

        dup_api_e = anon.post(
            '/api/auth/register',
            json={'username': 'brandnewuser', 'email': 'existing@example.com', 'password': 'StrongPassword123!'},
        )
        assert dup_api_e.status_code in (400, 409)
        assert (dup_api_e.get_json(silent=True) or {}).get('success') is False

        web_csrf = get_csrf_token(anon, '/auth/register')
        assert web_csrf
        dup_web = anon.post(
            '/auth/register',
            data={
                'csrf_token': web_csrf,
                'username': 'existinguser',
                'email': 'existing@example.com',
                'password': 'StrongPassword123!',
                'confirm_password': 'StrongPassword123!',
            },
            follow_redirects=False,
        )
        assert dup_web.status_code in (200, 302), (
            f'Expected 200 or 302 redirect to login on duplicate web registration, got {dup_web.status_code}'
        )
        if dup_web.status_code == 302:
            _assert_redirect_to_login(dup_web)

        from models import User
        with shop.app.app_context():
            assert User.query.count() == 1
            reloaded = User.query.get(existing['id'])
            assert reloaded.username == 'ExistingUser'
            assert reloaded.email == 'Existing@Example.COM'


def test_f5_t2_admin_user_balance_and_concurrency_boundary_validation():
    with IsolatedShopApp() as shop:
        admin = seed_user(shop.app, 'bnd_adm', 'bnd_adm@example.com', 'AdminPass123!', role='admin')
        target = seed_user(shop.app, 'bnd_targ', 'bnd_targ@example.com', 'StrongPass123!', role='user', balance=100.0)

        c = shop.app.test_client()
        assert login_web_user(c, admin['username'], admin['password']).status_code == 302
        csrf_token = get_csrf_token(c, f"/admin/users/edit/{target['id']}")
        assert csrf_token

        from models import User
        for bad_balance in ('-1', 'nan', 'inf', '10000000001'):
            resp = c.post(
                f"/admin/users/edit/{target['id']}",
                data={
                    'csrf_token': csrf_token,
                    'username': target['username'],
                    'email': target['email'],
                    'role': 'user',
                    'comment_token_concurrency_limit': '5',
                    'balance': bad_balance,
                    'balance_original': '100',
                    'is_active': 'y',
                },
                follow_redirects=False,
            )
            assert resp.status_code == 200, f'Bad balance {bad_balance!r} returned {resp.status_code}'
            with shop.app.app_context():
                assert float(User.query.get(target['id']).balance or 0.0) == 100.0

        for bad_conc in ('0', '201', 'abc'):
            resp = c.post(
                f"/admin/users/edit/{target['id']}",
                data={
                    'csrf_token': csrf_token,
                    'username': target['username'],
                    'email': target['email'],
                    'role': 'user',
                    'comment_token_concurrency_limit': bad_conc,
                    'balance': '100',
                    'balance_original': '100',
                    'is_active': 'y',
                },
                follow_redirects=False,
            )
            assert resp.status_code == 200, f'Bad concurrency {bad_conc!r} returned {resp.status_code}'
            with shop.app.app_context():
                assert User.query.get(target['id']).comment_token_concurrency_limit == 3

        # Valid boundaries accepted
        for conc_val, bal_val, orig_bal in [('1', '0', '100'), ('200', '1000000', '0')]:
            ok_resp = c.post(
                f"/admin/users/edit/{target['id']}",
                data={
                    'csrf_token': csrf_token,
                    'username': target['username'],
                    'email': target['email'],
                    'role': 'user',
                    'comment_token_concurrency_limit': conc_val,
                    'balance': bal_val,
                    'balance_original': orig_bal,
                    'is_active': 'y',
                },
                follow_redirects=False,
            )
            assert ok_resp.status_code == 302
            with shop.app.app_context():
                reloaded = User.query.get(target['id'])
                assert reloaded.comment_token_concurrency_limit == int(conc_val)
                assert float(reloaded.balance or 0.0) == float(bal_val)
