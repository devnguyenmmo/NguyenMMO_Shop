"""Tests for public no-login read-mail API (POST /api/read-mail) and /api-docs/."""
from unittest.mock import patch

import pytest
import requests

from tests.security_e2e_helpers import IsolatedShopApp, login_web_user, seed_user


def _sample_mail_response(email='box1@hotmail.com', code='884120'):
    return {
        'status': True,
        'email': email,
        'code': code,
        'date': '2026-11-30T08:00:00Z',
        'content': '',
        'messages': [
            {
                'uid': 'mail-1',
                'date': '2026-11-30T08:00:00Z',
                'from': 'security@facebookmail.com',
                'subject': f'{code} is your Facebook confirmation code',
                'code': code,
                'message': f'<html><body><p>Code: <b>{code}</b></p></body></html>',
            }
        ],
    }


def test_public_read_mail_works_without_login_and_supports_line_and_fields():
    with IsolatedShopApp(config_overrides={'RATE_LIMIT_ENABLED': True, 'WTF_CSRF_ENABLED': True}) as env:
        with patch('api.read_oauth_mail', return_value=_sample_mail_response('box1@hotmail.com', '884120')) as mock_read:
            # 1. 4-part line without login or token
            r1 = env.client.post(
                '/api/read-mail',
                json={'line': 'box1@hotmail.com|Pass123|rt_tok_1|9e5f94bc-e8a4-4e73-b8be-63364c29d753'},
                environ_base={'REMOTE_ADDR': '198.51.100.1'},
            )
            assert r1.status_code == 200
            body1 = r1.get_json()
            assert body1['success'] is True
            assert body1['status'] is True
            assert body1['email'] == 'box1@hotmail.com'
            assert body1['type'] == 'all'
            assert body1['code'] == '884120'
            assert body1['count'] == 1
            assert body1['empty'] is False
            assert len(body1['messages']) == 1
            assert body1['messages'][0]['code'] == '884120'
            assert r1.headers.get('Cache-Control') == 'no-store'
            assert r1.headers.get('X-RateLimit-Limit') == '100'
            assert r1.headers.get('X-RateLimit-Remaining') == '99'
            mock_read.assert_called_once_with(
                'box1@hotmail.com',
                'rt_tok_1',
                '9e5f94bc-e8a4-4e73-b8be-63364c29d753',
                service_type='all',
            )

        with patch('api.read_oauth_mail', return_value=_sample_mail_response('box2@outlook.com', '551122')) as mock_read:
            # 2. 6-part shop account line (with recovery email and timestamp) + service filter
            r2 = env.client.post(
                '/api/read-mail',
                json={
                    'line': 'box2@outlook.com|Pwd|rt_tok_2|9e5f94bc-e8a4-4e73-b8be-63364c29d753|rec@mail.com|1795930090',
                    'type': 'facebook',
                },
                environ_base={'REMOTE_ADDR': '198.51.100.1'},
            )
            assert r2.status_code == 200
            assert r2.get_json()['type'] == 'facebook'
            assert r2.headers.get('X-RateLimit-Remaining') == '98'
            mock_read.assert_called_once_with(
                'box2@outlook.com',
                'rt_tok_2',
                '9e5f94bc-e8a4-4e73-b8be-63364c29d753',
                service_type='facebook',
            )

        with patch('api.read_oauth_mail', return_value=_sample_mail_response('box3@hotmail.com', '774411')) as mock_read:
            # 3. Structured fields (email + refresh_token + client_id)
            r3 = env.client.post(
                '/api/read-mail',
                json={
                    'email': 'box3@hotmail.com',
                    'refresh_token': 'rt_tok_3',
                    'client_id': '9e5f94bc-e8a4-4e73-b8be-63364c29d753',
                },
                environ_base={'REMOTE_ADDR': '198.51.100.1'},
            )
            assert r3.status_code == 200
            assert r3.get_json()['email'] == 'box3@hotmail.com'
            assert r3.headers.get('X-RateLimit-Remaining') == '97'
            mock_read.assert_called_once_with(
                'box3@hotmail.com',
                'rt_tok_3',
                '9e5f94bc-e8a4-4e73-b8be-63364c29d753',
                service_type='all',
            )


def test_public_read_mail_csrf_exempt_even_with_session_cookie():
    with IsolatedShopApp(config_overrides={'RATE_LIMIT_ENABLED': False, 'WTF_CSRF_ENABLED': True}) as env:
        user = seed_user(env.app, 'mail_cookie_u', 'mailcookie@example.test', 'StrongPass123!')
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
        with patch('api.read_oauth_mail', return_value=_sample_mail_response()):
            # Logged-in session cookie, NO X-CSRFToken header -> still allowed because stateless public endpoint.
            resp = env.client.post(
                '/api/read-mail',
                json={'line': 'box1@hotmail.com|Pass|rt_1|cid_1'},
            )
            assert resp.status_code == 200
            assert resp.get_json()['success'] is True


@pytest.mark.parametrize('payload,expected_error_type', [
    ({'line': 'a@hotmail.com|p|rt1|cid1\nb@hotmail.com|p|rt2|cid2'}, 'limit'),
    ({'lines': ['a@hotmail.com|p|rt1|cid1']}, 'limit'),
    ({'emails': ['a@hotmail.com'], 'refresh_token': 'rt', 'client_id': 'cid'}, 'limit'),
    ({'accounts': ['a@hotmail.com|p|rt1|cid1']}, 'limit'),
    ({'batch': [{'line': 'a@hotmail.com|p|rt1|cid1'}]}, 'limit'),
    ({'line': ['a@hotmail.com|p|rt1|cid1']}, 'limit'),
    ({'email': ['a@hotmail.com'], 'refresh_token': 'rt', 'client_id': 'cid'}, 'limit'),
    ({'email': 'a@hotmail.com,b@hotmail.com', 'refresh_token': 'rt', 'client_id': 'cid'}, 'limit'),
    ({'email': 'a@hotmail.com;b@hotmail.com', 'refresh_token': 'rt', 'client_id': 'cid'}, 'limit'),
    ({'line': 'a@hotmail.com|p|rt1|cid1', 'email': 'b@hotmail.com'}, 'limit'),
    ({'line': 'a@hotmail.com|p|rt1|cid1,b@hotmail.com|p|rt2|cid2'}, 'format'),
    ({'email': 'not-an-email', 'refresh_token': 'rt', 'client_id': 'cid'}, 'format'),
    ({'email': 'a@hotmail.com', 'refresh_token': '', 'client_id': 'cid'}, 'format'),
    ({'line': 'a@hotmail.com|p|rt1|cid1', 'type': ['facebook']}, 'format'),
])
def test_public_read_mail_enforces_single_email_and_validation(payload, expected_error_type):
    with IsolatedShopApp(config_overrides={'RATE_LIMIT_ENABLED': False}) as env:
        with patch('api.read_oauth_mail', side_effect=AssertionError('Must not call upstream on invalid payload')):
            resp = env.client.post('/api/read-mail', json=payload)
            assert resp.status_code == 400
            body = resp.get_json()
            assert body['success'] is False
            assert body['error_type'] == expected_error_type


def test_public_read_mail_upstream_errors_and_auth_failure():
    with IsolatedShopApp(config_overrides={'RATE_LIMIT_ENABLED': False}) as env:
        payload = {'line': 'box1@hotmail.com|Pass|rt_bad|cid_1'}
        with patch('api.read_oauth_mail', return_value={'status': False, 'email': 'box1@hotmail.com', 'content': 'Invalid refresh_token'}):
            r_auth = env.client.post('/api/read-mail', json=payload)
            assert r_auth.status_code == 200
            body = r_auth.get_json()
            assert body['success'] is False
            assert body['error_type'] == 'auth'
            assert 'Invalid refresh_token' in body['message']

        with patch('api.read_oauth_mail', side_effect=requests.Timeout('slow')):
            assert env.client.post('/api/read-mail', json=payload).status_code == 504

        with patch('api.read_oauth_mail', side_effect=requests.RequestException('down')):
            assert env.client.post('/api/read-mail', json=payload).status_code == 502


def test_public_read_mail_rate_limit_100_per_minute_per_ip():
    from utils.rate_limit import limiter

    with IsolatedShopApp(config_overrides={'RATE_LIMIT_ENABLED': True, 'WTF_CSRF_ENABLED': True}) as env:
        admin = seed_user(env.app, 'rl_admin', 'rl_admin@example.test', 'AdminPass123!', role='admin')
        payload = {'line': 'box1@hotmail.com|Pass|rt_1|cid_1'}
        ip_a = '198.51.100.55'
        ip_b = '198.51.100.56'

        with patch('api.read_oauth_mail', return_value=_sample_mail_response()) as mock_read:
            for idx in range(100):
                r = env.client.post('/api/read-mail', json=payload, environ_base={'REMOTE_ADDR': ip_a})
                assert r.status_code == 200, f'Blocked early at request {idx + 1}: {r.get_json()}'
                assert r.headers.get('X-RateLimit-Limit') == '100'
                assert r.headers.get('X-RateLimit-Remaining') == str(99 - idx)

            # 101st request from same IP must be blocked with 429 and NOT hit upstream.
            blocked = env.client.post('/api/read-mail', json=payload, environ_base={'REMOTE_ADDR': ip_a})
            assert blocked.status_code == 429
            assert blocked.headers.get('Retry-After')
            assert blocked.headers.get('X-RateLimit-Limit') == '100'
            assert blocked.headers.get('X-RateLimit-Remaining') == '0'
            b_json = blocked.get_json()
            assert b_json['success'] is False
            assert '100' in b_json['message']
            assert mock_read.call_count == 100

            # Even a logged-in admin on the same exhausted IP is still limited to 100/min.
            admin_client = env.app.test_client()
            assert login_web_user(admin_client, admin['username'], 'AdminPass123!').status_code == 302
            admin_blocked = admin_client.post('/api/read-mail', json=payload, environ_base={'REMOTE_ADDR': ip_a})
            assert admin_blocked.status_code == 429
            assert mock_read.call_count == 100

            # Another IP has its own independent 100/min bucket.
            other_ip = env.client.post('/api/read-mail', json=payload, environ_base={'REMOTE_ADDR': ip_b})
            assert other_ip.status_code == 200
            assert other_ip.headers.get('X-RateLimit-Remaining') == '99'
            assert mock_read.call_count == 101

            # Simulate 61 seconds passing by aging ip_a's buckets in FixedWindowLimiter.
            with limiter._lock:
                for key in (f'public_read_mail:{ip_a}', f'all:{ip_a}'):
                    if key in limiter._buckets:
                        limiter._buckets[key][0] -= 61.0
                        limiter._buckets[key][2] -= 61.0
            after_window = env.client.post('/api/read-mail', json=payload, environ_base={'REMOTE_ADDR': ip_a})
            assert after_window.status_code == 200
            assert after_window.headers.get('X-RateLimit-Remaining') == '99'


def test_public_read_mail_access_log_redacts_secrets_and_docs_visible_publicly():
    from tests.security_e2e_helpers import _load_shop_app_module

    with IsolatedShopApp(config_overrides={'RATE_LIMIT_ENABLED': False, 'ACCESS_LOG_ENABLED': True}) as env:
        app_mod = _load_shop_app_module()
        payload = {'line': 'secret-box@hotmail.com|SuperSecretPwd|M.C501_SECRET_RT|cid_secret_99'}
        with patch('api.read_oauth_mail', return_value=_sample_mail_response('secret-box@hotmail.com', '654321')), \
                patch.object(app_mod, '_access_log') as mock_log:
            r = env.client.post('/api/read-mail', json=payload)
            assert r.status_code == 200
        logged = [call.args[0] for call in mock_log.call_args_list]
        assert any('/api/read-mail -> 200' in line and 'user_id=- auth=public' in line for line in logged)
        for line in logged:
            for secret in ('secret-box@hotmail.com', 'SuperSecretPwd', 'M.C501_SECRET_RT', 'cid_secret_99', '654321'):
                assert secret not in line

        # /api-docs/ publicly shows the read-mail API without login and hides admin endpoints.
        docs_html = env.client.get('/api-docs/').get_data(as_text=True)
        assert '/api/read-mail' in docs_html
        assert 'Đọc thư (Public)' in docs_html
        assert '100 lượt' in docs_html
        assert 'tối đa 1 email' in docs_html
        assert '/api/orders/all' not in docs_html
        assert 'Tạo user mới' not in docs_html
