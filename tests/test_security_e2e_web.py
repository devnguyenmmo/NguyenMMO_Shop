"""Opaque-box E2E tests for Web Security Hardening (Milestone M_E3: F6–F12).

Covers:
- F6:  Auth, OTP Reset, Sessions & Cookies (8 Tier 1 + 8 Tier 2 = 16 tests)
- F7:  CSRF Protection & HTTP Method Safety (8 Tier 1 + 8 Tier 2 = 16 tests)
- F8:  XSS & Open Redirect Prevention (8 Tier 1 + 8 Tier 2 = 16 tests)
- F9:  SQL Injection & Input Validation (8 Tier 1 + 8 Tier 2 = 16 tests)
- F10: File Uploads & Path Traversal (8 Tier 1 + 8 Tier 2 = 16 tests)
- F11: Secrets Exposure & Error Masking (8 Tier 1 + 8 Tier 2 = 16 tests)
- F12: Security Headers & SSRF Prevention (8 Tier 1 + 8 Tier 2 = 16 tests)

Total: 112 E2E tests using ``IsolatedShopApp`` (``WTF_CSRF_ENABLED=True``,
``RATE_LIMIT_ENABLED=True``) and ``LiveWaitressServer`` where noted.
Zero real outbound network requests are made; all temporary uploads,
``appcmt._jobs``, and ``os.environ`` changes are cleaned up on teardown.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import http.client
import io
import os
from pathlib import Path
import re
import socket
import struct
import tempfile
import time
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlencode, urlparse
import zlib

import pytest
import requests

from tests.security_e2e_helpers import (
    IsolatedShopApp,
    LiveWaitressServer,
    _load_shop_app_module,
    create_api_key_for_user,
    extract_csrf_token,
    get_csrf_token,
    login_web_user,
    seed_category_and_product,
    seed_user,
)

# Minimal valid 1x1 transparent PNG (67 bytes)
_TINY_VALID_PNG = base64.b64decode(
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII='
)

# Minimal valid 1x1 baseline JPEG (built without Pillow)
_TINY_VALID_JPEG = (
    b'\xff\xd8'  # SOI
    + b'\xff\xe0\x00\x10JFIF\x00\x01\x01\x01\x00H\x00H\x00\x00'  # APP0
    + b'\xff\xdb\x00C\x00' + (b'\x01' * 64)  # DQT
    + b'\xff\xc0\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x11\x00'  # SOF0 (1x1)
    + b'\xff\xc4\x00\x1f\x00\x00\x01\x05\x01\x01\x01\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b'  # DHT
    + b'\xff\xda\x00\x08\x01\x01\x00\x00?\x00\x7f\x00'  # SOS + minimal data
    + b'\xff\xd9'  # EOI
)

# Minimal valid 1x1 GIF89a (35 bytes)
_TINY_VALID_GIF = (
    b'GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff'
    b'!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;'
)


def _make_jpeg_with_exif(secret_tag: bytes = b'SECRET_EXIF_GPS_TAG') -> bytes:
    """Inject an APP1 Exif segment immediately after JPEG SOI."""
    payload = b'Exif\x00\x00' + secret_tag
    app1 = b'\xff\xe1' + struct.pack('>H', len(payload) + 2) + payload
    return _TINY_VALID_JPEG[:2] + app1 + _TINY_VALID_JPEG[2:]


def _make_pixel_bomb_png(width: int = 50000, height: int = 50000) -> bytes:
    """Craft a valid PNG header claiming huge pixel dimensions (no Pillow needed)."""
    ihdr_data = struct.pack('>IIBBBBB', width, height, 8, 2, 0, 0, 0)
    ihdr_crc = zlib.crc32(b'IHDR' + ihdr_data) & 0xFFFFFFFF
    ihdr_chunk = struct.pack('>I', len(ihdr_data)) + b'IHDR' + ihdr_data + struct.pack('>I', ihdr_crc)
    iend_crc = zlib.crc32(b'IEND') & 0xFFFFFFFF
    iend_chunk = struct.pack('>I', 0) + b'IEND' + struct.pack('>I', iend_crc)
    return b'\x89PNG\r\n\x1a\n' + ihdr_chunk + iend_chunk


def _grant_all_tools_vip(app, user_id: int) -> None:
    from models import UserToolVip
    with app.app_context():
        UserToolVip.grant_or_extend(user_id, '__all__', 30, commit=True)


def _sign_telegram_login(bot_token: str, fields: dict) -> dict:
    payload = {k: str(v) for k, v in fields.items() if k != 'hash'}
    check_str = '\n'.join(f'{k}={v}' for k, v in sorted(payload.items()))
    secret_key = hashlib.sha256(bot_token.encode('utf-8')).digest()
    payload['hash'] = hmac.new(secret_key, check_str.encode('utf-8'), hashlib.sha256).hexdigest()
    return payload


def _extract_cookie_value(set_cookie_headers: list[str], name: str) -> str | None:
    prefix = f'{name}='
    for header in set_cookie_headers:
        if header.startswith(prefix):
            return header[len(prefix):].split(';', 1)[0]
    return None


def _assert_safe_sqli_response(resp) -> None:
    assert resp.status_code < 500, (
        f'Unexpected 5xx ({resp.status_code}) on SQLi/validation input: {resp.get_data(as_text=True)[:300]}'
    )
    body_l = resp.get_data(as_text=True).lower()
    for leak in (
        'sqlite3',
        'psycopg',
        'pg8000',
        'sqlalchemy',
        'operationalerror',
        'programmingerror',
        'syntax error',
        'unrecognized token',
        'traceback',
    ):
        assert leak not in body_l, f'Internal DB/traceback marker {leak!r} leaked in response'


@contextlib.contextmanager
def _isolated_upload_dirs(env):
    """Redirect appcmt.UPLOAD_DIR, UPLOAD_FOLDER, and routes.tools tempfile uploads into env.temp_dir."""
    import appcmt
    import routes.tools as tools_mod

    isolated_uploads = Path(env.temp_dir) / 'uploads'
    isolated_tmp = Path(env.temp_dir) / 'tmp_uploads'
    isolated_uploads.mkdir(parents=True, exist_ok=True)
    isolated_tmp.mkdir(parents=True, exist_ok=True)
    env.app.config['UPLOAD_FOLDER'] = str(isolated_uploads)

    with (
        patch.object(appcmt, 'UPLOAD_DIR', str(isolated_uploads)),
        patch.object(tools_mod.tempfile, 'gettempdir', return_value=str(isolated_tmp)),
    ):
        yield isolated_uploads, isolated_tmp


def _cleanup_comment_console_user(app, user_id: int) -> None:
    import appcmt
    from models import Setting, db

    with appcmt._jobs_lock:
        job = appcmt._jobs.pop(user_id, None)
        if job is not None:
            try:
                job.mark_stop()
            except Exception:
                pass
    try:
        with app.app_context():
            Setting.query.filter(
                Setting.key == f'comment_console_active_run_user_{user_id}'
            ).delete(synchronize_session=False)
            db.session.commit()
    except Exception:
        pass


def _make_mock_http_response(
    *,
    status_code: int = 200,
    body: bytes = b'',
    headers: dict | None = None,
    json_data=None,
):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = dict(headers or {})
    resp.content = body
    resp.text = body.decode('utf-8', errors='replace')
    resp.cookies = {}
    if json_data is not None:
        resp.json.return_value = json_data
    else:
        resp.json.side_effect = ValueError('No JSON body')

    def _iter_content(chunk_size=8192, decode_unicode=False):
        for i in range(0, len(body), chunk_size):
            yield body[i:i + chunk_size]

    resp.iter_content = _iter_content
    return resp


def _http_raw_request(host: str, port: int, method: str, path: str, headers: dict | None = None):
    conn = http.client.HTTPConnection(host, port, timeout=5)
    try:
        conn.request(method, path, headers=headers or {})
        resp = conn.getresponse()
        body = resp.read()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, body
    finally:
        conn.close()


# =============================================================================
# F6 — Auth, OTP Reset, Sessions & Cookies (8 Tier 1 + 8 Tier 2 = 16 tests)
# =============================================================================


def test_f6_t1_otp_reset_bypass_blocked_with_historical_verified_row():
    from models import EmailVerification, User, db

    with IsolatedShopApp() as env:
        victim = seed_user(env.app, 'otp_victim', 'otp_victim@example.test', 'OriginalPass123!')
        with env.app.app_context():
            from app.utils.datetime_utils import utc_now
            from datetime import timedelta
            hist = EmailVerification(
                email=victim['email'],
                otp_code='123456',
                purpose='reset_password',
                is_verified=True,
                expires_at=utc_now() + timedelta(minutes=5),
            )
            db.session.add(hist)
            db.session.commit()

        csrf = get_csrf_token(env.client, '/auth/login')
        assert csrf
        with patch('routes.auth.send_verification_email', return_value=True):
            forgot_resp = env.client.post(
                '/auth/forgot-password',
                data={'email': victim['email'], 'send_otp_only': 'true', 'csrf_token': csrf},
            )
        assert forgot_resp.status_code == 200

        with env.client.session_transaction() as sess:
            assert 'reset_password_data' not in sess
            assert 'reset_otp_pending' in sess

        csrf2 = get_csrf_token(env.client, '/auth/forgot-password')
        reset_resp = env.client.post(
            '/auth/reset-password',
            data={
                'password': 'HackedPassword123!',
                'confirm_password': 'HackedPassword123!',
                'csrf_token': csrf2,
            },
            follow_redirects=False,
        )
        assert reset_resp.status_code == 302
        assert '/auth/forgot-password' in reset_resp.headers.get('Location', '')

        with env.app.app_context():
            u = db.session.get(User, victim['id'])
            assert u.check_password('OriginalPass123!')
            assert not u.check_password('HackedPassword123!')


def test_f6_t1_otp_reset_happy_path_and_single_use_consumption():
    from models import EmailVerification, User, db

    with IsolatedShopApp() as env:
        victim = seed_user(env.app, 'reset_happy', 'reset_happy@example.test', 'OldPass123!')
        captured_otps: list[str] = []

        def _capture_email(to_email, otp_code, purpose='reset_password'):
            captured_otps.append(str(otp_code))
            return True

        csrf = get_csrf_token(env.client, '/auth/forgot-password')
        with patch('routes.auth.send_verification_email', side_effect=_capture_email):
            forgot_resp = env.client.post(
                '/auth/forgot-password',
                data={'email': victim['email'], 'csrf_token': csrf},
                follow_redirects=False,
            )
        assert forgot_resp.status_code == 302
        assert '/auth/verify-reset-password' in forgot_resp.headers.get('Location', '')
        assert len(captured_otps) == 1
        real_otp = captured_otps[0]

        with env.app.app_context():
            row = EmailVerification.query.filter_by(email=victim['email'], purpose='reset_password').first()
            assert row is not None
            assert row.otp_code == '******'
            assert row.otp_hash and row.otp_hash != real_otp

        csrf_v = get_csrf_token(env.client, '/auth/verify-reset-password')
        verify_resp = env.client.post(
            '/auth/verify-reset-password',
            data={'otp_code': real_otp, 'csrf_token': csrf_v},
            follow_redirects=False,
        )
        assert verify_resp.status_code == 302
        assert '/auth/reset-password' in verify_resp.headers.get('Location', '')

        get_reset = env.client.get('/auth/reset-password')
        assert get_reset.status_code == 200
        csrf_r = extract_csrf_token(get_reset.get_data(as_text=True))
        assert csrf_r

        with env.client.session_transaction() as sess:
            saved_reset_data = dict(sess['reset_password_data'])

        reset_resp = env.client.post(
            '/auth/reset-password',
            data={
                'password': 'NewStrongPass123!',
                'confirm_password': 'NewStrongPass123!',
                'csrf_token': csrf_r,
            },
            follow_redirects=False,
        )
        assert reset_resp.status_code == 302
        assert '/auth/login' in reset_resp.headers.get('Location', '')

        with env.app.app_context():
            assert EmailVerification.query.filter_by(email=victim['email'], purpose='reset_password').count() == 0
            u = db.session.get(User, victim['id'])
            assert u.check_password('NewStrongPass123!')

        # Attempt replay using saved session reset_password_data
        with env.client.session_transaction() as sess:
            sess['reset_password_data'] = saved_reset_data
        replay_resp = env.client.post(
            '/auth/reset-password',
            data={
                'password': 'ReplayPass123!',
                'confirm_password': 'ReplayPass123!',
                'csrf_token': get_csrf_token(env.client, '/auth/login'),
            },
            follow_redirects=False,
        )
        assert replay_resp.status_code == 302
        assert '/auth/forgot-password' in replay_resp.headers.get('Location', '')

        with env.app.app_context():
            u = db.session.get(User, victim['id'])
            assert u.check_password('NewStrongPass123!')
            assert not u.check_password('ReplayPass123!')


def test_f6_t1_otp_verification_attempt_lockout_and_csprng_email_helper():
    from models import EmailVerification
    from utils import email_helper

    # Verify CSPRNG OTP generation and absence of hardcoded SMTP password
    helper_src = Path(email_helper.__file__).read_text(encoding='utf-8')
    assert 'secrets.randbelow' in helper_src
    assert 'import random' not in helper_src
    otp_val = email_helper.generate_otp()
    assert isinstance(otp_val, int) and 100000 <= otp_val <= 999999

    with IsolatedShopApp() as env:
        victim = seed_user(env.app, 'otp_lock', 'otp_lock@example.test', 'OldPass123!')
        captured: list[str] = []

        csrf = get_csrf_token(env.client, '/auth/forgot-password')
        with patch('routes.auth.send_verification_email', side_effect=lambda e, o, purpose='reset_password': captured.append(str(o)) or True):
            r = env.client.post(
                '/auth/forgot-password',
                data={'email': victim['email'], 'send_otp_only': 'true', 'csrf_token': csrf},
            )
        assert r.status_code == 200
        real_otp = captured[0]

        for _ in range(5):
            csrf_v = get_csrf_token(env.client, '/auth/verify-reset-password')
            bad = env.client.post(
                '/auth/verify-reset-password',
                data={'otp_code': '000000' if real_otp != '000000' else '111111', 'csrf_token': csrf_v},
                follow_redirects=False,
            )
            assert bad.status_code == 200

        with env.app.app_context():
            row = EmailVerification.query.filter_by(email=victim['email'], purpose='reset_password').first()
            assert row is not None
            assert row.attempts == 5

        csrf_v6 = get_csrf_token(env.client, '/auth/verify-reset-password')
        sixth = env.client.post(
            '/auth/verify-reset-password',
            data={'otp_code': real_otp, 'csrf_token': csrf_v6},
            follow_redirects=False,
        )
        assert sixth.status_code == 200
        with env.client.session_transaction() as sess:
            assert 'reset_password_data' not in sess


def test_f6_t1_password_change_and_reset_invalidate_other_sessions_and_remember_cookie():
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'sess_rot', 'sess_rot@example.test', 'InitialPass123!')

        client_a = env.app.test_client()
        client_b = env.app.test_client()
        assert login_web_user(client_a, user['username'], 'InitialPass123!', environ_base={'REMOTE_ADDR': '198.51.100.10'}).status_code == 302
        login_b = login_web_user(client_b, user['username'], 'InitialPass123!', environ_base={'REMOTE_ADDR': '198.51.100.11'})
        assert login_b.status_code == 302

        remember_val = _extract_cookie_value(login_b.headers.getlist('Set-Cookie'), 'remember_token')
        assert remember_val, 'Expected remember_token cookie on login'

        # Client C holds ONLY the remember_token cookie (simulates closed browser resuming via remember-me)
        client_c = env.app.test_client()
        client_c.set_cookie('remember_token', remember_val, domain='localhost')
        assert client_c.get('/account/', follow_redirects=False).status_code == 200

        # Client A changes password -> rotates session_version
        csrf_a = get_csrf_token(client_a, '/account/change-password')
        chg = client_a.post(
            '/account/change-password',
            data={
                'current_password': 'InitialPass123!',
                'new_password': 'ChangedPass123!',
                'confirm_new_password': 'ChangedPass123!',
                'csrf_token': csrf_a,
            },
            follow_redirects=False,
        )
        assert chg.status_code == 302

        assert client_a.get('/account/', follow_redirects=False).status_code == 200
        b_after = client_b.get('/account/', follow_redirects=False)
        assert b_after.status_code == 302 and '/auth/login' in b_after.headers.get('Location', '')
        c_after = client_c.get('/account/', follow_redirects=False)
        assert c_after.status_code == 302 and '/auth/login' in c_after.headers.get('Location', '')

        # Also verify OTP password reset invalidates an active logged-in session
        client_d = env.app.test_client()
        assert login_web_user(client_d, user['username'], 'ChangedPass123!', environ_base={'REMOTE_ADDR': '198.51.100.12'}).status_code == 302
        assert client_d.get('/account/', follow_redirects=False).status_code == 200

        reset_client = env.app.test_client()
        captured: list[str] = []
        csrf_f = get_csrf_token(reset_client, '/auth/forgot-password')
        with patch('routes.auth.send_verification_email', side_effect=lambda e, o, purpose='reset_password': captured.append(str(o)) or True):
            assert reset_client.post(
                '/auth/forgot-password',
                data={'email': user['email'], 'csrf_token': csrf_f},
                follow_redirects=False,
            ).status_code == 302
        csrf_vr = get_csrf_token(reset_client, '/auth/verify-reset-password')
        assert reset_client.post(
            '/auth/verify-reset-password',
            data={'otp_code': captured[0], 'csrf_token': csrf_vr},
            follow_redirects=False,
        ).status_code == 302
        csrf_rp = get_csrf_token(reset_client, '/auth/reset-password')
        assert reset_client.post(
            '/auth/reset-password',
            data={'password': 'FinalResetPass123!', 'confirm_password': 'FinalResetPass123!', 'csrf_token': csrf_rp},
            follow_redirects=False,
        ).status_code == 302

        d_after = client_d.get('/account/', follow_redirects=False)
        assert d_after.status_code == 302 and '/auth/login' in d_after.headers.get('Location', '')


def test_f6_t1_password_min_length_enforced_across_web_and_api():
    from models import User, db

    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'pw_len_user', 'pw_len_user@example.test', 'ValidPass123!')

        # (a) Web /auth/register rejects 7-char password
        csrf_reg = get_csrf_token(env.client, '/auth/login')
        reg_resp = env.client.post(
            '/auth/register',
            data={
                'username': 'short_web_user',
                'email': 'short_web@example.test',
                'password': 'Short12',
                'confirm_password': 'Short12',
                'csrf_token': csrf_reg,
            },
            follow_redirects=False,
        )
        assert reg_resp.status_code == 302
        with env.app.app_context():
            assert User.query.filter_by(username='short_web_user').first() is None

        # (b) Web /account/change-password rejects 7-char password
        c_authed = env.app.test_client()
        assert login_web_user(c_authed, user['username'], 'ValidPass123!').status_code == 302
        csrf_chg = get_csrf_token(c_authed, '/account/change-password')
        chg_resp = c_authed.post(
            '/account/change-password',
            data={
                'current_password': 'ValidPass123!',
                'new_password': 'Short12',
                'confirm_new_password': 'Short12',
                'csrf_token': csrf_chg,
            },
            follow_redirects=False,
        )
        assert chg_resp.status_code == 200
        with env.app.app_context():
            assert db.session.get(User, user['id']).check_password('ValidPass123!')

        # (c) Web /auth/reset-password rejects 7-char password
        c_rst = env.app.test_client()
        captured: list[str] = []
        csrf_f = get_csrf_token(c_rst, '/auth/forgot-password')
        with patch('routes.auth.send_verification_email', side_effect=lambda e, o, purpose='reset_password': captured.append(str(o)) or True):
            assert c_rst.post(
                '/auth/forgot-password',
                data={'email': user['email'], 'csrf_token': csrf_f},
                follow_redirects=False,
            ).status_code == 302
        csrf_v = get_csrf_token(c_rst, '/auth/verify-reset-password')
        assert c_rst.post(
            '/auth/verify-reset-password',
            data={'otp_code': captured[0], 'csrf_token': csrf_v},
            follow_redirects=False,
        ).status_code == 302
        csrf_r = get_csrf_token(c_rst, '/auth/reset-password')
        rst_resp = c_rst.post(
            '/auth/reset-password',
            data={'password': 'Short12', 'confirm_password': 'Short12', 'csrf_token': csrf_r},
            follow_redirects=False,
        )
        assert rst_resp.status_code == 200
        with env.app.app_context():
            assert db.session.get(User, user['id']).check_password('ValidPass123!')

        # (d) API /api/auth/register must also enforce >=8 char password (pending M3)
        api_reg = env.client.post(
            '/api/auth/register',
            json={'username': 'short_api_user', 'email': 'short_api@example.test', 'password': 'Short12'},
            environ_base={'REMOTE_ADDR': '198.51.100.31'},
        )
        assert api_reg.status_code == 400, (
            f'/api/auth/register accepted <8-char password with status {api_reg.status_code}'
        )
        with env.app.app_context():
            assert User.query.filter_by(username='short_api_user').first() is None


def test_f6_t1_telegram_login_hmac_valid_vs_replay_and_stale_auth_date():
    bot_token = '123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi'
    with IsolatedShopApp(
        env_overrides={
            'TELEGRAM_BOT_TOKEN': bot_token,
            'TELEGRAM_ALLOW_IN_TESTS': '1',
        }
    ) as env:
        now = int(time.time())
        fresh_params = _sign_telegram_login(
            bot_token,
            {'id': 700001, 'auth_date': now, 'username': 'tg_fresh_u', 'first_name': 'Fresh'},
        )
        login_url = f'/telegram/login?{urlencode(fresh_params)}'

        c1 = env.app.test_client()
        r1 = c1.get(login_url, follow_redirects=False)
        assert r1.status_code == 302
        assert '/auth/login' not in r1.headers.get('Location', '')
        assert c1.get('/account/', follow_redirects=False).status_code == 200

        # Replay exact same signed URL on fresh client -> MUST be rejected (single-use nonce)
        c2 = env.app.test_client()
        r2 = c2.get(login_url, follow_redirects=False)
        assert r2.status_code == 302
        assert '/auth/login' in r2.headers.get('Location', ''), (
            f'Telegram login replay succeeded instead of redirecting to /auth/login: {r2.headers.get("Location")}'
        )
        acct2 = c2.get('/account/', follow_redirects=False)
        assert acct2.status_code == 302 and '/auth/login' in acct2.headers.get('Location', '')

        # Stale auth_date (600s old > 300s max_age) -> MUST be rejected
        stale_params = _sign_telegram_login(
            bot_token,
            {'id': 700002, 'auth_date': now - 600, 'username': 'tg_stale_u', 'first_name': 'Stale'},
        )
        c3 = env.app.test_client()
        r3 = c3.get(f'/telegram/login?{urlencode(stale_params)}', follow_redirects=False)
        assert r3.status_code == 302
        assert '/auth/login' in r3.headers.get('Location', ''), (
            f'Stale Telegram auth_date (600s) was accepted instead of rejected: {r3.headers.get("Location")}'
        )
        acct3 = c3.get('/account/', follow_redirects=False)
        assert acct3.status_code == 302 and '/auth/login' in acct3.headers.get('Location', '')


def test_f6_t1_session_and_remember_cookie_security_flags_under_https():
    from datetime import timedelta

    with IsolatedShopApp(env_overrides={'PREFERRED_URL_SCHEME': 'https'}) as env:
        assert env.app.config['PERMANENT_SESSION_LIFETIME'] == timedelta(hours=24)
        assert env.app.config['REMEMBER_COOKIE_DURATION'] == timedelta(days=14)
        assert env.app.config.get('SESSION_COOKIE_SECURE') is True
        assert env.app.config.get('REMEMBER_COOKIE_SECURE') is True

        user = seed_user(env.app, 'cookie_user', 'cookie_user@example.test', 'StrongPass123!')
        resp = login_web_user(env.client, user['username'], 'StrongPass123!')
        assert resp.status_code == 302

        set_cookies = resp.headers.getlist('Set-Cookie')
        sess_hdr = next((h for h in set_cookies if h.startswith('session=')), None)
        rem_hdr = next((h for h in set_cookies if h.startswith('remember_token=')), None)
        assert sess_hdr is not None and rem_hdr is not None

        for hdr in (sess_hdr, rem_hdr):
            low = hdr.lower()
            assert 'httponly' in low
            assert 'samesite=lax' in low
            assert 'secure' in low


def test_f6_t1_secret_key_fail_closed_outside_sqlite_dev():
    shop_mod = _load_shop_app_module()
    saved_env = os.environ.copy()
    tmpdir = tempfile.TemporaryDirectory(prefix='nguyenmmo_sec_fail_')
    try:
        # (a) Non-SQLite DATABASE_URL without SECRET_KEY must raise RuntimeError
        os.environ.clear()
        os.environ.update(saved_env)
        os.environ['DATABASE_URL'] = 'postgresql://user:pass@localhost:5432/shop'
        os.environ['SECRET_KEY'] = ''
        os.environ['FLASK_DEBUG'] = ''
        os.environ['ALLOW_EPHEMERAL_SECRET'] = ''
        os.environ['FLASK_ENV'] = ''
        os.environ['ENV'] = ''
        os.environ['RUN_BACKGROUND_JOBS'] = '0'
        os.environ['TELEGRAM_BOT_TOKEN'] = ''
        with pytest.raises(RuntimeError, match='SECRET_KEY'):
            shop_mod.create_app()

        # (b) Production env without SECRET_KEY (even with sqlite) must raise RuntimeError
        os.environ['DATABASE_URL'] = f'sqlite:///{Path(tmpdir.name).as_posix()}/p.db'
        os.environ['FLASK_ENV'] = 'production'
        os.environ['SECRET_KEY'] = ''
        with pytest.raises(RuntimeError, match='SECRET_KEY'):
            shop_mod.create_app()
    finally:
        os.environ.clear()
        os.environ.update(saved_env)
        tmpdir.cleanup()


def test_f6_t2_expired_otp_and_expired_reset_token_window_rejected():
    from datetime import timedelta
    from models import EmailVerification, User, db

    with IsolatedShopApp() as env:
        from app.utils.datetime_utils import utc_now
        user = seed_user(env.app, 'exp_otp_u', 'exp_otp_u@example.test', 'OldPass123!')

        # (a) Expired OTP
        with env.app.app_context():
            ev = EmailVerification(
                email=user['email'],
                otp_code='******',
                purpose='reset_password',
                is_verified=False,
                expires_at=utc_now() - timedelta(seconds=1),
            )
            ev.set_otp('654321')
            db.session.add(ev)
            db.session.commit()

        with env.client.session_transaction() as sess:
            sess['reset_otp_pending'] = {'email': user['email'], 'initiated_at': time.time()}
        csrf_v = get_csrf_token(env.client, '/auth/verify-reset-password')
        v_resp = env.client.post(
            '/auth/verify-reset-password',
            data={'otp_code': '654321', 'csrf_token': csrf_v},
            follow_redirects=False,
        )
        assert v_resp.status_code == 200
        with env.client.session_transaction() as sess:
            assert 'reset_password_data' not in sess

        # (b) Valid OTP verification -> then expire reset_password_data window
        c2 = env.app.test_client()
        captured: list[str] = []
        csrf_f = get_csrf_token(c2, '/auth/forgot-password')
        with patch('routes.auth.send_verification_email', side_effect=lambda e, o, purpose='reset_password': captured.append(str(o)) or True):
            assert c2.post(
                '/auth/forgot-password',
                data={'email': user['email'], 'csrf_token': csrf_f},
                follow_redirects=False,
            ).status_code == 302
        csrf_v2 = get_csrf_token(c2, '/auth/verify-reset-password')
        assert c2.post(
            '/auth/verify-reset-password',
            data={'otp_code': captured[0], 'csrf_token': csrf_v2},
            follow_redirects=False,
        ).status_code == 302

        with c2.session_transaction() as sess:
            sess['reset_password_data'] = {**sess['reset_password_data'], 'expires_at': time.time() - 1}

        get_r = c2.get('/auth/reset-password', follow_redirects=False)
        assert get_r.status_code == 302
        assert '/auth/forgot-password' in get_r.headers.get('Location', '')
        post_r = c2.post(
            '/auth/reset-password',
            data={'password': 'NewPass123!', 'confirm_password': 'NewPass123!', 'csrf_token': get_csrf_token(c2, '/auth/login')},
            follow_redirects=False,
        )
        assert post_r.status_code == 302
        assert '/auth/forgot-password' in post_r.headers.get('Location', '')
        with env.app.app_context():
            assert db.session.get(User, user['id']).check_password('OldPass123!')


def test_f6_t2_reset_token_mismatch_and_cross_email_tampering_rejected():
    from models import User, db

    with IsolatedShopApp() as env:
        user_a = seed_user(env.app, 'tamper_a', 'tamper_a@example.test', 'PassA1234!')
        user_b = seed_user(env.app, 'tamper_b', 'tamper_b@example.test', 'PassB1234!')

        captured: list[str] = []
        csrf_f = get_csrf_token(env.client, '/auth/forgot-password')
        with patch('routes.auth.send_verification_email', side_effect=lambda e, o, purpose='reset_password': captured.append(str(o)) or True):
            assert env.client.post(
                '/auth/forgot-password',
                data={'email': user_a['email'], 'csrf_token': csrf_f},
                follow_redirects=False,
            ).status_code == 302
        csrf_v = get_csrf_token(env.client, '/auth/verify-reset-password')
        assert env.client.post(
            '/auth/verify-reset-password',
            data={'otp_code': captured[0], 'csrf_token': csrf_v},
            follow_redirects=False,
        ).status_code == 302

        csrf_r = get_csrf_token(env.client, '/auth/reset-password')
        with env.client.session_transaction() as sess:
            original_data = dict(sess['reset_password_data'])
            # Cross-email tampering
            sess['reset_password_data'] = {**original_data, 'email': user_b['email']}

        r_cross = env.client.post(
            '/auth/reset-password',
            data={'password': 'Hacked1234!', 'confirm_password': 'Hacked1234!', 'csrf_token': csrf_r},
            follow_redirects=False,
        )
        assert r_cross.status_code == 302
        assert '/auth/forgot-password' in r_cross.headers.get('Location', '')

        # Forged reset_token tampering
        with env.client.session_transaction() as sess:
            sess['reset_password_data'] = {**original_data, 'reset_token': 'forged-token-value'}
        r_forge = env.client.post(
            '/auth/reset-password',
            data={'password': 'Hacked1234!', 'confirm_password': 'Hacked1234!', 'csrf_token': csrf_r},
            follow_redirects=False,
        )
        assert r_forge.status_code == 302
        assert '/auth/forgot-password' in r_forge.headers.get('Location', '')

        with env.app.app_context():
            assert db.session.get(User, user_a['id']).check_password('PassA1234!')
            assert db.session.get(User, user_b['id']).check_password('PassB1234!')


def test_f6_t2_forgot_password_enumeration_parity_and_smtp_timeout():
    from utils import email_helper

    with IsolatedShopApp() as env:
        existing = seed_user(env.app, 'enum_user', 'enum_user@example.test', 'StrongPass123!')

        c_exists = env.app.test_client()
        c_missing = env.app.test_client()
        csrf_e = get_csrf_token(c_exists, '/auth/forgot-password', environ_base={'REMOTE_ADDR': '198.51.100.41'})
        csrf_m = get_csrf_token(c_missing, '/auth/forgot-password', environ_base={'REMOTE_ADDR': '198.51.100.42'})

        with patch('routes.auth.send_verification_email', return_value=True):
            r_exists = c_exists.post(
                '/auth/forgot-password',
                data={'email': existing['email'], 'send_otp_only': 'true', 'csrf_token': csrf_e},
                environ_base={'REMOTE_ADDR': '198.51.100.41'},
            )
            r_missing = c_missing.post(
                '/auth/forgot-password',
                data={'email': 'nonexistent@example.test', 'send_otp_only': 'true', 'csrf_token': csrf_m},
                environ_base={'REMOTE_ADDR': '198.51.100.42'},
            )

        assert r_exists.status_code == r_missing.status_code == 200
        assert r_exists.get_json() == r_missing.get_json()
        assert bool(r_exists.headers.getlist('Set-Cookie')) == bool(r_missing.headers.getlist('Set-Cookie'))

    # Verify SMTP timeout=10 when SMTP credentials are configured
    saved = os.environ.copy()
    try:
        os.environ['SMTP_USER'] = 'sender@example.test'
        os.environ['SMTP_PASS'] = 'app-pass'
        os.environ['SMTP_HOST'] = 'smtp.example.test'
        os.environ['SMTP_PORT'] = '587'
        fake_smtp = MagicMock()
        fake_smtp.__enter__.return_value = fake_smtp
        with patch('utils.email_helper.smtplib.SMTP', return_value=fake_smtp) as smtp_cls:
            ok = email_helper.send_verification_email('recv@example.test', '123456', purpose='reset_password')
        assert ok is True
        assert smtp_cls.call_args.kwargs.get('timeout') == 10
    finally:
        os.environ.clear()
        os.environ.update(saved)


def test_f6_t2_logout_and_admin_actions_rotate_session_and_block_unversioned_cookie():
    with IsolatedShopApp() as env:
        admin = seed_user(env.app, 'rot_admin', 'rot_admin@example.test', 'AdminPass123!', role='admin')
        victim = seed_user(env.app, 'rot_victim', 'rot_victim@example.test', 'VictimPass123!')

        c_victim = env.app.test_client()
        login_v = login_web_user(c_victim, victim['username'], 'VictimPass123!')
        assert login_v.status_code == 302
        old_sess = _extract_cookie_value(login_v.headers.getlist('Set-Cookie'), 'session')
        assert old_sess

        # (a) POST /auth/logout rotates session_version so copied pre-logout cookie fails
        csrf_v = get_csrf_token(c_victim, '/account/')
        assert c_victim.post('/auth/logout', data={'csrf_token': csrf_v}, follow_redirects=False).status_code == 302

        c_replay = env.app.test_client()
        c_replay.set_cookie('session', old_sess, domain='localhost')
        assert c_replay.get('/account/', follow_redirects=False).status_code == 302

        # (b) Re-login victim, then admin disables & re-enables -> victim's pre-toggle cookie rejected
        c_victim2 = env.app.test_client()
        assert login_web_user(c_victim2, victim['username'], 'VictimPass123!').status_code == 302
        assert c_victim2.get('/account/', follow_redirects=False).status_code == 200

        c_admin = env.app.test_client()
        assert login_web_user(c_admin, admin['username'], 'AdminPass123!').status_code == 302
        csrf_a = get_csrf_token(c_admin, '/admin/users')
        assert c_admin.post(
            f"/admin/users/toggle-status/{victim['id']}",
            data={'csrf_token': csrf_a},
            follow_redirects=False,
        ).status_code == 302
        assert c_admin.post(
            f"/admin/users/toggle-status/{victim['id']}",
            data={'csrf_token': csrf_a},
            follow_redirects=False,
        ).status_code == 302

        assert c_victim2.get('/account/', follow_redirects=False).status_code == 302

        # (c) Unversioned _user_id cookie rejected when TESTING=False (and when session_version > 1 even if TESTING=True)
        c_legacy = env.app.test_client()
        with c_legacy.session_transaction() as sess:
            sess['_user_id'] = str(victim['id'])
        assert c_legacy.get('/account/', follow_redirects=False).status_code == 302

        env.app.config['TESTING'] = False
        try:
            c_legacy_admin = env.app.test_client()
            with c_legacy_admin.session_transaction() as sess:
                sess['_user_id'] = str(admin['id'])
            assert c_legacy_admin.get('/account/', follow_redirects=False).status_code == 302
        finally:
            env.app.config['TESTING'] = True


def test_f6_t2_telegram_login_tampered_hash_future_auth_date_and_banned_user():
    from models import db
    from telegram_bot.models import TelegramLink

    bot_token = '123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi'
    with IsolatedShopApp(
        env_overrides={
            'TELEGRAM_BOT_TOKEN': bot_token,
            'TELEGRAM_ALLOW_IN_TESTS': '1',
        }
    ) as env:
        banned = seed_user(env.app, 'tg_banned', 'tg_banned@example.test', 'StrongPass123!', is_active=False)
        with env.app.app_context():
            db.session.add(TelegramLink(user_id=banned['id'], telegram_id=888001, chat_id=888001, tg_username='tg_ban'))
            db.session.commit()

        now = int(time.time())

        # (a) Tampered hash
        bad_hash = _sign_telegram_login(bot_token, {'id': 888002, 'auth_date': now, 'username': 'x'})
        bad_hash['hash'] = ('0' if bad_hash['hash'][0] != '0' else '1') + bad_hash['hash'][1:]
        r_tamper = env.client.get(f'/telegram/login?{urlencode(bad_hash)}', follow_redirects=False)
        assert r_tamper.status_code == 302 and '/auth/login' in r_tamper.headers.get('Location', '')

        # (b) Future auth_date (+600s)
        future = _sign_telegram_login(bot_token, {'id': 888003, 'auth_date': now + 600, 'username': 'fut'})
        r_future = env.client.get(f'/telegram/login?{urlencode(future)}', follow_redirects=False)
        assert r_future.status_code == 302 and '/auth/login' in r_future.headers.get('Location', '')

        # (c) Banned user linked to Telegram ID
        ban_params = _sign_telegram_login(bot_token, {'id': 888001, 'auth_date': now, 'username': 'tg_ban'})
        r_ban = env.client.get(f'/telegram/login?{urlencode(ban_params)}', follow_redirects=False)
        assert r_ban.status_code == 302 and '/auth/login' in r_ban.headers.get('Location', '')
        assert env.client.get('/account/', follow_redirects=False).status_code == 302


def test_f6_t2_telegram_bot_distributed_password_guessing_throttled_by_target_username():
    from telegram_bot.models import TelegramLink
    import telegram_bot.services as tg_services

    with IsolatedShopApp() as env:
        victim = seed_user(env.app, 'tg_guess_victim', 'tg_guess@example.test', 'VeryStrongPass123!')

        with env.app.app_context():
            for i in range(6):
                ok_try, _msg_try = tg_services.login_web_account(
                    {'id': 910000 + i, 'username': f'atk_{i}'},
                    victim['username'],
                    'WrongPassword!',
                )
                assert ok_try is False

            # Even with the CORRECT password from a fresh tg_id, target username must be throttled
            ok_correct, _msg_correct = tg_services.login_web_account(
                {'id': 999999, 'username': 'atk_final'},
                victim['username'],
                'VeryStrongPass123!',
            )
            assert ok_correct is False, (
                'Distributed Telegram bot /login guessing across distinct tg_ids was NOT throttled by target username'
            )
            assert TelegramLink.query.filter_by(user_id=victim['id']).first() is None


def test_f6_t2_password_upper_bound_128_and_missing_confirm_rejected():
    from models import User, db

    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'pw_max_u', 'pw_max_u@example.test', 'ValidPass123!')
        too_long = 'A' * 129

        # Register >128 chars and mismatched confirm
        csrf_reg = get_csrf_token(env.client, '/auth/login')
        r1 = env.client.post(
            '/auth/register',
            data={
                'username': 'overlong_pw_u',
                'email': 'overlong@example.test',
                'password': too_long,
                'confirm_password': too_long,
                'csrf_token': csrf_reg,
            },
            follow_redirects=False,
        )
        assert r1.status_code == 302
        r2 = env.client.post(
            '/auth/register',
            data={
                'username': 'mismatch_pw_u',
                'email': 'mismatch@example.test',
                'password': 'ValidPass123!',
                'confirm_password': 'OtherPass123!',
                'csrf_token': csrf_reg,
            },
            follow_redirects=False,
        )
        assert r2.status_code == 302
        with env.app.app_context():
            assert User.query.filter_by(username='overlong_pw_u').first() is None
            assert User.query.filter_by(username='mismatch_pw_u').first() is None

        # Change password >128 chars
        c_authed = env.app.test_client()
        assert login_web_user(c_authed, user['username'], 'ValidPass123!').status_code == 302
        csrf_chg = get_csrf_token(c_authed, '/account/change-password')
        r3 = c_authed.post(
            '/account/change-password',
            data={
                'current_password': 'ValidPass123!',
                'new_password': too_long,
                'confirm_new_password': too_long,
                'csrf_token': csrf_chg,
            },
            follow_redirects=False,
        )
        assert r3.status_code == 200
        with env.app.app_context():
            assert db.session.get(User, user['id']).check_password('ValidPass123!')


def test_f6_t2_http_scheme_does_not_force_secure_while_prod_env_does():
    with IsolatedShopApp(env_overrides={'PREFERRED_URL_SCHEME': 'http'}) as env:
        assert not env.app.config.get('SESSION_COOKIE_SECURE')
        assert not env.app.config.get('REMEMBER_COOKIE_SECURE')

    shop_mod = _load_shop_app_module()
    saved_env = os.environ.copy()
    tmpdir = tempfile.TemporaryDirectory(prefix='nguyenmmo_prod_cookie_')
    try:
        os.environ.clear()
        os.environ.update(saved_env)
        os.environ['DATABASE_URL'] = f'sqlite:///{Path(tmpdir.name).as_posix()}/prod.db'
        os.environ['SECRET_KEY'] = 'prod-test-secret-key-0123456789abcdef'
        os.environ['FLASK_ENV'] = 'production'
        os.environ.pop('PREFERRED_URL_SCHEME', None)
        os.environ['RUN_BACKGROUND_JOBS'] = '0'
        os.environ['TELEGRAM_BOT_TOKEN'] = ''
        os.environ['FAILOVER_ENABLED'] = '0'
        prod_app = shop_mod.create_app()
        assert prod_app.config.get('SESSION_COOKIE_SECURE') is True
        assert prod_app.config.get('REMEMBER_COOKIE_SECURE') is True
    finally:
        os.environ.clear()
        os.environ.update(saved_env)
        tmpdir.cleanup()


# =============================================================================
# F7 — CSRF Protection & HTTP Method Safety (8 Tier 1 + 8 Tier 2 = 16 tests)
# =============================================================================


def test_f7_t1_web_forms_reject_missing_and_invalid_csrf_and_accept_valid():
    from models import ApiKey

    with IsolatedShopApp() as env:
        admin = seed_user(env.app, 'csrf_admin', 'csrf_admin@example.test', 'AdminPass123!', role='admin')
        assert login_web_user(env.client, admin['username'], 'AdminPass123!').status_code == 302

        for endpoint, payload in (
            ('/account/change-password', {'current_password': 'AdminPass123!', 'new_password': 'NewPass123!', 'confirm_new_password': 'NewPass123!'}),
            ('/account/api-keys/create', {}),
            ('/admin/users/add', {'username': 'csrf_u', 'email': 'csrf_u@example.test', 'password': 'StrongPass123!', 'role': 'user'}),
            ('/admin/discounts/create', {'code': 'CSRF10', 'discount_type': 'percentage', 'discount_value': '10'}),
        ):
            r_missing = env.client.post(endpoint, data=payload, follow_redirects=False)
            assert r_missing.status_code == 400, f'Expected 400 missing CSRF on {endpoint}, got {r_missing.status_code}'
            r_forged = env.client.post(endpoint, data={**payload, 'csrf_token': 'forged-csrf-token'}, follow_redirects=False)
            assert r_forged.status_code == 400, f'Expected 400 forged CSRF on {endpoint}, got {r_forged.status_code}'

        valid_csrf = get_csrf_token(env.client, '/account/')
        assert valid_csrf
        ok_create = env.client.post('/account/api-keys/create', data={'csrf_token': valid_csrf}, follow_redirects=False)
        assert ok_create.status_code == 302
        with env.app.app_context():
            assert ApiKey.query.filter_by(user_id=admin['id'], is_active=True).count() == 1


def test_f7_t1_cookie_authenticated_api_mutations_require_csrf_on_post_put_delete():
    with IsolatedShopApp() as env:
        admin = seed_user(env.app, 'api_csrf_adm', 'api_csrf_adm@example.test', 'AdminPass123!', role='admin', balance=500.0)
        victim = seed_user(env.app, 'api_csrf_usr', 'api_csrf_usr@example.test', 'UserPass123!')
        prod = seed_category_and_product(env.app, price=10.0)

        assert login_web_user(env.client, admin['username'], 'AdminPass123!').status_code == 302

        for method, path, body in (
            ('POST', '/api/orders', {'product_id': prod['product_id'], 'quantity': 1}),
            ('POST', '/api/users', {'username': 'newu', 'email': 'newu@example.test', 'password': 'StrongPass123!'}),
            ('PUT', f"/api/users/{victim['id']}", {'balance': 100.0}),
            ('DELETE', f"/api/users/{victim['id']}", None),
        ):
            resp = env.client.open(path, method=method, json=body)
            assert resp.status_code == 400, f'{method} {path} without CSRF returned {resp.status_code}'
            assert (resp.get_json() or {}).get('success') is False

        csrf = get_csrf_token(env.client, '/account/')
        ok_order = env.client.post(
            '/api/orders',
            json={'product_id': prod['product_id'], 'quantity': 1},
            headers={'X-CSRFToken': csrf},
        )
        assert ok_order.status_code == 201
        ok_put = env.client.put(
            f"/api/users/{victim['id']}",
            json={'balance': 25.0},
            headers={'X-CSRFToken': csrf},
        )
        assert ok_put.status_code == 200


def test_f7_t1_cookie_authenticated_tools_and_comment_console_require_csrf():
    with IsolatedShopApp() as env:
        admin = seed_user(env.app, 'tool_csrf_adm', 'tool_csrf_adm@example.test', 'AdminPass123!', role='admin')
        assert login_web_user(env.client, admin['username'], 'AdminPass123!').status_code == 302

        for method, path, kwargs in (
            ('POST', '/tools/admin/toggle-tool', {'data': {'tool_key': 'check_cmt', 'enabled': '0'}}),
            ('POST', '/tools/chat-ai', {'json': {'message': 'hello'}}),
            ('POST', '/tools/fb-change-avatar', {'json': {'access_token': 'x', 'image_path': 'y'}}),
            ('POST', '/tools/api/check-cmt/admin/settings/price', {'json': {'price': 50}}),
            ('DELETE', '/tools/api/check-cmt/admin/history/delete/nonexistent', {}),
            ('POST', '/save_config', {'json': {'fixed_text': 'hi'}}),
            ('POST', '/clear_links', {'json': {}}),
        ):
            r = env.client.open(path, method=method, **kwargs)
            assert r.status_code == 400, f'{method} {path} without CSRF returned {r.status_code}'

        csrf = get_csrf_token(env.client, '/account/')
        assert env.client.post(
            '/tools/admin/toggle-tool',
            data={'tool_key': 'check_cmt', 'enabled': '0', 'csrf_token': csrf},
            follow_redirects=False,
        ).status_code == 302
        assert env.client.post(
            '/tools/api/check-cmt/admin/settings/price',
            json={'price': 50},
            headers={'X-CSRFToken': csrf},
        ).status_code == 200
        assert env.client.post('/clear_links', json={}, headers={'X-CSRFToken': csrf}).status_code == 200


def test_f7_t1_bearer_token_without_cookie_bypasses_csrf_on_api_and_tools():
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'bearer_u', 'bearer_u@example.test', 'StrongPass123!', balance=200.0)
        prod = seed_category_and_product(env.app, price=10.0)
        raw_key = create_api_key_for_user(env.app, user['id'], name='bearer-test')

        anon = env.app.test_client()
        me_resp = anon.get('/api/auth/me', headers={'Authorization': f'Bearer {raw_key}'})
        assert me_resp.status_code == 200, f'GET /api/auth/me with Bearer failed: {me_resp.status_code}'
        assert (me_resp.get_json() or {}).get('data', {}).get('id') == user['id']

        order_resp = anon.post(
            '/api/orders',
            json={'product_id': prod['product_id'], 'quantity': 1},
            headers={'Authorization': f'Bearer {raw_key}'},
        )
        assert order_resp.status_code == 201, f'POST /api/orders with Bearer failed: {order_resp.status_code}'
        assert (order_resp.get_json() or {}).get('success') is True


def test_f7_t1_bearer_with_session_cookie_suppresses_cookie_and_invalid_bearer_returns_401():
    with IsolatedShopApp() as env:
        user_a = seed_user(env.app, 'bearer_a', 'bearer_a@example.test', 'StrongPass123!', role='user', balance=100.0)
        admin_b = seed_user(env.app, 'cookie_admin_b', 'cookie_admin_b@example.test', 'AdminPass123!', role='admin')
        key_a = create_api_key_for_user(env.app, user_a['id'], name='key-a')
        prod = seed_category_and_product(env.app, price=10.0)

        assert login_web_user(env.client, admin_b['username'], 'AdminPass123!').status_code == 302

        # (a) Invalid Bearer with valid admin cookie MUST fail 401 (never fall back to cookie)
        r_bad = env.client.post(
            '/api/orders',
            json={'product_id': prod['product_id'], 'quantity': 1},
            headers={'Authorization': 'Bearer sk_live_invalid_token_0000000000'},
        )
        assert r_bad.status_code == 401

        # (b) Valid Bearer for user_a with admin_b cookie MUST resolve to user_a
        r_me = env.client.get('/api/auth/me', headers={'Authorization': f'Bearer {key_a}'})
        assert r_me.status_code == 200
        assert (r_me.get_json() or {}).get('data', {}).get('id') == user_a['id']

        # (c) Non-admin Bearer for user_a with admin_b cookie MUST get 403 on admin route
        r_adm = env.client.post(
            '/api/users',
            json={'username': 'escalated', 'email': 'esc@example.test', 'password': 'StrongPass123!'},
            headers={'Authorization': f'Bearer {key_a}'},
        )
        assert r_adm.status_code == 403


def test_f7_t1_logout_and_lang_are_post_only_and_csrf_protected():
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'logout_u', 'logout_u@example.test', 'StrongPass123!')
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302

        # GET /auth/logout -> 405 and user remains logged in
        assert env.client.get('/auth/logout', follow_redirects=False).status_code == 405
        assert env.client.get('/account/', follow_redirects=False).status_code == 200

        # POST /auth/logout without CSRF -> 400 and user remains logged in
        assert env.client.post('/auth/logout', follow_redirects=False).status_code == 400
        assert env.client.get('/account/', follow_redirects=False).status_code == 200

        # GET /lang/en -> 405; POST /lang/en without CSRF -> 400; POST /lang/en with CSRF -> 302
        assert env.client.get('/lang/en', follow_redirects=False).status_code == 405
        assert env.client.post('/lang/en', follow_redirects=False).status_code == 400
        csrf = get_csrf_token(env.client, '/account/')
        lang_ok = env.client.post('/lang/en', data={'csrf_token': csrf}, follow_redirects=False)
        assert lang_ok.status_code == 302
        lang_cookie = next((h for h in lang_ok.headers.getlist('Set-Cookie') if h.startswith('lang=en')), None)
        assert lang_cookie is not None
        assert 'httponly' in lang_cookie.lower()
        assert 'samesite=lax' in lang_cookie.lower()

        # POST /auth/logout with CSRF -> 302 and session invalidated
        logout_ok = env.client.post('/auth/logout', data={'csrf_token': csrf}, follow_redirects=False)
        assert logout_ok.status_code == 302
        acct_after = env.client.get('/account/', follow_redirects=False)
        assert acct_after.status_code == 302 and '/auth/login' in acct_after.headers.get('Location', '')


def test_f7_t1_telegram_admin_post_requires_csrf_and_resend_otp_is_post_only():
    with IsolatedShopApp() as env:
        admin = seed_user(env.app, 'tg_csrf_adm', 'tg_csrf_adm@example.test', 'AdminPass123!', role='admin')
        assert login_web_user(env.client, admin['username'], 'AdminPass123!').status_code == 302

        assert env.client.get('/auth/resend-otp/reset_password', follow_redirects=False).status_code == 405
        assert env.client.post('/auth/resend-otp/reset_password', follow_redirects=False).status_code == 400

        r_tg = env.client.post('/telegram/admin', data={'token': '123456:ABCDEF'}, follow_redirects=False)
        assert r_tg.status_code == 400


def test_f7_t1_query_string_token_auth_rejected_in_favor_of_bearer_header():
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'qtok_u', 'qtok_u@example.test', 'StrongPass123!', balance=200.0)
        prod = seed_category_and_product(env.app, price=10.0)
        raw_key = create_api_key_for_user(env.app, user['id'], name='qtok')

        anon = env.app.test_client()
        r_me = anon.get(f'/api/auth/me?token={raw_key}')
        assert r_me.status_code == 401, f'GET /api/auth/me?token=... must be rejected (401), got {r_me.status_code}'

        r_ord = anon.post(
            f'/api/orders?token={raw_key}',
            json={'product_id': prod['product_id'], 'quantity': 1},
        )
        assert r_ord.status_code == 401, f'POST /api/orders?token=... must be rejected (401), got {r_ord.status_code}'


def test_f7_t2_cross_session_csrf_token_rejected():
    with IsolatedShopApp() as env:
        u_a = seed_user(env.app, 'csrf_a', 'csrf_a@example.test', 'StrongPass123!', balance=100.0)
        u_b = seed_user(env.app, 'csrf_b', 'csrf_b@example.test', 'StrongPass123!', balance=100.0)
        prod = seed_category_and_product(env.app, price=10.0)

        c_a = env.app.test_client()
        c_b = env.app.test_client()
        assert login_web_user(c_a, u_a['username'], 'StrongPass123!').status_code == 302
        assert login_web_user(c_b, u_b['username'], 'StrongPass123!').status_code == 302

        token_a = get_csrf_token(c_a, '/account/')
        assert token_a

        assert c_b.post('/account/api-keys/create', data={'csrf_token': token_a}, follow_redirects=False).status_code == 400
        assert c_b.post(
            '/api/orders',
            json={'product_id': prod['product_id'], 'quantity': 1},
            headers={'X-CSRFToken': token_a},
        ).status_code == 400


def test_f7_t2_csrf_exempt_stateless_api_auth_endpoints_and_malformed_bearer_headers():
    with IsolatedShopApp(config_overrides={'PROPAGATE_EXCEPTIONS': False}) as env:
        user = seed_user(env.app, 'stateless_u', 'stateless_u@example.test', 'StrongPass123!')
        prod = seed_category_and_product(env.app, price=10.0)

        # Stateless JSON login without CSRF must not fail with 400 CSRF
        r_bad_pw = env.client.post('/api/auth/login', json={'username': user['username'], 'password': 'WrongPassword!'})
        assert r_bad_pw.status_code == 401
        r_ok = env.client.post('/api/auth/login', json={'username': user['username'], 'password': 'StrongPass123!'})
        assert r_ok.status_code == 200, f'/api/auth/login valid credentials returned {r_ok.status_code}'

        # Malformed Authorization headers on cookie-authenticated client without CSRF
        authed = env.app.test_client()
        assert login_web_user(authed, user['username'], 'StrongPass123!').status_code == 302
        for bad_bearer in ('Bearer', 'Bearer short', 'Bearer   ', 'bearer invalid_0123456789abcdef'):
            r = authed.post(
                '/api/orders',
                json={'product_id': prod['product_id'], 'quantity': 1},
                headers={'Authorization': bad_bearer},
            )
            assert r.status_code == 401, f'Malformed Bearer {bad_bearer!r} returned {r.status_code}'

        # Non-Bearer Authorization header falls back to cookie -> CSRF protection enforces 400
        r_basic = authed.post(
            '/api/orders',
            json={'product_id': prod['product_id'], 'quantity': 1},
            headers={'Authorization': 'Basic dXNlcjpwYXNz'},
        )
        assert r_basic.status_code == 400


def test_f7_t2_comment_console_reset_rejects_get_and_requires_csrf_on_post():
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'cc_reset_u', 'cc_reset_u@example.test', 'StrongPass123!')
        _grant_all_tools_vip(env.app, user['id'])
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302

        try:
            r_get = env.client.get('/reset', follow_redirects=False)
            assert r_get.status_code == 405, f'GET /reset should be 405 (state-changing), got {r_get.status_code}'

            assert env.client.post('/reset', follow_redirects=False).status_code == 400
            csrf = get_csrf_token(env.client, '/account/')
            r_post_ok = env.client.post('/reset', headers={'X-CSRFToken': csrf}, follow_redirects=False)
            assert r_post_ok.status_code == 200
        finally:
            _cleanup_comment_console_user(env.app, user['id'])


def test_f7_t2_http_method_tampering_on_mutating_routes_rejected():
    with IsolatedShopApp() as env:
        admin = seed_user(env.app, 'meth_adm', 'meth_adm@example.test', 'AdminPass123!', role='admin')
        assert login_web_user(env.client, admin['username'], 'AdminPass123!').status_code == 302
        csrf = get_csrf_token(env.client, '/account/')

        for method, path in (
            ('GET', '/account/api-keys/create'),
            ('GET', '/account/api-keys/1/revoke'),
            ('GET', '/account/api-keys/1/delete'),
            ('GET', '/admin/users/delete/1'),
            ('GET', '/admin/users/toggle-status/1'),
            ('GET', '/admin/discounts/create'),
            ('GET', '/tools/admin/toggle-tool'),
            ('POST', '/api/auth/me'),
            ('GET', '/api/orders'),
        ):
            headers = {'X-CSRFToken': csrf} if method == 'POST' and csrf else {}
            r = env.client.open(path, method=method, headers=headers, follow_redirects=False)
            assert r.status_code == 405, f'Expected 405 for {method} {path}, got {r.status_code}'


def test_f7_t2_csrf_error_response_format_json_vs_html_without_leakage():
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'csrf_fmt_u', 'csrf_fmt_u@example.test', 'StrongPass123!')
        _grant_all_tools_vip(env.app, user['id'])
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302

        for path in ('/api/orders', '/tools/chat-ai', '/save_config'):
            r_json = env.client.post(path, json={'dummy': 1})
            assert r_json.status_code == 400
            data = r_json.get_json()
            assert isinstance(data, dict) and data.get('success') is False
            text = r_json.get_data(as_text=True)
            assert 'Traceback' not in text
            assert env.app.config['SECRET_KEY'] not in text

        r_html = env.client.post('/account/api-keys/create', data={})
        assert r_html.status_code == 400
        html_txt = r_html.get_data(as_text=True)
        assert 'Traceback' not in html_txt
        assert env.app.config['SECRET_KEY'] not in html_txt


def test_f7_t2_admin_csrf_bypass_via_referer_or_origin_headers_only_rejected():
    with IsolatedShopApp() as env:
        admin = seed_user(env.app, 'hdr_adm', 'hdr_adm@example.test', 'AdminPass123!', role='admin')
        victim = seed_user(env.app, 'hdr_vic', 'hdr_vic@example.test', 'UserPass123!')
        assert login_web_user(env.client, admin['username'], 'AdminPass123!').status_code == 302

        same_origin = {'Origin': 'http://localhost', 'Referer': 'http://localhost/admin/users'}
        r1 = env.client.post(f"/admin/users/toggle-status/{victim['id']}", headers=same_origin, follow_redirects=False)
        r2 = env.client.post(
            '/api/users',
            json={'username': 'bypass_u', 'email': 'bypass@example.test', 'password': 'StrongPass123!'},
            headers=same_origin,
        )
        assert r1.status_code == 400
        assert r2.status_code == 400


def test_f7_t2_unauthenticated_api_and_tools_post_without_csrf_returns_401_not_500():
    with IsolatedShopApp() as env:
        for method, path, body in (
            ('POST', '/api/orders', {'product_id': 1, 'quantity': 1}),
            ('POST', '/api/users', {'username': 'x', 'email': 'x@x.test', 'password': 'Password123!'}),
            ('DELETE', '/api/users/1', None),
            ('POST', '/tools/api/check-cmt/admin/settings/price', {'price': 50}),
            ('POST', '/tools/chat-ai', {'message': 'hi'}),
            ('POST', '/save_config', {'fixed_text': 'hi'}),
        ):
            r = env.client.open(path, method=method, json=body)
            assert r.status_code == 401, f'Expected 401 for unauth {method} {path}, got {r.status_code}'


def test_f7_t2_cookie_only_tools_api_and_admin_mutations_with_valid_csrf_succeed():
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'vip_csrf_u', 'vip_csrf_u@example.test', 'StrongPass123!')
        _grant_all_tools_vip(env.app, user['id'])
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client, '/account/')

        try:
            assert env.client.post('/save_config', json={'fixed_text': 'hello'}).status_code == 400
            r_save = env.client.post('/save_config', json={'fixed_text': 'hello'}, headers={'X-CSRFToken': csrf})
            assert r_save.status_code == 200
            assert (r_save.get_json() or {}).get('ok') is True

            assert env.client.post('/tools/api/read-mail/messages', json={}).status_code == 400
            r_mail = env.client.post('/tools/api/read-mail/messages', json={}, headers={'X-CSRFToken': csrf})
            assert r_mail.status_code == 400
            msg = ((r_mail.get_json() or {}).get('message') or '').lower()
            assert 'csrf' not in msg
        finally:
            _cleanup_comment_console_user(env.app, user['id'])


# =============================================================================
# F8 — XSS & Open Redirect Prevention (8 Tier 1 + 8 Tier 2 = 16 tests)
# =============================================================================


def test_f8_t1_site_notification_rejects_dangerous_url_schemes():
    from models import SiteNotification

    with IsolatedShopApp() as env:
        admin = seed_user(env.app, 'notif_adm1', 'notif_adm1@example.test', 'AdminPass123!', role='admin')
        assert login_web_user(env.client, admin['username'], 'AdminPass123!').status_code == 302
        csrf = get_csrf_token(env.client, '/admin/notifications')

        for bad_url in (
            'javascript:alert(1)',
            'JaVaScRiPt:alert(1)',
            '  javascript:alert(1)',
            'data:text/html,<script>alert(1)</script>',
            'vbscript:msgbox(1)',
            '//evil.com',
            '/\\evil.com',
        ):
            r = env.client.post(
                '/admin/notifications',
                data={'title': 'Notice', 'body': 'Body', 'link_url': bad_url, 'is_active': 'on', 'csrf_token': csrf},
                follow_redirects=False,
            )
            assert r.status_code in (200, 302)

        with env.app.app_context():
            assert SiteNotification.query.count() == 0

        page = env.client.get('/admin/notifications')
        html = page.get_data(as_text=True).lower()
        assert 'href="javascript:' not in html
        assert 'href="data:' not in html


def test_f8_t1_site_notification_allows_safe_http_and_relative_urls():
    from models import SiteNotification, db

    with IsolatedShopApp() as env_a:
        admin = seed_user(env_a.app, 'notif_adm2', 'notif_adm2@example.test', 'AdminPass123!', role='admin')
        assert login_web_user(env_a.client, admin['username'], 'AdminPass123!').status_code == 302
        csrf = get_csrf_token(env_a.client, '/admin/notifications')

        r = env_a.client.post(
            '/admin/notifications',
            data={'title': 'Promo', 'body': 'Sale', 'link_url': '/products', 'is_active': 'on', 'csrf_token': csrf},
            follow_redirects=False,
        )
        assert r.status_code == 302
        with env_a.app.app_context():
            row = SiteNotification.query.first()
            assert row is not None and row.link_url == '/products'

    # Fresh app, seed BEFORE any GET so 30s notification_cache picks it up
    with IsolatedShopApp() as env_b:
        with env_b.app.app_context():
            db.session.add(SiteNotification(title='Promo', body='Sale', link_url='https://example.com/promo', is_active=True))
            db.session.commit()
        home = env_b.client.get('/')
        assert home.status_code == 200
        assert 'href="https://example.com/promo"' in home.get_data(as_text=True)


def test_f8_t1_site_notification_edit_rejects_javascript_uri_and_base_html_defense_in_depth():
    from models import SiteNotification, db

    with IsolatedShopApp() as env_a:
        admin = seed_user(env_a.app, 'notif_adm3', 'notif_adm3@example.test', 'AdminPass123!', role='admin')
        with env_a.app.app_context():
            notif = SiteNotification(title='Safe', body='Body', link_url='/products', is_active=True)
            db.session.add(notif)
            db.session.commit()
            notif_id = notif.id

        assert login_web_user(env_a.client, admin['username'], 'AdminPass123!').status_code == 302
        csrf = get_csrf_token(env_a.client, f'/admin/notifications/{notif_id}/edit')
        env_a.client.post(
            f'/admin/notifications/{notif_id}/edit',
            data={'title': 'Safe', 'body': 'Body', 'link_url': 'javascript:alert(2)', 'is_active': 'on', 'csrf_token': csrf},
            follow_redirects=False,
        )
        with env_a.app.app_context():
            assert db.session.get(SiteNotification, notif_id).link_url == '/products'

    # Pre-seeded XSS notification in DB must still be neutralized by app.py + base.html
    with IsolatedShopApp() as env_b:
        with env_b.app.app_context():
            db.session.add(
                SiteNotification(
                    title='<script>alert(1)</script>',
                    body='<img src=x onerror=alert(1)>',
                    link_url='javascript:alert(1)',
                    is_active=True,
                )
            )
            db.session.commit()
        home_html = env_b.client.get('/').get_data(as_text=True)
        assert '<script>alert(1)</script>' not in home_html
        assert '<img src=x onerror=alert(1)>' not in home_html
        assert '&lt;script&gt;alert(1)&lt;/script&gt;' in home_html
        assert 'href="javascript:' not in home_html.lower()


def test_f8_t1_login_open_redirect_blocks_external_and_scheme_relative():
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'redir_u1', 'redir_u1@example.test', 'StrongPass123!')
        for idx, payload in enumerate(
            ('//evil.com', 'https://evil.com', 'http://evil.com/phish', '/\\evil.com', '\\/evil.com')
        ):
            c = env.app.test_client()
            resp = login_web_user(
                c,
                user['username'],
                'StrongPass123!',
                next_url=payload,
                environ_base={'REMOTE_ADDR': f'198.51.100.{50 + idx}'},
            )
            assert resp.status_code == 302
            loc = resp.headers.get('Location', '')
            parsed = urlparse(loc)
            assert parsed.netloc in ('', 'localhost')
            assert parsed.path == '/'
            assert not loc.startswith('//')


def test_f8_t1_login_open_redirect_allows_safe_relative_next():
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'redir_u2', 'redir_u2@example.test', 'StrongPass123!')
        prod = seed_category_and_product(env.app)
        expected_path = f"/products/{prod['product_id']}"
        resp = login_web_user(env.client, user['username'], 'StrongPass123!', next_url=expected_path)
        assert resp.status_code == 302
        assert urlparse(resp.headers.get('Location', '')).path == expected_path


def test_f8_t1_admin_referrer_redirects_block_external_and_backslash():
    with IsolatedShopApp() as env:
        admin = seed_user(env.app, 'ref_adm', 'ref_adm@example.test', 'AdminPass123!', role='admin')
        assert login_web_user(env.client, admin['username'], 'AdminPass123!').status_code == 302
        csrf = get_csrf_token(env.client, '/admin/users')

        for bad_ref in ('https://evil.com/steal', '//evil.com/path', '/\\evil.com', '\\/evil.com'):
            r1 = env.client.post(
                '/admin/users/fix-negative-balance',
                data={'csrf_token': csrf},
                headers={'Referer': bad_ref},
                follow_redirects=False,
            )
            assert r1.status_code == 302
            parsed1 = urlparse(r1.headers.get('Location', ''))
            assert parsed1.netloc in ('', 'localhost')
            assert parsed1.path == '/admin/users'

        r2 = env.client.post(
            '/admin/deposits/999999/mark-received',
            data={'csrf_token': csrf, 'manual_action': 'invalid'},
            headers={'Referer': 'https://evil.com'},
            follow_redirects=False,
        )
        assert r2.status_code == 302
        parsed2 = urlparse(r2.headers.get('Location', ''))
        assert parsed2.netloc in ('', 'localhost')
        assert parsed2.path == '/admin/deposits'


def test_f8_t1_reflected_search_and_product_filter_escape_script_tags():
    from models import Product, db

    with IsolatedShopApp() as env:
        prod = seed_category_and_product(env.app, prod_name='NormalBox')
        with env.app.app_context():
            p = db.session.get(Product, prod['product_id'])
            p.description = '<b>desc</b><script>alert(1)</script>'
            db.session.commit()

        r_home = env.client.get('/?search=<script>alert(1)</script>')
        assert r_home.status_code == 200
        home_html = r_home.get_data(as_text=True)
        assert '<script>alert(1)</script>' not in home_html
        assert '&lt;script&gt;alert(1)&lt;/script&gt;' in home_html

        r_filt = env.client.get('/api/products-filter?search="><svg onload=alert(1)>')
        assert r_filt.status_code == 200
        filt_html = (r_filt.get_json() or {}).get('html', '')
        assert '<svg onload=alert(1)>' not in filt_html
        assert '<script>alert(1)</script>' not in filt_html


def test_f8_t1_tool_templates_no_raw_innerhtml_error_sinks():
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'xss_tpl_u', 'xss_tpl_u@example.test', 'StrongPass123!')
        _grant_all_tools_vip(env.app, user['id'])
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302

        fb_html = env.client.get('/tools/fb-comment').get_data(as_text=True)
        assert '${data.message' not in fb_html, 'fb_comment.html interpolates raw ${data.message} into innerHTML'
        assert '${error.message' not in fb_html, 'fb_comment.html interpolates raw ${error.message} into innerHTML'

        tok_html = env.client.get('/tools/get-cookie-token').get_data(as_text=True)
        assert '<span class="token-label">${label}</span>' not in tok_html, (
            'get_cookie_token.html interpolates unescaped ${label} inside createTokenCard'
        )
        assert "copyToClipboard('${id}')" not in tok_html, (
            'get_cookie_token.html interpolates unescaped ${id} inside inline onclick handler'
        )


def test_f8_t2_open_redirect_tab_newline_whitespace_and_encoded_slash():
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'redir_u3', 'redir_u3@example.test', 'StrongPass123!')
        payloads = (
            '/\t/evil.com',
            '/\\t/evil.com',
            '  //evil.com',
            '/%2f/evil.com',
            'https://localhost@evil.com',
            'http://evil.com\\@localhost',
        )
        for idx, payload in enumerate(payloads):
            c = env.app.test_client()
            resp = login_web_user(
                c,
                user['username'],
                'StrongPass123!',
                next_url=payload,
                environ_base={'REMOTE_ADDR': f'198.51.100.{70 + idx}'},
            )
            assert resp.status_code == 302
            loc = resp.headers.get('Location', '')
            parsed = urlparse(loc)
            assert parsed.netloc in ('', 'localhost')
            assert not loc.startswith('//')
            assert not loc.startswith('/\\')
            assert '\\' not in loc


def test_f8_t2_lang_post_redirect_blocks_open_redirect():
    with IsolatedShopApp() as env:
        csrf = get_csrf_token(env.client, '/auth/login')
        r1 = env.client.post(
            '/lang/en?next=//evil.com',
            data={'csrf_token': csrf},
            headers={'Referer': 'https://evil.com'},
            follow_redirects=False,
        )
        r2 = env.client.post(
            '/lang/vi',
            data={'csrf_token': csrf, 'next': '/\\evil.com'},
            headers={'Referer': 'https://evil.com'},
            follow_redirects=False,
        )
        for r in (r1, r2):
            assert r.status_code == 302
            parsed = urlparse(r.headers.get('Location', ''))
            assert parsed.netloc in ('', 'localhost')
            assert parsed.path == '/'


def test_f8_t2_site_notification_control_chars_and_mixed_case_in_url():
    from models import SiteNotification

    with IsolatedShopApp() as env:
        admin = seed_user(env.app, 'notif_adm4', 'notif_adm4@example.test', 'AdminPass123!', role='admin')
        assert login_web_user(env.client, admin['username'], 'AdminPass123!').status_code == 302
        csrf = get_csrf_token(env.client, '/admin/notifications')

        for payload in (
            'java\tscript:alert(1)',
            'java\nscript:alert(1)',
            'JAVASCRIPT:alert(1)',
            'https://user:pass@example.com',
            '//127.0.0.1/admin',
        ):
            env.client.post(
                '/admin/notifications',
                data={'title': 'Ctrl', 'body': 'Body', 'link_url': payload, 'is_active': 'on', 'csrf_token': csrf},
                follow_redirects=False,
            )

        with env.app.app_context():
            assert SiteNotification.query.count() == 0


def test_f8_t2_discount_code_and_description_xss_injection_hardened():
    from models import DiscountCode

    with IsolatedShopApp() as env:
        admin = seed_user(env.app, 'disc_adm', 'disc_adm@example.test', 'AdminPass123!', role='admin')
        assert login_web_user(env.client, admin['username'], 'AdminPass123!').status_code == 302
        csrf = get_csrf_token(env.client, '/admin/discounts/')

        # Invalid characters in discount code rejected
        env.client.post(
            '/admin/discounts/create',
            data={
                'code': "'test');alert(1)//",
                'discount_type': 'percentage',
                'discount_value': '10',
                'csrf_token': csrf,
            },
            follow_redirects=False,
        )
        with env.app.app_context():
            assert DiscountCode.query.count() == 0

        # Valid code + XSS payload in description/internal_note must be escaped safely
        env.client.post(
            '/admin/discounts/create',
            data={
                'code': 'SAFE_XSS_1',
                'description': "</script><script>alert(1)</script>'test');//",
                'internal_note': "\"'><img src=x onerror=alert(1)>",
                'discount_type': 'percentage',
                'discount_value': '10',
                'csrf_token': csrf,
            },
            follow_redirects=False,
        )
        page = env.client.get('/admin/discounts/')
        assert page.status_code == 200
        html = page.get_data(as_text=True)
        assert 'onclick="confirmDelete(' not in html
        assert '</script><script>alert(1)</script>' not in html
        assert '<img src=x onerror=alert(1)>' not in html


def test_f8_t2_tool_templates_block_javascript_data_href_schemes():
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'href_tpl_u', 'href_tpl_u@example.test', 'StrongPass123!')
        _grant_all_tools_vip(env.app, user['id'])
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302

        check_cmt_html = env.client.get('/tools/check-cmt').get_data(as_text=True)
        assert 'href="${escapeHtml(item.url' not in check_cmt_html, (
            'check_cmt.html assigns escapeHtml(item.url) to <a href> without http(s) scheme sanitization'
        )

        binh_luan_html = env.client.get('/tools/binh-luan').get_data(as_text=True)
        assert 'href="${escapeHtml(url)}"' not in binh_luan_html, (
            'binh_luan.html assigns escapeHtml(url) to <a href> without http(s) scheme sanitization'
        )


def test_f8_t2_binh_luan_status_and_toast_no_raw_innerhtml_interpolation():
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'bl_xss_u', 'bl_xss_u@example.test', 'StrongPass123!')
        _grant_all_tools_vip(env.app, user['id'])
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302

        html = env.client.get('/tools/binh-luan').get_data(as_text=True)
        assert '<span>${message}</span>' not in html, (
            'binh_luan.html showToast interpolates raw ${message} into toast.innerHTML'
        )
        assert "st.length > 18 ? st.slice(0, 17) + '…' : st" not in html, (
            'binh_luan.html interpolates raw status string st into linkTableBody.innerHTML'
        )


def test_f8_t2_csp_blocks_untrusted_script_and_object_sources():
    with IsolatedShopApp() as env:
        admin = seed_user(env.app, 'csp_adm', 'csp_adm@example.test', 'AdminPass123!', role='admin')
        r_home = env.client.get('/')
        r_login = env.client.get('/auth/login')
        assert login_web_user(env.client, admin['username'], 'AdminPass123!').status_code == 302
        r_adm = env.client.get('/admin/notifications')

        for r in (r_home, r_login, r_adm):
            csp = r.headers.get('Content-Security-Policy', '')
            assert "default-src 'self'" in csp
            assert "object-src 'none'" in csp
            assert "base-uri 'self'" in csp
            assert "frame-ancestors 'self'" in csp
            assert "form-action 'self'" in csp


def test_f8_t2_account_and_order_pages_escape_user_controlled_fields():
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'u_<img src=x onerror=alert(1)>', 'esc_u@example.test', 'StrongPass123!')
        prod = seed_category_and_product(env.app, prod_name='<script>alert(9)</script>')
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302

        acct = env.client.get('/account/')
        assert acct.status_code == 200
        acct_html = acct.get_data(as_text=True)
        assert '<img src=x onerror=alert(1)>' not in acct_html
        assert '&lt;img src=x onerror=alert(1)&gt;' in acct_html

        p_resp = env.client.get(f"/products/{prod['product_id']}")
        assert p_resp.status_code == 200
        p_html = p_resp.get_data(as_text=True)
        assert '<script>alert(9)</script>' not in p_html
        assert '&lt;script&gt;alert(9)&lt;/script&gt;' in p_html


# =============================================================================
# F9 — SQL Injection & Input Validation (8 Tier 1 + 8 Tier 2 = 16 tests)
# =============================================================================


def test_f9_t1_web_login_sqli_does_not_bypass_auth_or_500():
    from models import User

    with IsolatedShopApp() as env:
        seed_user(env.app, 'sqli_admin', 'sqli_admin@example.test', 'AdminPass123!', role='admin')
        seed_user(env.app, 'sqli_user', 'sqli_user@example.test', 'UserPass123!')

        with env.app.app_context():
            initial_users = User.query.count()

        payloads = ("' OR '1'='1", "' OR 1=1--", "' UNION SELECT NULL--", "1; DROP TABLE users;--", "admin' --")
        for idx, payload in enumerate(payloads):
            c = env.app.test_client()
            resp = login_web_user(
                c,
                payload,
                payload,
                environ_base={'REMOTE_ADDR': f'198.51.100.{90 + idx}'},
            )
            _assert_safe_sqli_response(resp)
            assert resp.status_code == 200
            acct = c.get('/account/', follow_redirects=False)
            assert acct.status_code == 302 and '/auth/login' in acct.headers.get('Location', '')

        with env.app.app_context():
            assert User.query.count() == initial_users


def test_f9_t1_api_login_sqli_does_not_bypass_auth_or_500():
    from models import User

    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'api_sqli_u', 'api_sqli_u@example.test', 'StrongPass123!')
        with env.app.app_context():
            initial_users = User.query.count()

        for idx, payload in enumerate(("' OR '1'='1", "' UNION SELECT NULL--", "1; DROP TABLE users;--")):
            for body in ({'username': payload, 'password': 'x'}, {'username': user['username'], 'password': payload}):
                resp = env.client.post(
                    '/api/auth/login',
                    json=body,
                    environ_base={'REMOTE_ADDR': f'198.51.100.{100 + idx}'},
                )
                _assert_safe_sqli_response(resp)
                assert resp.status_code == 401
                data = resp.get_json() or {}
                assert data.get('success') is False
                assert 'token' not in (data.get('data') or {})

        with env.app.app_context():
            assert User.query.count() == initial_users


def test_f9_t1_storefront_search_and_products_filter_sqli():
    from models import Product

    with IsolatedShopApp() as env:
        seed_category_and_product(env.app, prod_name='TestFB')
        with env.app.app_context():
            initial_products = Product.query.count()

        for payload in ("' OR '1'='1", "' UNION SELECT 1,2,3--", "1; DROP TABLE products;--"):
            r_home = env.client.get('/', query_string={'search': payload})
            _assert_safe_sqli_response(r_home)
            assert r_home.status_code == 200
            assert 'TestFB' not in r_home.get_data(as_text=True)

            r_filt = env.client.get('/api/products-filter', query_string={'search': payload})
            _assert_safe_sqli_response(r_filt)
            assert r_filt.status_code == 200
            j = r_filt.get_json() or {}
            assert j.get('success') is True
            assert 'TestFB' not in j.get('html', '')

        with env.app.app_context():
            assert Product.query.count() == initial_products


def test_f9_t1_api_products_search_and_category_sqli():
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'api_prod_u', 'api_prod_u@example.test', 'StrongPass123!')
        seed_category_and_product(env.app, prod_name='RealProd')
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302

        for payload in ("' OR '1'='1", "' UNION SELECT NULL,NULL--", "1; DROP TABLE products;--"):
            for param in ('search', 'category', 'category_id'):
                resp = env.client.get('/api/products', query_string={param: payload})
                _assert_safe_sqli_response(resp)
                assert resp.status_code == 200
                items = (resp.get_json() or {}).get('data', {}).get('items', [])
                if param in ('search', 'category'):
                    assert items == [], f'SQLi {param}={payload!r} matched unexpected products: {items}'


def test_f9_t1_orders_my_orders_and_idor_sqli_isolation():
    from models import Order, OrderItem, db

    with IsolatedShopApp() as env:
        victim = seed_user(env.app, 'ord_vic', 'ord_vic@example.test', 'StrongPass123!', balance=100.0)
        attacker = seed_user(env.app, 'ord_atk', 'ord_atk@example.test', 'StrongPass123!')
        prod = seed_category_and_product(env.app, prod_name='SecretItem')

        with env.app.app_context():
            v_order = Order(user_id=victim['id'], total_amount=10.0, status='completed')
            db.session.add(v_order)
            db.session.flush()
            db.session.add(
                OrderItem(
                    order_id=v_order.id,
                    product_id=prod['product_id'],
                    product_name=prod['product_name'],
                    quantity=1,
                    price_at_purchase=10.0,
                )
            )
            db.session.commit()
            victim_order_id = v_order.id
            victim_order_code = v_order.order_code

        assert login_web_user(env.client, attacker['username'], 'StrongPass123!').status_code == 302

        for path, qs in (
            ('/orders/my-orders', {'page': "1' OR '1'='1"}),
            ('/api/orders/my-orders', {'page': "' OR 1=1--"}),
        ):
            r = env.client.get(path, query_string=qs)
            _assert_safe_sqli_response(r)
            assert victim_order_code not in r.get_data(as_text=True)

        for idor_path in (f'/orders/{victim_order_id}', f'/api/orders/{victim_order_id}'):
            r_idor = env.client.get(idor_path)
            _assert_safe_sqli_response(r_idor)
            assert r_idor.status_code == 404


def test_f9_t1_discount_validate_sqli_and_buy_discount_code_sqli():
    from models import DiscountCode, db

    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'disc_sqli_u', 'disc_sqli_u@example.test', 'StrongPass123!')
        with env.app.app_context():
            db.session.add(
                DiscountCode(
                    code='SAVE10',
                    discount_type='percentage',
                    discount_value=10.0,
                    is_active=True,
                )
            )
            db.session.commit()

        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client, '/account/')

        for payload in ("' OR '1'='1", "' UNION SELECT NULL--", "1; DROP TABLE discount_codes;--"):
            r = env.client.post(
                '/admin/discounts/api/validate',
                json={'code': payload, 'order_total': 1000},
                headers={'X-CSRFToken': csrf},
            )
            _assert_safe_sqli_response(r)
            assert r.status_code == 200
            assert (r.get_json() or {}).get('success') is False

        with env.app.app_context():
            assert DiscountCode.query.count() == 1


def test_f9_t1_admin_users_and_orders_search_sqli():
    from models import User

    with IsolatedShopApp() as env:
        admin = seed_user(env.app, 'adm_sqli', 'adm_sqli@example.test', 'AdminPass123!', role='admin')
        seed_user(env.app, 'victim_user_marker', 'vic_mark@example.test', 'StrongPass123!')
        with env.app.app_context():
            initial_users = User.query.count()

        assert login_web_user(env.client, admin['username'], 'AdminPass123!').status_code == 302

        r1 = env.client.get('/admin/users', query_string={'q': "' OR '1'='1"})
        _assert_safe_sqli_response(r1)
        assert r1.status_code == 200
        assert 'victim_user_marker' not in r1.get_data(as_text=True)

        r2 = env.client.get('/admin/users', query_string={'q': '1; DROP TABLE users;--'})
        _assert_safe_sqli_response(r2)
        assert r2.status_code == 200

        r3 = env.client.get('/admin/orders', query_string={'order_code': "' UNION SELECT NULL--", 'user': "' OR '1'='1"})
        _assert_safe_sqli_response(r3)
        assert r3.status_code == 200

        with env.app.app_context():
            assert User.query.count() == initial_users


def test_f9_t1_discount_validate_rejects_invalid_numeric_and_bool_types():
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'disc_type_u', 'disc_type_u@example.test', 'StrongPass123!')
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client, '/account/')

        for bad_body in (
            {'code': 'TEST', 'order_total': True},
            {'code': 'TEST', 'order_total': -50},
            {'code': 'TEST', 'order_total': 'not-a-number'},
            {'code': ['A'], 'order_total': 100},
            ['not', 'a', 'dict'],
        ):
            r = env.client.post(
                '/admin/discounts/api/validate',
                json=bad_body,
                headers={'X-CSRFToken': csrf},
            )
            _assert_safe_sqli_response(r)
            assert r.status_code == 400
            assert (r.get_json() or {}).get('success') is False


def test_f9_t2_json_type_confusion_on_api_login_and_register():
    with IsolatedShopApp(config_overrides={'PROPAGATE_EXCEPTIONS': False}) as env:
        for body in (
            {'username': {'$ne': ''}, 'password': {'$ne': ''}},
            {'username': ['admin'], 'password': 'x'},
            ['bad'],
        ):
            r_login = env.client.post('/api/auth/login', json=body)
            _assert_safe_sqli_response(r_login)
            assert r_login.status_code in (400, 401)

        r_reg = env.client.post(
            '/api/auth/register',
            json={'username': {'$gt': ''}, 'email': ['a@b.com'], 'password': 12345678},
        )
        _assert_safe_sqli_response(r_reg)
        assert r_reg.status_code == 400


def test_f9_t2_json_type_confusion_on_api_create_order():
    with IsolatedShopApp(config_overrides={'PROPAGATE_EXCEPTIONS': False}) as env:
        user = seed_user(env.app, 'ord_tc_u', 'ord_tc_u@example.test', 'StrongPass123!', balance=100.0)
        prod = seed_category_and_product(env.app, price=10.0)
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client, '/account/')

        for body in (
            {'product_id': {'$ne': 0}, 'quantity': 1},
            {'product_id': [prod['product_id']], 'quantity': 1},
            {'product_id': True, 'quantity': 1},
            {'product_id': prod['product_id'], 'quantity': {'$gt': 0}},
        ):
            r = env.client.post('/api/orders', json=body, headers={'X-CSRFToken': csrf})
            _assert_safe_sqli_response(r)
            assert r.status_code in (400, 404)


def test_f9_t2_null_byte_payloads_across_search_login_and_discount():
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'null_u', 'null_u@example.test', 'StrongPass123!')

        r_home = env.client.get('/', query_string={'search': "test\x00' OR 1=1--"})
        _assert_safe_sqli_response(r_home)

        r_login = login_web_user(env.client, 'user\x00', 'x')
        _assert_safe_sqli_response(r_login)
        assert env.client.get('/account/', follow_redirects=False).status_code == 302

        c_authed = env.app.test_client()
        assert login_web_user(c_authed, user['username'], 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(c_authed, '/account/')

        r_api_prod = c_authed.get('/api/products', query_string={'search': 'test\x00'})
        _assert_safe_sqli_response(r_api_prod)

        r_disc = c_authed.post(
            '/admin/discounts/api/validate',
            json={'code': 'SAVE\x0010', 'order_total': 100},
            headers={'X-CSRFToken': csrf},
        )
        _assert_safe_sqli_response(r_disc)


def test_f9_t2_overlong_sqli_strings_over_2000_chars():
    long_sqli = ("' OR '1'='1' UNION SELECT NULL-- " * 80)
    assert len(long_sqli) > 2000

    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'long_u', 'long_u@example.test', 'StrongPass123!')

        _assert_safe_sqli_response(env.client.get('/', query_string={'search': long_sqli}))
        _assert_safe_sqli_response(env.client.get('/api/products-filter', query_string={'search': long_sqli}))
        _assert_safe_sqli_response(login_web_user(env.client, long_sqli, long_sqli))

        c_authed = env.app.test_client()
        assert login_web_user(c_authed, user['username'], 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(c_authed, '/account/')
        _assert_safe_sqli_response(c_authed.get('/api/products', query_string={'search': long_sqli}))
        _assert_safe_sqli_response(
            c_authed.post(
                '/admin/discounts/api/validate',
                json={'code': long_sqli, 'order_total': 100},
                headers={'X-CSRFToken': csrf},
            )
        )


def test_f9_t2_numeric_id_routes_reject_non_numeric_and_negative_ids():
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'num_id_u', 'num_id_u@example.test', 'StrongPass123!')
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302

        for path in (
            '/products/abc',
            '/products/-1',
            "/products/1' OR 1=1--",
            '/products/999999999999',
            '/orders/abc',
            '/orders/-1',
            '/orders/1;DROP TABLE orders',
            '/api/products/abc',
            '/api/products/-1',
            "/api/products/1' OR '1'='1",
            '/api/orders/abc',
            '/api/orders/-1',
        ):
            r = env.client.get(path)
            _assert_safe_sqli_response(r)
            assert r.status_code == 404, f'Expected 404 on {path}, got {r.status_code}'


def test_f9_t2_unicode_homoglyph_and_backslash_sqli_payloads():
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'uni_u', 'uni_u@example.test', 'StrongPass123!')
        seed_category_and_product(env.app, prod_name='NormalBox')
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client, '/account/')

        payloads = (
            '＇ OR ＇1＇=＇1',
            "\\' OR 1=1--\\",
            "%27%20OR%20%271%27%3D%271",
            '1/**/UNION/**/SELECT/**/1--',
        )
        for idx, payload in enumerate(payloads):
            _assert_safe_sqli_response(env.client.get('/', query_string={'search': payload}))
            r_api = env.client.get('/api/products', query_string={'search': payload})
            _assert_safe_sqli_response(r_api)
            assert (r_api.get_json() or {}).get('data', {}).get('items', []) == []
            _assert_safe_sqli_response(
                env.client.post(
                    '/admin/discounts/api/validate',
                    json={'code': payload, 'order_total': 100},
                    headers={'X-CSRFToken': csrf},
                )
            )
            c_anon = env.app.test_client()
            _assert_safe_sqli_response(
                login_web_user(c_anon, payload, payload, environ_base={'REMOTE_ADDR': f'198.51.100.{120 + idx}'})
            )
            assert c_anon.get('/account/', follow_redirects=False).status_code == 302


def test_f9_t2_like_wildcard_characters_percent_and_underscore_handled_safely():
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'like_u', 'like_u@example.test', 'StrongPass123!')
        seed_category_and_product(env.app, prod_name='AlphaBox')
        seed_category_and_product(env.app, prod_name='BetaBox')
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302

        for path, q in (
            ('/api/products', '%'),
            ('/api/products', '_'),
            ('/api/products-filter', '%'),
        ):
            r = env.client.get(path, query_string={'search': q})
            _assert_safe_sqli_response(r)
            assert r.status_code == 200


def test_f9_t2_web_login_ignores_json_type_confusion_without_500():
    with IsolatedShopApp() as env:
        r_json = env.client.post('/auth/login', json={'username': {'$ne': ''}, 'password': ['x']})
        _assert_safe_sqli_response(r_json)
        assert r_json.status_code in (400, 200)

        csrf = get_csrf_token(env.client, '/auth/login')
        r_long = env.client.post(
            '/auth/login',
            data={'csrf_token': csrf, 'username': 'a' * 5000, 'password': 'b' * 5000},
            follow_redirects=False,
        )
        _assert_safe_sqli_response(r_long)
        assert r_long.status_code == 200
        assert env.client.get('/account/', follow_redirects=False).status_code == 302


# =============================================================================
# F10 — File Uploads & Path Traversal (8 Tier 1 + 8 Tier 2 = 16 tests)
# =============================================================================


def test_f10_t1_upload_image_rejects_masqueraded_html_script_and_php():
    with IsolatedShopApp() as env:
        with _isolated_upload_dirs(env) as (iso_up, iso_tmp):
            user = seed_user(env.app, 'up_masq_u', 'up_masq_u@example.test', 'StrongPass123!')
            _grant_all_tools_vip(env.app, user['id'])
            assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
            csrf = get_csrf_token(env.client, '/account/')

            for fname, payload in (
                ('shell.png', b'<html><script>alert(1)</script></html>'),
                ('shell.jpg', b'<?php system($_GET["c"]); ?>'),
                ('exec.webp', b'MZ\x90\x00\x03\x00\x00\x00'),
            ):
                r1 = env.client.post(
                    '/tools/upload-image',
                    data={'file': (io.BytesIO(payload), fname)},
                    content_type='multipart/form-data',
                    headers={'X-CSRFToken': csrf},
                )
                assert r1.status_code in (400, 415, 422), (
                    f'/tools/upload-image accepted masqueraded {fname!r}: {r1.status_code}'
                )
                assert (r1.get_json() or {}).get('success') is False

                r2 = env.client.post(
                    '/upload_image',
                    data={'file': (io.BytesIO(payload), fname)},
                    content_type='multipart/form-data',
                    headers={'X-CSRFToken': csrf},
                )
                assert r2.status_code in (400, 415, 422), (
                    f'/upload_image accepted masqueraded {fname!r}: {r2.status_code}'
                )
                assert (r2.get_json() or {}).get('ok') is False
            assert list(iso_up.iterdir()) == []
            assert list(iso_tmp.iterdir()) == []


def test_f10_t1_upload_image_rejects_disallowed_extensions():
    with IsolatedShopApp() as env:
        with _isolated_upload_dirs(env) as (iso_up, iso_tmp):
            user = seed_user(env.app, 'up_ext_u', 'up_ext_u@example.test', 'StrongPass123!')
            _grant_all_tools_vip(env.app, user['id'])
            assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
            csrf = get_csrf_token(env.client, '/account/')

            for fname, payload in (
                ('evil.html', b'<script>1</script>'),
                ('evil.svg', b'<svg onload=alert(1)></svg>'),
                ('run.exe', b'MZ\x90\x00'),
                ('noext', _TINY_VALID_PNG),
                ('script.js', b'alert(1)'),
            ):
                r1 = env.client.post(
                    '/tools/upload-image',
                    data={'file': (io.BytesIO(payload), fname)},
                    content_type='multipart/form-data',
                    headers={'X-CSRFToken': csrf},
                )
                assert r1.status_code in (400, 415, 422)
                r2 = env.client.post(
                    '/upload_image',
                    data={'file': (io.BytesIO(payload), fname)},
                    content_type='multipart/form-data',
                    headers={'X-CSRFToken': csrf},
                )
                assert r2.status_code in (400, 415, 422)

            assert list(iso_up.iterdir()) == []
            assert list(iso_tmp.iterdir()) == []


def test_f10_t1_upload_image_valid_png_and_jpeg_accepted_with_randomized_name():
    with IsolatedShopApp() as env:
        with _isolated_upload_dirs(env):
            user = seed_user(env.app, 'up_ok_u', 'up_ok_u@example.test', 'StrongPass123!')
            _grant_all_tools_vip(env.app, user['id'])
            assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
            csrf = get_csrf_token(env.client, '/account/')

            for endpoint, payload, orig_name, expected_ext in (
                ('/tools/upload-image', _TINY_VALID_PNG, 'my photo.png', '.png'),
                ('/tools/upload-image', _TINY_VALID_JPEG, 'avatar.jpg', '.jpg'),
                ('/upload_image', _TINY_VALID_PNG, 'my photo.png', '.png'),
                ('/upload_image', _TINY_VALID_JPEG, 'avatar.jpg', '.jpg'),
            ):
                r = env.client.post(
                    endpoint,
                    data={'file': (io.BytesIO(payload), orig_name)},
                    content_type='multipart/form-data',
                    headers={'X-CSRFToken': csrf},
                )
                assert r.status_code == 200, f'Valid upload failed on {endpoint} ({orig_name}): {r.status_code}'
                j = r.get_json() or {}
                fname = j.get('filename', '')
                assert fname.endswith(expected_ext)
                assert 'my photo' not in fname and 'avatar' not in fname
                assert '\\' not in fname and '/' not in fname


def test_f10_t1_fb_avatar_and_cover_block_arbitrary_file_read_paths():
    with IsolatedShopApp() as env:
        with _isolated_upload_dirs(env):
            user = seed_user(env.app, 'fb_trav_u', 'fb_trav_u@example.test', 'StrongPass123!')
            _grant_all_tools_vip(env.app, user['id'])
            assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
            csrf = get_csrf_token(env.client, '/account/')

            def _forbid_post(*args, **kwargs):
                raise AssertionError(f'Outbound FB photo upload must NOT run for traversal image_path: {args}')

            with (
                patch('routes.facebook_api.requests.get', return_value=_make_mock_http_response(json_data={'id': '10001'})),
                patch('routes.facebook_api.requests.post', side_effect=_forbid_post),
            ):
                for endpoint in ('/tools/fb-change-avatar', '/tools/fb-change-cover'):
                    for bad_path in ('.env', 'key_ai.txt', 'app.py', '../../.env', '..\\..\\key_ai.txt', '/etc/passwd', 'C:\\Windows\\win.ini'):
                        r = env.client.post(
                            endpoint,
                            json={'access_token': 'EAAAA_TEST_TOKEN', 'image_path': bad_path},
                            headers={'X-CSRFToken': csrf},
                        )
                        assert r.status_code in (400, 403, 404), (
                            f'{endpoint} accepted arbitrary path {bad_path!r} with {r.status_code}: {r.get_data(as_text=True)[:200]}'
                        )
                        assert (r.get_json() or {}).get('success') is False


def test_f10_t1_comment_console_start_blocks_arbitrary_file_read_image_path():
    with IsolatedShopApp() as env:
        with _isolated_upload_dirs(env):
            user = seed_user(env.app, 'cc_trav_u', 'cc_trav_u@example.test', 'StrongPass123!')
            _grant_all_tools_vip(env.app, user['id'])
            assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
            csrf = get_csrf_token(env.client, '/account/')

            validate_called: list[bool] = []

            def _forbid_validate(*args, **kwargs):
                validate_called.append(True)
                raise AssertionError('validate_comment_tokens must NOT be called for rejected image_path')

            try:
                with (
                    patch('appcmt.validate_comment_tokens', side_effect=_forbid_validate),
                    patch('appcmt.start_commenting_engine', return_value=None),
                ):
                    for bad_path in ('.env', 'key_ai.txt', '../../app.py', '../.env'):
                        r = env.client.post(
                            '/start',
                            json={
                                'tokens': 'EAAAA00000000000000000001',
                                'post_ids': '1000001',
                                'fixed': 'hi',
                                'use_proxy': False,
                                'use_image': True,
                                'image_path': bad_path,
                            },
                            headers={'X-CSRFToken': csrf},
                        )
                        assert (r.status_code in (400, 403) or (r.get_json() or {}).get('ok') is False) and not validate_called, (
                            f'/start accepted traversal image_path {bad_path!r} (status={r.status_code}, validate_called={validate_called})'
                        )
            finally:
                _cleanup_comment_console_user(env.app, user['id'])


def test_f10_t1_preview_image_blocks_path_traversal():
    with IsolatedShopApp() as env:
        with _isolated_upload_dirs(env):
            user = seed_user(env.app, 'prev_trav_u', 'prev_trav_u@example.test', 'StrongPass123!')
            _grant_all_tools_vip(env.app, user['id'])
            assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302

            for param in ('path', 'file'):
                for payload in ('../.env', '../../app.py', '..\\..\\key_ai.txt', '%2e%2e%2f.env', '/etc/passwd'):
                    with env.client.get('/preview_image', query_string={param: payload}) as r:
                        assert r.status_code in (400, 403, 404)
                        body = r.get_data(as_text=True)
                        assert 'SECRET_KEY' not in body
                        assert 'DATABASE_URL' not in body
                        assert 'create_app' not in body


def test_f10_t1_fb_avatar_and_cover_succeed_with_legitimate_uploaded_image():
    with IsolatedShopApp() as env:
        with _isolated_upload_dirs(env):
            user = seed_user(env.app, 'fb_ok_u', 'fb_ok_u@example.test', 'StrongPass123!')
            _grant_all_tools_vip(env.app, user['id'])
            assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
            csrf = get_csrf_token(env.client, '/account/')

            captured_uploads: list[bytes] = []

            def _mock_post(url, *args, **kwargs):
                files = kwargs.get('files')
                if files:
                    for _field, file_spec in files:
                        file_obj = file_spec[1] if isinstance(file_spec, tuple) else file_spec
                        pos = file_obj.tell()
                        captured_uploads.append(file_obj.read())
                        file_obj.seek(pos)
                if 'b-graph.facebook.com' in url:
                    return _make_mock_http_response(status_code=200, body=b'{"code":200}', json_data={'code': 200})
                if '/me/photos' in url:
                    return _make_mock_http_response(status_code=200, body=b'{"id":"photo_99"}', json_data={'id': 'photo_99'})
                return _make_mock_http_response(status_code=200, body=b'{"data":{"id":"1"}}', json_data={'data': {'id': '1'}})

            up = env.client.post(
                '/tools/upload-image',
                data={'file': (io.BytesIO(_TINY_VALID_PNG), 'avatar.png')},
                content_type='multipart/form-data',
                headers={'X-CSRFToken': csrf},
            )
            assert up.status_code == 200
            fname = (up.get_json() or {})['filename']

            with (
                patch('routes.facebook_api.requests.get', return_value=_make_mock_http_response(json_data={'id': '10001'})),
                patch('routes.facebook_api.requests.post', side_effect=_mock_post),
            ):
                r_av = env.client.post(
                    '/tools/fb-change-avatar',
                    json={'access_token': 'EAAAA_TEST_TOKEN', 'image_path': fname},
                    headers={'X-CSRFToken': csrf},
                )
                assert r_av.status_code == 200 and (r_av.get_json() or {}).get('success') is True

                r_cv = env.client.post(
                    '/tools/fb-change-cover',
                    json={'access_token': 'EAAAA_TEST_TOKEN', 'image_path': fname},
                    headers={'X-CSRFToken': csrf},
                )
                assert r_cv.status_code == 200 and (r_cv.get_json() or {}).get('success') is True

            assert len(captured_uploads) >= 2
            assert all(data.startswith(b'\x89PNG\r\n\x1a\n') for data in captured_uploads)


def test_f10_t1_preview_image_serves_valid_uploaded_image_with_safe_mime():
    with IsolatedShopApp() as env:
        with _isolated_upload_dirs(env):
            user = seed_user(env.app, 'prev_ok_u', 'prev_ok_u@example.test', 'StrongPass123!')
            _grant_all_tools_vip(env.app, user['id'])
            assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
            csrf = get_csrf_token(env.client, '/account/')

            up = env.client.post(
                '/upload_image',
                data={'file': (io.BytesIO(_TINY_VALID_PNG), 'ok.png')},
                content_type='multipart/form-data',
                headers={'X-CSRFToken': csrf},
            )
            assert up.status_code == 200
            fname = (up.get_json() or {})['filename']

            with env.client.get('/preview_image', query_string={'path': fname}) as prev:
                assert prev.status_code == 200
                assert prev.headers.get('Content-Type', '').startswith('image/png')
                assert prev.headers.get('X-Content-Type-Options') == 'nosniff'
                assert prev.get_data().startswith(b'\x89PNG\r\n\x1a\n')


def test_f10_t2_upload_double_extension_and_null_byte_filenames():
    with IsolatedShopApp() as env:
        with _isolated_upload_dirs(env):
            user = seed_user(env.app, 'up_dbl_u', 'up_dbl_u@example.test', 'StrongPass123!')
            _grant_all_tools_vip(env.app, user['id'])
            assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
            csrf = get_csrf_token(env.client, '/account/')

            for endpoint in ('/tools/upload-image', '/upload_image'):
                for fname, payload in (
                    ('shell.php.png', b'<?php echo 1; ?>'),
                    ('xss.html.jpg', b'<script>1</script>'),
                ):
                    r = env.client.post(
                        endpoint,
                        data={'file': (io.BytesIO(payload), fname)},
                        content_type='multipart/form-data',
                        headers={'X-CSRFToken': csrf},
                    )
                    assert r.status_code in (400, 415, 422), (
                        f'{endpoint} accepted double-ext masquerade {fname!r}: {r.status_code}'
                    )

                r_null = env.client.post(
                    endpoint,
                    data={'file': (io.BytesIO(_TINY_VALID_PNG), 'evil.png\x00.php')},
                    content_type='multipart/form-data',
                    headers={'X-CSRFToken': csrf},
                )
                assert r_null.status_code in (200, 400, 415, 422)
                if r_null.status_code == 200:
                    saved_name = (r_null.get_json() or {}).get('filename', '')
                    assert not saved_name.endswith('.php')


def test_f10_t2_upload_traversal_filename_in_multipart_header():
    with IsolatedShopApp() as env:
        with _isolated_upload_dirs(env):
            user = seed_user(env.app, 'up_hdr_trav_u', 'up_hdr_trav_u@example.test', 'StrongPass123!')
            _grant_all_tools_vip(env.app, user['id'])
            assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
            csrf = get_csrf_token(env.client, '/account/')

            for endpoint in ('/tools/upload-image', '/upload_image'):
                for fname in ('../../evil.png', '..\\..\\evil.png'):
                    r = env.client.post(
                        endpoint,
                        data={'file': (io.BytesIO(_TINY_VALID_PNG), fname)},
                        content_type='multipart/form-data',
                        headers={'X-CSRFToken': csrf},
                    )
                    assert r.status_code in (200, 400)
                    if r.status_code == 200:
                        saved = (r.get_json() or {}).get('filename', '')
                        assert '..' not in saved and '/' not in saved and '\\' not in saved
            assert not (Path(__file__).resolve().parents[1] / 'evil.png').exists()


def test_f10_t2_upload_magic_byte_extension_mismatch_and_polyglot():
    with IsolatedShopApp() as env:
        with _isolated_upload_dirs(env):
            user = seed_user(env.app, 'up_poly_u', 'up_poly_u@example.test', 'StrongPass123!')
            _grant_all_tools_vip(env.app, user['id'])
            assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
            csrf = get_csrf_token(env.client, '/account/')

            for endpoint in ('/tools/upload-image', '/upload_image'):
                for fname, payload in (
                    ('image.jpg', _TINY_VALID_PNG),
                    ('poly.gif', b'GIF89a<html><script>alert(1)</script></html>'),
                    ('corrupt.png', b'\x00\xff' * 64),
                ):
                    r = env.client.post(
                        endpoint,
                        data={'file': (io.BytesIO(payload), fname)},
                        content_type='multipart/form-data',
                        headers={'X-CSRFToken': csrf},
                    )
                    assert r.status_code in (400, 415, 422), (
                        f'{endpoint} accepted mismatched/polyglot {fname!r} with {r.status_code}'
                    )


def test_f10_t2_upload_size_boundary_5mb_cap():
    with IsolatedShopApp() as env:
        with _isolated_upload_dirs(env):
            user = seed_user(env.app, 'up_5mb_u', 'up_5mb_u@example.test', 'StrongPass123!')
            _grant_all_tools_vip(env.app, user['id'])
            assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
            csrf = get_csrf_token(env.client, '/account/')

            over_5mb = _TINY_VALID_PNG + (b'\x00' * (5 * 1024 * 1024 + 1024))
            for endpoint in ('/tools/upload-image', '/upload_image'):
                r = env.client.post(
                    endpoint,
                    data={'file': (io.BytesIO(over_5mb), 'huge.png')},
                    content_type='multipart/form-data',
                    headers={'X-CSRFToken': csrf},
                )
                assert r.status_code in (400, 413), f'{endpoint} allowed >5MB upload: {r.status_code}'


def test_f10_t2_upload_strips_exif_metadata_or_rejects_oversized_dimensions():
    with IsolatedShopApp() as env:
        with _isolated_upload_dirs(env):
            user = seed_user(env.app, 'up_exif_u', 'up_exif_u@example.test', 'StrongPass123!')
            _grant_all_tools_vip(env.app, user['id'])
            assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
            csrf = get_csrf_token(env.client, '/account/')

            pixel_bomb = _make_pixel_bomb_png(50000, 50000)
            exif_jpeg = _make_jpeg_with_exif(b'SECRET_EXIF_GPS_TAG')
            for endpoint in ('/tools/upload-image', '/upload_image'):
                r_bomb = env.client.post(
                    endpoint,
                    data={'file': (io.BytesIO(pixel_bomb), 'bomb.png')},
                    content_type='multipart/form-data',
                    headers={'X-CSRFToken': csrf},
                )
                assert r_bomb.status_code in (400, 413, 422), (
                    f'{endpoint} accepted 50000x50000 PNG decompression bomb: {r_bomb.status_code}'
                )

            r_exif = env.client.post(
                '/upload_image',
                data={'file': (io.BytesIO(exif_jpeg), 'photo.jpg')},
                content_type='multipart/form-data',
                headers={'X-CSRFToken': csrf},
            )
            if r_exif.status_code == 200:
                fname = (r_exif.get_json() or {})['filename']
                with env.client.get('/preview_image', query_string={'path': fname}) as prev:
                    assert prev.status_code == 200
                    assert b'SECRET_EXIF_GPS_TAG' not in prev.get_data(), (
                        'Uploaded JPEG retained raw EXIF APP1 metadata instead of stripping'
                    )
            else:
                assert r_exif.status_code in (400, 415, 422)


def test_f10_t2_fb_avatar_rejects_sibling_or_unregistered_valid_image_paths():
    with IsolatedShopApp() as env:
        unregistered = Path(env.temp_dir) / f'e2e_unregistered_{os.getpid()}.png'
        unregistered.write_bytes(_TINY_VALID_PNG)
        with _isolated_upload_dirs(env):
            user = seed_user(env.app, 'fb_sib_u', 'fb_sib_u@example.test', 'StrongPass123!')
            _grant_all_tools_vip(env.app, user['id'])
            assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
            csrf = get_csrf_token(env.client, '/account/')

            def _forbid_post(*args, **kwargs):
                raise AssertionError('Outbound FB upload must NOT accept unregistered image path')

            with (
                patch('routes.facebook_api.requests.get', return_value=_make_mock_http_response(json_data={'id': '10001'})),
                patch('routes.facebook_api.requests.post', side_effect=_forbid_post),
            ):
                for bad_path in (str(unregistered), unregistered.name, f'../uploads/{unregistered.name}'):
                    r = env.client.post(
                        '/tools/fb-change-avatar',
                        json={'access_token': 'EAAAA_TEST', 'image_path': bad_path},
                        headers={'X-CSRFToken': csrf},
                    )
                    assert r.status_code in (400, 403, 404), (
                        f'/tools/fb-change-avatar accepted unregistered path {bad_path!r}: {r.status_code}'
                    )


def test_f10_t2_upload_and_traversal_require_auth_and_csrf():
    with IsolatedShopApp() as env:
        with _isolated_upload_dirs(env):
            # Unauthenticated requests rejected before reaching handlers
            assert env.client.post('/tools/upload-image', data={'file': (io.BytesIO(_TINY_VALID_PNG), 'a.png')}).status_code == 401
            assert env.client.post('/upload_image', data={'file': (io.BytesIO(_TINY_VALID_PNG), 'a.png')}).status_code == 401
            assert env.client.post('/tools/fb-change-avatar', json={'access_token': 'x', 'image_path': 'y.png'}).status_code == 401
            with env.client.get('/preview_image', query_string={'path': 'x.png'}, follow_redirects=False) as r_prev_unauth:
                assert r_prev_unauth.status_code in (302, 401)

            # Authenticated VIP user without CSRF -> 400
            user = seed_user(env.app, 'up_auth_u', 'up_auth_u@example.test', 'StrongPass123!')
            _grant_all_tools_vip(env.app, user['id'])
            assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
            assert env.client.post('/tools/upload-image', data={'file': (io.BytesIO(_TINY_VALID_PNG), 'a.png')}).status_code == 400
            assert env.client.post('/upload_image', data={'file': (io.BytesIO(_TINY_VALID_PNG), 'a.png')}).status_code == 400


def test_f10_t2_temp_upload_cleanup_on_failure_and_empty_filename():
    with IsolatedShopApp() as env:
        with _isolated_upload_dirs(env):
            user = seed_user(env.app, 'up_empty_u', 'up_empty_u@example.test', 'StrongPass123!')
            _grant_all_tools_vip(env.app, user['id'])
            assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
            csrf = get_csrf_token(env.client, '/account/')

            assert env.client.post('/tools/upload-image', data={}, content_type='multipart/form-data', headers={'X-CSRFToken': csrf}).status_code == 400
            assert env.client.post('/tools/upload-image', data={'file': (io.BytesIO(b''), '')}, content_type='multipart/form-data', headers={'X-CSRFToken': csrf}).status_code == 400

            r_cmt_missing = env.client.post('/upload_image', data={}, content_type='multipart/form-data', headers={'X-CSRFToken': csrf})
            assert r_cmt_missing.status_code < 500
            assert (r_cmt_missing.get_json() or {}).get('ok') is False

            r_empty_png = env.client.post(
                '/tools/upload-image',
                data={'file': (io.BytesIO(b''), 'empty.png')},
                content_type='multipart/form-data',
                headers={'X-CSRFToken': csrf},
            )
            assert r_empty_png.status_code in (400, 415, 422), (
                f'0-byte empty.png was accepted instead of rejected: {r_empty_png.status_code}'
            )
            assert env.client.post(
                '/tools/fb-change-avatar',
                json={'access_token': 'x', 'image_path': '   '},
                headers={'X-CSRFToken': csrf},
            ).status_code == 400


# =============================================================================
# F11 — Secrets Exposure & Error Masking (8 Tier 1 + 8 Tier 2 = 16 tests)
# =============================================================================


def test_f11_t1_api_login_never_500s_returns_csprng_token_without_storing_key_value():
    from models import ApiKey

    with IsolatedShopApp(config_overrides={'PROPAGATE_EXCEPTIONS': False}) as env:
        user = seed_user(env.app, 'api_tok_u', 'api_tok_u@example.test', 'StrongPass123!')
        r = env.client.post('/api/auth/login', json={'username': user['username'], 'password': 'StrongPass123!'})
        assert r.status_code == 200, f'/api/auth/login failed with {r.status_code}: {r.get_data(as_text=True)[:200]}'
        j = r.get_json() or {}
        token = (j.get('data') or {}).get('token') or ''
        assert token.startswith('sk_live_') and len(token) >= 32

        with env.app.app_context():
            row = ApiKey.query.filter_by(user_id=user['id'], is_active=True).first()
            assert row is not None
            assert row.key_value is None
            assert row.key_prefix == token[:16]
            assert (row.key_hash or '').startswith(('hmac_sha256$', 'sha256$'))


def test_f11_t1_account_page_masks_api_keys_after_one_time_creation_display():
    from models import ApiKey

    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'acct_mask_u', 'acct_mask_u@example.test', 'StrongPass123!')
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client, '/account/')

        r_create = env.client.post('/account/api-keys/create', data={'csrf_token': csrf}, follow_redirects=False)
        assert r_create.status_code == 302

        first_page = env.client.get('/account/')
        assert first_page.status_code == 200
        first_html = first_page.get_data(as_text=True)
        match = re.search(r'sk_live_[A-Za-z0-9_-]{20,}', first_html)
        assert match is not None, 'Expected one-time display of newly created sk_live_ token'
        raw_token = match.group(0)

        second_page = env.client.get('/account/')
        assert second_page.status_code == 200
        second_html = second_page.get_data(as_text=True)
        assert raw_token not in second_html
        assert raw_token[:16] in second_html

        with env.app.app_context():
            row = ApiKey.query.filter_by(user_id=user['id'], is_active=True).first()
            assert row is not None and row.key_value is None


def test_f11_t1_api_docs_never_leaks_api_keys_or_admin_secrets():
    from models import ApiKey, db

    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'docs_u', 'docs_u@example.test', 'StrongPass123!')
        admin = seed_user(env.app, 'docs_adm', 'docs_adm@example.test', 'AdminPass123!', role='admin')

        with env.app.app_context():
            raw = ApiKey.generate_key()
            db.session.add(
                ApiKey(
                    user_id=user['id'],
                    key_hash=ApiKey.hash_key(raw),
                    key_prefix=raw[:16],
                    key_value='sk_live_LEGACY_SECRET_999',
                    name='legacy',
                    is_active=True,
                )
            )
            db.session.commit()

        anon_docs = env.client.get('/api-docs/').get_data(as_text=True)
        assert 'sk_live_LEGACY_SECRET_999' not in anon_docs
        assert 'admin123' not in anon_docs
        assert '/api/orders/all' not in anon_docs

        c_user = env.app.test_client()
        assert login_web_user(c_user, user['username'], 'StrongPass123!').status_code == 302
        u_docs = c_user.get('/api-docs/').get_data(as_text=True)
        assert 'sk_live_LEGACY_SECRET_999' not in u_docs
        assert 'admin123' not in u_docs
        assert '/api/orders/all' not in u_docs

        c_adm = env.app.test_client()
        assert login_web_user(c_adm, admin['username'], 'AdminPass123!').status_code == 302
        adm_docs = c_adm.get('/api-docs/').get_data(as_text=True)
        assert 'sk_live_LEGACY_SECRET_999' not in adm_docs


def test_f11_t1_captcha_solver_does_not_leak_fallback_key_in_html_or_json():
    hardcoded_fallback = 'cfe308225fdb5ae2825222f4deb16744'
    env_secret = 'env-secret-captcha-key-123'

    with IsolatedShopApp(
        config_overrides={'PROPAGATE_EXCEPTIONS': False},
        env_overrides={'AUTOCAPTCHA_KEY': env_secret},
    ) as env_with_key:
        user = seed_user(env_with_key.app, 'cap_u1', 'cap_u1@example.test', 'StrongPass123!')
        _grant_all_tools_vip(env_with_key.app, user['id'])
        assert login_web_user(env_with_key.client, user['username'], 'StrongPass123!').status_code == 302
        r_page = env_with_key.client.get('/tools/captcha-solver')
        page_txt = r_page.get_data(as_text=True)
        assert hardcoded_fallback not in page_txt
        assert env_secret not in page_txt

    with IsolatedShopApp(
        config_overrides={'PROPAGATE_EXCEPTIONS': False},
        env_overrides={'AUTOCAPTCHA_KEY': ''},
    ) as env_no_key:
        user2 = seed_user(env_no_key.app, 'cap_u2', 'cap_u2@example.test', 'StrongPass123!')
        _grant_all_tools_vip(env_no_key.app, user2['id'])
        assert login_web_user(env_no_key.client, user2['username'], 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env_no_key.client, '/account/')

        r_page2 = env_no_key.client.get('/tools/captcha-solver')
        assert hardcoded_fallback not in r_page2.get_data(as_text=True)

        post_called: list[str] = []

        def _forbid_autocaptcha(url, *args, **kwargs):
            post_called.append(str(url))
            raise AssertionError('FORBIDDEN_AUTOCAPTCHA_CALL')

        with patch('routes.tools.requests.post', side_effect=_forbid_autocaptcha):
            r_solve = env_no_key.client.post(
                '/tools/solve-captcha',
                json={'img': 'data:image/png;base64,' + base64.b64encode(_TINY_VALID_PNG).decode()},
                headers={'X-CSRFToken': csrf},
            )
        assert not post_called, 'solve-captcha called external autocaptcha API without configured key'
        assert r_solve.status_code in (400, 503)
        assert hardcoded_fallback not in r_solve.get_data(as_text=True)


def test_f11_t1_chat_ai_ignores_host_files_and_masks_missing_token_paths():
    with IsolatedShopApp(env_overrides={'ANTHROPIC_AUTH_TOKEN': ''}) as env:
        user = seed_user(env.app, 'chat_sec_u', 'chat_sec_u@example.test', 'StrongPass123!')
        _grant_all_tools_vip(env.app, user['id'])
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client, '/account/')

        ai_called: list[str] = []

        def _forbid_ai(url, *args, **kwargs):
            ai_called.append(str(url))
            raise RuntimeError('FORBIDDEN_OUTBOUND_AI_CALL')

        with patch('routes.tools.requests.post', side_effect=_forbid_ai):
            r = env.client.post(
                '/tools/chat-ai',
                json={'message': 'hello'},
                headers={'X-CSRFToken': csrf},
            )
        assert not ai_called, 'chat-ai read a host/repo secret file instead of failing closed when ANTHROPIC_AUTH_TOKEN is empty'
        assert r.status_code in (400, 500, 503)
        txt = r.get_data(as_text=True)
        for leak in ('settings.json', 'key_ai.txt', 'C:/Users', 'C:\\Users', 'FORBIDDEN_OUTBOUND_AI_CALL'):
            assert leak not in txt, f'/tools/chat-ai leaked marker {leak!r}'


def test_f11_t1_api_forced_exceptions_mask_str_e_and_traceback():
    with IsolatedShopApp() as env:
        admin = seed_user(env.app, 'api_err_adm', 'api_err_adm@example.test', 'AdminPass123!', role='admin', balance=500.0)
        prod = seed_category_and_product(env.app, price=10.0)
        assert login_web_user(env.client, admin['username'], 'AdminPass123!').status_code == 302
        csrf = get_csrf_token(env.client, '/account/')

        with patch('api.get_accounts_for_sale', side_effect=RuntimeError('DSN=postgresql://admin:pw@neon.tech/db')):
            r_ord = env.client.post(
                '/api/orders',
                json={'product_id': prod['product_id'], 'quantity': 1},
                headers={'X-CSRFToken': csrf},
            )
        assert r_ord.status_code == 500
        for leak in ('DSN=', 'postgresql://', 'neon.tech', 'Traceback'):
            assert leak not in r_ord.get_data(as_text=True)

        with patch('api.append_record', side_effect=RuntimeError('C:\\secret\\checkip.txt')):
            r_ipq = env.client.post(
                '/api/ip-quality/push',
                json={'ip': '1.2.3.4', 'uid': '1001', 'status': 'LIVE'},
                headers={'X-CSRFToken': csrf},
            )
        assert r_ipq.status_code == 500
        for leak in ('C:\\secret', 'checkip.txt', 'Traceback'):
            assert leak not in r_ipq.get_data(as_text=True)

        with patch('api.db.session.commit', side_effect=RuntimeError('SQLITE_ERR=/tmp/s.db')):
            r_stat = env.client.post(
                '/api/creation-stats/push',
                json={'machine_name': 'm1', 'machine_id': 'id1', 'slots': []},
                headers={'X-CSRFToken': csrf},
            )
        assert r_stat.status_code == 500
        for leak in ('SQLITE_ERR', '/tmp/s.db', 'Traceback'):
            assert leak not in r_stat.get_data(as_text=True)


def test_f11_t1_tools_forced_exceptions_mask_str_e_and_secrets():
    with IsolatedShopApp(env_overrides={'ANTHROPIC_AUTH_TOKEN': 'sk-ant-dummy-999'}) as env:
        user = seed_user(env.app, 'tool_err_u', 'tool_err_u@example.test', 'StrongPass123!')
        _grant_all_tools_vip(env.app, user['id'])
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client, '/account/')

        with patch('routes.tools.requests.post', side_effect=RuntimeError('leak sk-ant-dummy-999 /etc/shadow')):
            r_ai = env.client.post('/tools/chat-ai', json={'message': 'hi'}, headers={'X-CSRFToken': csrf})
        assert r_ai.status_code in (500, 502)
        for leak in ('sk-ant-dummy-999', '/etc/shadow', 'Traceback'):
            assert leak not in r_ai.get_data(as_text=True)

        with patch('routes.tools.requests.post', side_effect=RuntimeError('leak sk-ant-dummy-999 /etc/shadow')):
            r_cap = env.client.post(
                '/tools/solve-captcha',
                json={'img': 'data:image/png;base64,AA==', 'key': 'user-key'},
                headers={'X-CSRFToken': csrf},
            )
        assert r_cap.status_code in (500, 502)
        for leak in ('sk-ant-dummy-999', '/etc/shadow', 'Traceback'):
            assert leak not in r_cap.get_data(as_text=True)

        with patch('routes.tools.FacebookAPI', side_effect=RuntimeError('SECRET_TOKEN=EAAB_LEAK')):
            r_fb = env.client.post(
                '/tools/fb-change-name',
                json={'access_token': 'tok', 'first_name': 'Alice', 'last_name': 'Bob'},
                headers={'X-CSRFToken': csrf},
            )
        assert r_fb.status_code in (500, 502)
        for leak in ('SECRET_TOKEN', 'EAAB_LEAK', 'Traceback'):
            assert leak not in r_fb.get_data(as_text=True)

        with patch('routes.tools.get_weather_hourly', side_effect=RuntimeError('SECRET_WEATHER_ERR')):
            r_wh = env.client.post(
                '/tools/weather-hourly',
                json={'lat': 21.0, 'lon': 105.8, 'date': '2026-11-18'},
                headers={'X-CSRFToken': csrf},
            )
        assert r_wh.status_code in (500, 502)
        for leak in ('SECRET_WEATHER_ERR', 'Traceback'):
            assert leak not in r_wh.get_data(as_text=True)


def test_f11_t1_weather_api_and_html_404_500_mask_internal_errors():
    import routes.main as main_mod

    with IsolatedShopApp(config_overrides={'PROPAGATE_EXCEPTIONS': False}) as env:
        main_mod._weather_cache.clear()
        with (
            patch('routes.main.requests.get', side_effect=RuntimeError('SECRET_INTERNAL_WEATHER')),
            patch('routes.weather_api.WeatherAPI.get_weather_7_days', side_effect=RuntimeError('SECRET_INTERNAL_WEATHER')),
            patch('routes.weather_api.WeatherAPI.get_weather_24_hours', side_effect=RuntimeError('SECRET_INTERNAL_WEATHER')),
        ):
            for path in (
                '/api/weather/location',
                '/api/weather/forecast?lat=12.34&lon=56.78',
                '/api/weather/7days?lat=12.34&lon=56.78',
                '/api/weather/24hours?lat=12.34&lon=56.78&date=2026-11-18',
            ):
                r = env.client.get(path)
                assert r.status_code == 500
                txt = r.get_data(as_text=True)
                assert 'SECRET_INTERNAL_WEATHER' not in txt
                assert 'Traceback' not in txt

        r404 = env.client.get('/nonexistent-404-page')
        assert r404.status_code == 404
        assert 'Traceback' not in r404.get_data(as_text=True)

        with patch('routes.main._snapshot_categories_and_products', side_effect=RuntimeError('SECRET_HOME_TRACE')):
            r500 = env.client.get('/')
        assert r500.status_code == 500
        r500_txt = r500.get_data(as_text=True)
        assert 'SECRET_HOME_TRACE' not in r500_txt
        assert 'Traceback' not in r500_txt


def test_f11_t2_api_login_4th_token_limit_and_invalid_credentials_no_leak():
    with IsolatedShopApp(config_overrides={'PROPAGATE_EXCEPTIONS': False}) as env:
        user = seed_user(env.app, 'max_tok_u', 'max_tok_u@example.test', 'StrongPass123!')
        banned = seed_user(env.app, 'ban_tok_u', 'ban_tok_u@example.test', 'StrongPass123!', is_active=False)

        for i in range(3):
            create_api_key_for_user(env.app, user['id'], name=f'k{i}')

        r4 = env.client.post('/api/auth/login', json={'username': user['username'], 'password': 'StrongPass123!'})
        assert r4.status_code == 200
        d4 = r4.get_json() or {}
        assert (d4.get('data') or {}).get('token') is None

        r_bad = env.client.post('/api/auth/login', json={'username': user['username'], 'password': 'WrongPassword!'})
        assert r_bad.status_code == 401
        r_ban = env.client.post('/api/auth/login', json={'username': banned['username'], 'password': 'StrongPass123!'})
        assert r_ban.status_code == 403

        for resp in (r4, r_bad, r_ban):
            txt = resp.get_data(as_text=True)
            assert 'password_hash' not in txt
            assert 'key_hash' not in txt
            assert 'Traceback' not in txt


def test_f11_t2_account_legacy_plaintext_key_value_not_rendered():
    from models import ApiKey, db

    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'leg_key_u', 'leg_key_u@example.test', 'StrongPass123!')
        with env.app.app_context():
            db.session.add(
                ApiKey(
                    user_id=user['id'],
                    key_hash=ApiKey.hash_key('sk_live_OLD_PLAINTEXT_TOKEN_12345'),
                    key_prefix='sk_live_OLD_PLAI',
                    key_value='sk_live_OLD_PLAINTEXT_TOKEN_12345',
                    name='legacy-plain',
                    is_active=True,
                )
            )
            db.session.commit()

        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
        html = env.client.get('/account/').get_data(as_text=True)
        assert 'sk_live_OLD_PLAINTEXT_TOKEN_12345' not in html
        assert 'sk_live_OLD_PLAI' in html


def test_f11_t2_unauthenticated_and_non_admin_cannot_read_kiot_or_qq88_keys():
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'vip_no_adm', 'vip_no_adm@example.test', 'StrongPass123!')
        _grant_all_tools_vip(env.app, user['id'])

        admin_secret_routes = (
            '/tools/api/check-cmt/admin/settings/proxy-keys',
            '/tools/api/check-cmt/admin/settings/qq88',
            '/tools/api/check-cmt/admin/settings/bot-token',
        )
        for path in admin_secret_routes:
            assert env.client.get(path).status_code == 401

        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
        for path in admin_secret_routes:
            assert env.client.get(path).status_code == 403

        for page_path in ('/tools/check-cmt', '/tools/read-mail', '/tools/binh-luan'):
            html = env.client.get(page_path).get_data(as_text=True)
            for secret_lit in ('K30be6b52dde4458883a81ffcc4b06e9d', 'levandung4530490@gmail.com', '3563871556260'):
                assert secret_lit not in html


def test_f11_t2_api_query_token_deprecated_and_not_echoed_in_errors():
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'q_echo_u', 'q_echo_u@example.test', 'StrongPass123!')
        raw_key = create_api_key_for_user(env.app, user['id'], name='q-echo')

        r_bearer_me = env.client.get('/api/auth/me', headers={'Authorization': f'Bearer {raw_key}'})
        assert r_bearer_me.status_code == 200
        r_bearer_bal = env.client.get('/api/wallet/balance', headers={'Authorization': f'Bearer {raw_key}'})
        assert r_bearer_bal.status_code == 200

        for path in ('/api/auth/me', '/api/wallet/balance'):
            r_q = env.client.get(f'{path}?token={raw_key}')
            assert r_q.status_code == 401, f'{path}?token=... must return 401, got {r_q.status_code}'
            assert raw_key not in r_q.get_data(as_text=True)


def test_f11_t2_check_cmt_and_get_cookie_token_mask_internal_exceptions():
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'cmt_mask_u', 'cmt_mask_u@example.test', 'StrongPass123!')
        _grant_all_tools_vip(env.app, user['id'])
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client, '/account/')

        with patch(
            'routes.tools.facebook_check_comment',
            side_effect=RuntimeError('INTERNAL_FB_PROXY=http://user:pass@1.2.3.4:8080'),
        ):
            r_chk = env.client.post(
                '/tools/api/check-cmt/check',
                json={'url': 'https://www.facebook.com/p?comment_id=1'},
                headers={'X-CSRFToken': csrf},
            )
            assert 'user:pass@1.2.3.4' not in r_chk.get_data(as_text=True)
            assert 'Traceback' not in r_chk.get_data(as_text=True)

            r_sent = env.client.post(
                '/tools/api/check-cmt/sentlink',
                json={'url': 'https://www.facebook.com/p?comment_id=1'},
                headers={'X-CSRFToken': csrf},
            )
            assert 'user:pass@1.2.3.4' not in r_sent.get_data(as_text=True)
            assert 'Traceback' not in r_sent.get_data(as_text=True)

        with patch('routes.tools.check_single_uid_live', side_effect=RuntimeError('INTERNAL_SOCK_ERR=/tmp/k.pem')):
            r_tok = env.client.post(
                '/tools/api/get-cookie-token',
                json={'input_str': '10001|Pass123!'},
                headers={'X-CSRFToken': csrf},
            )
            assert '/tmp/k.pem' not in r_tok.get_data(as_text=True)
            assert 'Traceback' not in r_tok.get_data(as_text=True)


def test_f11_t2_json_parse_error_and_missing_body_no_werkzeug_leak():
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'bad_json_u', 'bad_json_u@example.test', 'StrongPass123!')
        _grant_all_tools_vip(env.app, user['id'])

        # Unauthenticated stateless API route
        r_unauth = env.client.post('/api/auth/login', data=b'{broken_json', content_type='application/json')
        assert r_unauth.status_code == 400
        assert 'Traceback' not in r_unauth.get_data(as_text=True)
        assert 'werkzeug' not in r_unauth.get_data(as_text=True).lower()

        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client, '/account/')

        for path in ('/api/orders', '/tools/chat-ai', '/tools/solve-captcha', '/tools/weather-hourly'):
            r = env.client.post(
                path,
                data=b'{broken_json',
                content_type='application/json',
                headers={'X-CSRFToken': csrf},
            )
            assert r.status_code == 400
            txt = r.get_data(as_text=True)
            assert 'Traceback' not in txt
            assert 'werkzeug' not in txt.lower()


def test_f11_t2_public_health_and_error_responses_never_expose_env_or_secret_key():
    canary = 'e2e-canary-secret-value-987654'
    with IsolatedShopApp(env_overrides={'SECRET_KEY': canary}) as env:
        for resp in (
            env.client.get('/health/ready'),
            env.client.get('/404-missing-path'),
            env.client.post('/api/orders', json={'product_id': 1, 'quantity': 1}),
        ):
            txt = resp.get_data(as_text=True)
            assert canary not in txt
            assert 'e2e_test.db' not in txt
            assert canary not in str(resp.headers)


def test_f11_t2_comment_console_error_handler_masks_exception():
    with IsolatedShopApp(config_overrides={'PROPAGATE_EXCEPTIONS': False}) as env:
        user = seed_user(env.app, 'cc_err_u', 'cc_err_u@example.test', 'StrongPass123!')
        _grant_all_tools_vip(env.app, user['id'])
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client, '/account/')

        try:
            with patch('appcmt.validate_comment_tokens', side_effect=RuntimeError('SECRET_CMT_INTERNAL=/app/config_cmt.json')):
                r_chk = env.client.post(
                    '/check_tokens',
                    json={'tokens': 'EAAAA00000000000000000001'},
                    headers={'X-CSRFToken': csrf},
                )
                assert r_chk.status_code in (400, 500)
                chk_txt = r_chk.get_data(as_text=True)
                assert 'SECRET_CMT_INTERNAL' not in chk_txt
                assert 'config_cmt.json' not in chk_txt
                assert 'Traceback' not in chk_txt

            with patch('appcmt.validate_comment_tokens', side_effect=RuntimeError('SECRET_CMT_INTERNAL=/app/config_cmt.json')):
                r_st = env.client.post(
                    '/start',
                    json={'tokens': 'EAAAA00000000000000000001', 'post_ids': '100001', 'fixed': 'hi', 'use_proxy': False},
                    headers={'X-CSRFToken': csrf},
                )
                assert r_st.status_code in (400, 500)
                st_txt = r_st.get_data(as_text=True)
                assert 'SECRET_CMT_INTERNAL' not in st_txt
                assert 'config_cmt.json' not in st_txt
                assert 'Traceback' not in st_txt
        finally:
            _cleanup_comment_console_user(env.app, user['id'])


# =============================================================================
# F12 — Security Headers & SSRF Prevention (8 Tier 1 + 8 Tier 2 = 16 tests)
# =============================================================================


def test_f12_t1_security_headers_present_on_html_json_and_error_responses():
    with IsolatedShopApp() as env:
        responses = [
            env.client.get('/'),
            env.client.get('/auth/login'),
            env.client.get('/api/products'),
            env.client.get('/nonexistent-404'),
            env.client.post('/auth/login', data={'username': 'a', 'password': 'b'}),  # 400 CSRF
            env.client.get('/tools/'),
        ]
        for r in responses:
            assert r.headers.get('X-Content-Type-Options') == 'nosniff'
            assert r.headers.get('X-Frame-Options') == 'SAMEORIGIN'
            assert r.headers.get('Referrer-Policy') == 'strict-origin-when-cross-origin'
            perm = r.headers.get('Permissions-Policy', '')
            for feat in ('camera=()', 'microphone=()', 'geolocation=()', 'payment=()'):
                assert feat in perm
            assert r.headers.get('Cross-Origin-Opener-Policy') == 'same-origin'
            csp = r.headers.get('Content-Security-Policy', '')
            for directive in ("default-src 'self'", "frame-ancestors 'self'", "object-src 'none'", "base-uri 'self'", "form-action 'self'"):
                assert directive in csp
            assert 'Server-Timing' not in r.headers


def test_f12_t1_hsts_and_server_timing_trust_boundaries():
    with IsolatedShopApp(env_overrides={'TRUST_PROXY_HEADERS': '1', 'TRUSTED_PROXY_CIDRS': '127.0.0.1/32'}) as env:
        # Untrusted peer spoofing X-Forwarded-Proto: https must NOT emit HSTS
        r_untrusted = env.client.get(
            '/auth/login',
            headers={'X-Forwarded-Proto': 'https'},
            environ_base={'REMOTE_ADDR': '198.51.100.10'},
        )
        assert 'Strict-Transport-Security' not in r_untrusted.headers
        assert 'Server-Timing' not in r_untrusted.headers

        # Trusted peer with X-Forwarded-Proto: https emits HSTS
        r_trusted = env.client.get(
            '/auth/login',
            headers={'X-Forwarded-Proto': 'https'},
            environ_base={'REMOTE_ADDR': '127.0.0.1'},
        )
        assert 'max-age=31536000' in r_trusted.headers.get('Strict-Transport-Security', '')

    with IsolatedShopApp(env_overrides={'ENABLE_SERVER_TIMING': '1'}) as env_st:
        r_st = env_st.client.get('/auth/login')
        assert 'Server-Timing' in r_st.headers


def test_f12_t1_check_cmt_blocks_private_and_metadata_ssrf_ips_before_network():
    ssrf_urls = (
        'http://127.0.0.1:8080/admin?comment_id=1',
        'http://169.254.169.254/latest/meta-data/?comment_id=1',
        'http://10.0.0.1/secret?comment_id=1',
        'http://[::1]:5000/?comment_id=1',
    )
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'ssrf_cmt_u', 'ssrf_cmt_u@example.test', 'StrongPass123!')
        _grant_all_tools_vip(env.app, user['id'])
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client, '/account/')

        called_urls: list[str] = []

        def _trap_request(self, method, url, *args, **kwargs):
            called_urls.append(str(url))
            if any(h in str(url) for h in ('127.0.0.1', '169.254.169.254', '10.0.0.1', '[::1]')):
                raise AssertionError(f'SSRF outbound request attempted to {url!r}')
            return _make_mock_http_response(status_code=200, body=b'<html></html>')

        with (
            patch('requests.Session.request', new=_trap_request),
            patch('requests.adapters.HTTPAdapter.send', side_effect=AssertionError('HTTPAdapter.send must not execute')),
            patch('socket.getaddrinfo', return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('157.240.1.35', 443))]),
        ):
            for u in ssrf_urls:
                for ep in ('/tools/api/check-cmt/check', '/tools/api/check-cmt/sentlink', '/tools/api/check-cmt/check-batch'):
                    r = env.client.post(ep, json={'url': u}, headers={'X-CSRFToken': csrf})
                    assert r.status_code in (200, 400, 403, 422)
        assert not any(
            any(h in cu for h in ('127.0.0.1', '169.254.169.254', '10.0.0.1', '[::1]'))
            for cu in called_urls
        )


def test_f12_t1_comment_console_start_and_download_image_url_block_ssrf():
    import appcmt

    ssrf_imgs = (
        'http://127.0.0.1:8000/secret.png',
        'http://169.254.169.254/latest/meta-data/',
        'http://10.0.0.1/internal.png',
        'http://[::1]:8080/x.png',
    )
    with IsolatedShopApp() as env:
        with _isolated_upload_dirs(env):
            user = seed_user(env.app, 'ssrf_cc_u', 'ssrf_cc_u@example.test', 'StrongPass123!')
            _grant_all_tools_vip(env.app, user['id'])
            assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
            csrf = get_csrf_token(env.client, '/account/')

            net_called: list[str] = []
            validate_called: list[bool] = []

            def _forbid_net(*args, **kwargs):
                net_called.append(str(args[:2]))
                raise AssertionError(f'SSRF outbound HTTP call attempted: {args}')

            def _forbid_validate(*args, **kwargs):
                validate_called.append(True)
                raise AssertionError('validate_comment_tokens must not run')

            try:
                with (
                    patch('appcmt.validate_comment_tokens', side_effect=_forbid_validate),
                    patch('requests.get', side_effect=_forbid_net),
                    patch('requests.Session.request', side_effect=_forbid_net),
                    patch('requests.adapters.HTTPAdapter.send', side_effect=_forbid_net),
                ):
                    for bad_url in ssrf_imgs:
                        path, err = appcmt.download_image_url(bad_url)
                        assert path is None and err, f'download_image_url allowed SSRF URL {bad_url!r}'

                        r = env.client.post(
                            '/start',
                            json={
                                'tokens': 'EAAAA00000000000000000001',
                                'post_ids': '1000001',
                                'fixed': 'hello',
                                'use_proxy': False,
                                'use_image': True,
                                'image_path': bad_url,
                            },
                            headers={'X-CSRFToken': csrf},
                        )
                        assert r.status_code in (400, 403) or (r.get_json() or {}).get('ok') is False, (
                            f'/start accepted SSRF image_path {bad_url!r}'
                        )
                assert not net_called, f'download_image_url attempted outbound SSRF calls: {net_called}'
                assert not validate_called, '/start accepted SSRF image_path and proceeded to validate_comment_tokens'
            finally:
                _cleanup_comment_console_user(env.app, user['id'])


def test_f12_t1_proxy_inputs_block_loopback_private_and_metadata_ips():
    bad_proxies = ('127.0.0.1:8080', 'http://169.254.169.254:80', '10.0.0.1:3128', 'http://[::1]:8080')
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'ssrf_prx_u', 'ssrf_prx_u@example.test', 'StrongPass123!')
        _grant_all_tools_vip(env.app, user['id'])
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client, '/account/')

        validate_called: list[bool] = []
        net_called: list[str] = []

        def _forbid_validate(*args, **kwargs):
            validate_called.append(True)
            raise AssertionError('Must reject internal proxy before token check')

        def _forbid_net(*args, **kwargs):
            net_called.append(str(args[:2]))
            raise AssertionError(f'Outbound call with internal proxy must not run: {args}')

        try:
            with (
                patch('appcmt.validate_comment_tokens', side_effect=_forbid_validate),
                patch('routes.tools.check_single_uid_live', return_value='live'),
                patch('requests.Session.request', side_effect=_forbid_net),
                patch('requests.get', side_effect=_forbid_net),
                patch('requests.post', side_effect=_forbid_net),
            ):
                for prx in bad_proxies:
                    r_st = env.client.post(
                        '/start',
                        json={
                            'tokens': 'EAAAA00000000000000000001',
                            'post_ids': '1000001',
                            'fixed': 'hello',
                            'use_proxy': True,
                            'proxy_mode': 'static',
                            'proxy_keys': prx,
                        },
                        headers={'X-CSRFToken': csrf},
                    )
                    assert r_st.status_code in (400, 403) or (r_st.get_json() or {}).get('ok') is False, (
                        f'/start accepted internal proxy {prx!r}'
                    )

                    r_gt = env.client.post(
                        '/tools/api/get-cookie-token',
                        json={'input_str': '10001|Pass123!', 'proxy': prx},
                        headers={'X-CSRFToken': csrf},
                    )
                    assert r_gt.status_code == 400 and (r_gt.get_json() or {}).get('success') is False, (
                        f'/tools/api/get-cookie-token accepted internal proxy {prx!r}'
                    )
            assert not validate_called, '/start accepted internal proxy before token check'
            assert not net_called, f'Internal proxy caused outbound network calls: {net_called}'
        finally:
            _cleanup_comment_console_user(env.app, user['id'])


def test_f12_t1_ssrf_blocks_non_http_schemes_file_and_gopher():
    import appcmt
    from utils.url_safety import validate_external_url

    bad_schemes = (
        'file:///etc/passwd?comment_id=1',
        'gopher://127.0.0.1:6379/?comment_id=1',
        'ftp://127.0.0.1/a?comment_id=1',
        'javascript:alert(1)?comment_id=1',
    )
    for u in bad_schemes:
        ok, _reason = validate_external_url(u)
        assert ok is False

    with IsolatedShopApp() as env:
        with _isolated_upload_dirs(env):
            user = seed_user(env.app, 'ssrf_sch_u', 'ssrf_sch_u@example.test', 'StrongPass123!')
            _grant_all_tools_vip(env.app, user['id'])
            assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
            csrf = get_csrf_token(env.client, '/account/')

            bad_calls: list[str] = []

            def _forbid_net(self_or_url, *args, **kwargs):
                url_s = str(args[1] if len(args) > 1 else (args[0] if args else self_or_url))
                if not url_s.startswith('https://www.facebook.com/'):
                    bad_calls.append(url_s)
                    raise AssertionError(f'Non-HTTP scheme SSRF attempted outbound call: {url_s!r}')
                return _make_mock_http_response(status_code=200, body=b'<html></html>')

            def _forbid_get(url, *args, **kwargs):
                bad_calls.append(str(url))
                raise AssertionError('requests.get must not run')

            try:
                with (
                    patch('requests.Session.request', new=_forbid_net),
                    patch('requests.get', side_effect=_forbid_get),
                    patch('requests.adapters.HTTPAdapter.send', side_effect=AssertionError('HTTPAdapter.send must not run')),
                ):
                    for u in bad_schemes:
                        path, err = appcmt.download_image_url(u)
                        assert path is None and err

                        r = env.client.post('/tools/api/check-cmt/check', json={'url': u}, headers={'X-CSRFToken': csrf})
                        assert r.status_code in (200, 400, 403, 422)
                assert not bad_calls, f'Non-HTTP scheme SSRF attempted outbound calls: {bad_calls}'
            finally:
                _cleanup_comment_console_user(env.app, user['id'])


def test_f12_t1_ssrf_blocks_dns_rebinding_resolving_to_private_ip():
    import appcmt
    from utils.url_safety import safe_request

    def _fake_getaddrinfo(host, port, *args, **kwargs):
        host_s = str(host).lower()
        if 'www.facebook.com' in host_s:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('157.240.1.35', 443))]
        if 'rebind.facebook.com' in host_s:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.0.1', 443))]
        if 'rebind.example.com' in host_s:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('169.254.169.254', 443))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', 443))]

    with IsolatedShopApp() as env:
        with _isolated_upload_dirs(env):
            user = seed_user(env.app, 'ssrf_dns_u', 'ssrf_dns_u@example.test', 'StrongPass123!')
            _grant_all_tools_vip(env.app, user['id'])
            assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
            csrf = get_csrf_token(env.client, '/account/')

            rebind_calls: list[str] = []

            def _forbid_rebind(self, method, url, *args, **kwargs):
                if 'rebind.' in str(url):
                    rebind_calls.append(str(url))
                    raise AssertionError(f'DNS rebinding target {url!r} was requested before DNS check!')
                return _make_mock_http_response(status_code=200, body=b'<html></html>')

            def _forbid_get(url, *args, **kwargs):
                rebind_calls.append(str(url))
                raise AssertionError('DNS rebinding target requested via requests.get')

            with (
                patch('socket.getaddrinfo', side_effect=_fake_getaddrinfo),
                patch('requests.Session.request', new=_forbid_rebind),
                patch('requests.get', side_effect=_forbid_get),
                patch('requests.adapters.HTTPAdapter.send', side_effect=AssertionError('HTTPAdapter.send must not execute')),
            ):
                with pytest.raises(ValueError):
                    safe_request('GET', 'https://rebind.example.com/a.png')

                p, err = appcmt.download_image_url('https://rebind.example.com/a.png')
                assert p is None and err

                r = env.client.post(
                    '/tools/api/check-cmt/check',
                    json={'url': 'https://rebind.facebook.com/p?comment_id=1'},
                    headers={'X-CSRFToken': csrf},
                )
                assert r.status_code in (200, 400, 403, 422)
            assert not rebind_calls, f'DNS rebinding targets were requested: {rebind_calls}'


def test_f12_t1_ssrf_blocks_http_302_redirect_to_internal_ip():
    import appcmt
    from utils.url_safety import safe_request

    def _fake_getaddrinfo(host, port, *args, **kwargs):
        host_s = str(host).lower()
        if '127.0.0.1' in host_s:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.0.1', 8080))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('157.240.1.35', 443))]

    bypass_calls: list[str] = []

    def _redirect_trap(url, *args, **kwargs):
        url_s = str(url)
        if '127.0.0.1' in url_s:
            bypass_calls.append(f'followed:{url_s}')
            raise AssertionError(f'Redirect to internal IP {url_s!r} was followed!')
        if kwargs.get('allow_redirects') is True and 'cdn.example.com' in url_s:
            bypass_calls.append(f'allow_redirects_true:{url_s}')
            raise AssertionError('allow_redirects=True allows blind redirect to internal IP!')
        return _make_mock_http_response(
            status_code=302,
            headers={'Location': 'http://127.0.0.1:8080/internal-secret'},
        )

    def _sess_redirect_trap(self, method, url, *args, **kwargs):
        return _redirect_trap(url, *args, **kwargs)

    with IsolatedShopApp() as env:
        with _isolated_upload_dirs(env):
            user = seed_user(env.app, 'ssrf_302_u', 'ssrf_302_u@example.test', 'StrongPass123!')
            _grant_all_tools_vip(env.app, user['id'])
            assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
            csrf = get_csrf_token(env.client, '/account/')

            with (
                patch('socket.getaddrinfo', side_effect=_fake_getaddrinfo),
                patch('requests.Session.request', new=_sess_redirect_trap),
                patch('requests.get', side_effect=_redirect_trap),
                patch('requests.adapters.HTTPAdapter.send', side_effect=AssertionError('HTTPAdapter.send must not follow redirect')),
            ):
                with pytest.raises(ValueError):
                    safe_request('GET', 'https://cdn.example.com/a.png')

                p, err = appcmt.download_image_url('https://cdn.example.com/a.png')
                assert p is None and err

                r = env.client.post(
                    '/tools/api/check-cmt/check',
                    json={'url': 'https://www.facebook.com/permalink.php?story_fbid=1&id=2&comment_id=1'},
                    headers={'X-CSRFToken': csrf},
                )
                assert r.status_code in (200, 400, 403, 422)
            assert not bypass_calls, f'Redirect SSRF check bypassed: {bypass_calls}'


def test_f12_t2_ssrf_blocks_obfuscated_ip_literals_decimal_hex_octal_ipv6_mapped():
    import appcmt

    obfuscated_hosts = ('2130706433', '0x7f000001', '0177.0.0.1', '[::ffff:127.0.0.1]', '0.0.0.0', '100.64.0.1')
    with IsolatedShopApp() as env:
        with _isolated_upload_dirs(env):
            user = seed_user(env.app, 'ssrf_obf_u', 'ssrf_obf_u@example.test', 'StrongPass123!')
            _grant_all_tools_vip(env.app, user['id'])
            assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
            csrf = get_csrf_token(env.client, '/account/')

            obf_calls: list[str] = []
            validate_called: list[bool] = []

            def _trap_sess(self, method, url, *args, **kwargs):
                if any(h in str(url) for h in obfuscated_hosts):
                    obf_calls.append(str(url))
                    raise AssertionError(f'Obfuscated SSRF target {url!r} attempted outbound call')
                return _make_mock_http_response(status_code=200, body=b'<html></html>')

            def _trap_get(url, *args, **kwargs):
                obf_calls.append(str(url))
                raise AssertionError('Obfuscated SSRF URL reached requests.get')

            def _trap_validate(*args, **kwargs):
                validate_called.append(True)
                raise AssertionError('Must reject obfuscated proxy/image before token check')

            try:
                with (
                    patch('appcmt.validate_comment_tokens', side_effect=_trap_validate),
                    patch('requests.Session.request', new=_trap_sess),
                    patch('requests.get', side_effect=_trap_get),
                    patch('requests.adapters.HTTPAdapter.send', side_effect=AssertionError('HTTPAdapter.send must not execute')),
                ):
                    for host in obfuscated_hosts:
                        p, err = appcmt.download_image_url(f'http://{host}/a.png')
                        assert p is None and err

                        r_chk = env.client.post(
                            '/tools/api/check-cmt/check',
                            json={'url': f'http://{host}/?comment_id=1'},
                            headers={'X-CSRFToken': csrf},
                        )
                        assert r_chk.status_code in (200, 400, 403, 422)

                        r_st = env.client.post(
                            '/start',
                            json={
                                'tokens': 'EAAAA00000000000000000001',
                                'post_ids': '1000001',
                                'fixed': 'hi',
                                'use_proxy': True,
                                'proxy_mode': 'static',
                                'proxy_keys': f'{host}:8080',
                            },
                            headers={'X-CSRFToken': csrf},
                        )
                        assert r_st.status_code in (400, 403) or (r_st.get_json() or {}).get('ok') is False
                assert not obf_calls, f'Obfuscated SSRF targets made outbound calls: {obf_calls}'
                assert not validate_called, '/start accepted obfuscated internal proxy'
            finally:
                _cleanup_comment_console_user(env.app, user['id'])


def test_f12_t2_ssrf_blocks_userinfo_credential_smuggling_and_backslash_urls():
    import appcmt

    smuggled = (
        'https://www.facebook.com@127.0.0.1/?comment_id=1',
        'https://127.0.0.1\\@www.facebook.com/?comment_id=1',
        'http://localhost.localdomain/?comment_id=1',
        'http://metadata.internal/?comment_id=1',
    )
    with IsolatedShopApp() as env:
        with _isolated_upload_dirs(env):
            user = seed_user(env.app, 'ssrf_smug_u', 'ssrf_smug_u@example.test', 'StrongPass123!')
            _grant_all_tools_vip(env.app, user['id'])
            assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
            csrf = get_csrf_token(env.client, '/account/')

            smug_calls: list[str] = []

            def _trap_sess(self, method, url, *args, **kwargs):
                if any(m in str(url) for m in ('127.0.0.1', 'localhost.localdomain', 'metadata.internal')):
                    smug_calls.append(str(url))
                    raise AssertionError(f'Smuggled SSRF URL {url!r} attempted outbound call')
                return _make_mock_http_response(status_code=200, body=b'<html></html>')

            def _trap_get(url, *args, **kwargs):
                smug_calls.append(str(url))
                raise AssertionError('Smuggled SSRF URL reached requests.get')

            with (
                patch('requests.Session.request', new=_trap_sess),
                patch('requests.get', side_effect=_trap_get),
                patch('requests.adapters.HTTPAdapter.send', side_effect=AssertionError('HTTPAdapter.send must not execute')),
            ):
                for u in smuggled:
                    p, err = appcmt.download_image_url(u)
                    assert p is None and err
                    r = env.client.post('/tools/api/check-cmt/check', json={'url': u}, headers={'X-CSRFToken': csrf})
                    assert r.status_code in (200, 400, 403, 422)
            assert not smug_calls, f'Smuggled SSRF URLs made outbound calls: {smug_calls}'


def test_f12_t2_ssrf_blocks_non_facebook_external_hosts_on_check_cmt():
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'ssrf_fbhost_u', 'ssrf_fbhost_u@example.test', 'StrongPass123!')
        _grant_all_tools_vip(env.app, user['id'])
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client, '/account/')

        non_fb_calls: list[str] = []

        def _trap_non_fb(self, method, url, *args, **kwargs):
            if 'evil-attacker.example.com' in str(url):
                non_fb_calls.append(str(url))
                raise AssertionError('check-cmt fetched arbitrary non-facebook.com external domain!')
            return _make_mock_http_response(status_code=200, body=b'<html></html>')

        with (
            patch('socket.getaddrinfo', return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', 443))]),
            patch('requests.Session.request', new=_trap_non_fb),
            patch('requests.adapters.HTTPAdapter.send', side_effect=AssertionError('HTTPAdapter.send must not execute')),
        ):
            r = env.client.post(
                '/tools/api/check-cmt/check',
                json={'url': 'https://evil-attacker.example.com/?comment_id=1'},
                headers={'X-CSRFToken': csrf},
            )
            assert r.status_code in (200, 400, 403, 422)
        assert not non_fb_calls, f'check-cmt fetched non-facebook external domain: {non_fb_calls}'


def test_f12_t2_tls_verify_never_disabled_in_tools_and_appcmt():
    import appcmt
    from routes.tools import FacebookPasswordEncryptor

    observed_verify: list[object] = []

    def _verify_spy_get(url, *args, **kwargs):
        observed_verify.append(kwargs.get('verify', True))
        assert kwargs.get('verify', True) is not False, f'verify=False passed to requests.get({url!r})'
        return _make_mock_http_response(
            status_code=200,
            body=_TINY_VALID_PNG,
            headers={'content-type': 'image/png'},
            json_data={'public_key': 'k', 'key_id': '25', 'success': True},
        )

    def _verify_spy_sess(self, method, url, *args, **kwargs):
        observed_verify.append(kwargs.get('verify', True))
        assert kwargs.get('verify', True) is not False, f'verify=False passed to Session.request({url!r})'
        return _make_mock_http_response(
            status_code=200,
            body=_TINY_VALID_PNG,
            headers={'content-type': 'image/png'},
            json_data={'public_key': 'k', 'key_id': '25', 'success': True},
        )

    with IsolatedShopApp() as env:
        with _isolated_upload_dirs(env):
            with (
                patch('socket.getaddrinfo', return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', 443))]),
                patch('requests.get', side_effect=_verify_spy_get),
                patch('requests.Session.request', new=_verify_spy_sess),
            ):
                appcmt.download_image_url('https://cdn.example.com/pic.png')
                appcmt.kiot_api('/proxy/get', 'dummy-key')
                with env.app.app_context():
                    FacebookPasswordEncryptor.get_public_key()
            assert len(observed_verify) >= 3
            assert all(v is not False for v in observed_verify)


def test_f12_t2_live_waitress_security_headers_over_real_http():
    with IsolatedShopApp() as env:
        with LiveWaitressServer(env.app) as srv:
            for path in ('/', '/auth/login', '/api/products', '/static/css/style.css', '/missing-404'):
                status, hdrs, _ = _http_raw_request('127.0.0.1', srv.port, 'GET', path)
                assert status in (200, 401, 404)
                assert hdrs.get('x-content-type-options') == 'nosniff'
                assert hdrs.get('x-frame-options') == 'SAMEORIGIN'
                assert hdrs.get('referrer-policy') == 'strict-origin-when-cross-origin'
                assert 'camera=()' in hdrs.get('permissions-policy', '')
                assert hdrs.get('cross-origin-opener-policy') == 'same-origin'
                assert "default-src 'self'" in hdrs.get('content-security-policy', '')
                assert 'server-timing' not in hdrs


def test_f12_t2_sse_stream_headers_retain_security_headers_and_no_cache():
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'sse_hdr_u', 'sse_hdr_u@example.test', 'StrongPass123!')
        _grant_all_tools_vip(env.app, user['id'])
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client, '/account/')

        with (
            patch('socket.getaddrinfo', return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('157.240.1.35', 443))]),
            patch('requests.Session.request', return_value=_make_mock_http_response(status_code=200, body=b'<html></html>')),
        ):
            r = env.client.post(
                '/tools/api/check-cmt/check-batch',
                json={'url': 'https://www.facebook.com/p1?comment_id=1\nhttps://www.facebook.com/p2?comment_id=2'},
                headers={'X-CSRFToken': csrf},
            )
        assert r.status_code == 200
        assert 'text/event-stream' in r.headers.get('Content-Type', '')
        assert r.headers.get('X-Content-Type-Options') == 'nosniff'
        assert "default-src 'self'" in r.headers.get('Content-Security-Policy', '')
        assert r.headers.get('Cache-Control') == 'no-cache'
        assert r.headers.get('X-Accel-Buffering') == 'no'


def test_f12_t2_proxy_url_blocks_path_query_userinfo_and_invalid_ports():
    from utils.url_safety import validate_proxy_url

    bad_proxies = (
        'http://127.0.0.1:8080/path',
        'http://1.2.3.4:0',
        'http://1.2.3.4:70000',
        'ftp://1.2.3.4:21',
        'http://1.2.3.4:8080?x=1',
    )
    for prx in bad_proxies:
        ok, _reason = validate_proxy_url(prx)
        assert ok is False

    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'prx_edge_u', 'prx_edge_u@example.test', 'StrongPass123!')
        _grant_all_tools_vip(env.app, user['id'])
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client, '/account/')

        validate_called: list[bool] = []
        net_called: list[str] = []

        def _forbid_validate(*args, **kwargs):
            validate_called.append(True)
            raise AssertionError('Must reject invalid proxy')

        def _forbid(*args, **kwargs):
            net_called.append(str(args[:2]))
            raise AssertionError(f'Outbound call with invalid proxy must not execute: {args}')

        try:
            with (
                patch('appcmt.validate_comment_tokens', side_effect=_forbid_validate),
                patch('routes.tools.check_single_uid_live', return_value='live'),
                patch('requests.Session.request', side_effect=_forbid),
                patch('requests.get', side_effect=_forbid),
                patch('requests.post', side_effect=_forbid),
            ):
                for prx in bad_proxies:
                    r_st = env.client.post(
                        '/start',
                        json={
                            'tokens': 'EAAAA00000000000000000001',
                            'post_ids': '1000001',
                            'fixed': 'hi',
                            'use_proxy': True,
                            'proxy_mode': 'static',
                            'proxy_keys': prx,
                        },
                        headers={'X-CSRFToken': csrf},
                    )
                    assert r_st.status_code in (400, 403) or (r_st.get_json() or {}).get('ok') is False

                    r_gt = env.client.post(
                        '/tools/api/get-cookie-token',
                        json={'input_str': '10001|Pass123!', 'proxy': prx},
                        headers={'X-CSRFToken': csrf},
                    )
                    assert r_gt.status_code == 400 and (r_gt.get_json() or {}).get('success') is False
            assert not validate_called, '/start accepted invalid proxy before token check'
            assert not net_called, f'Invalid proxy caused outbound network calls: {net_called}'
        finally:
            _cleanup_comment_console_user(env.app, user['id'])


def test_f12_t2_redirect_chain_depth_limit_and_cross_origin_header_strip():
    from utils.url_safety import safe_request

    observed_hops: list[tuple[str, dict]] = []

    def _fake_session_request(self, method, url, *args, **kwargs):
        hdrs = dict(kwargs.get('headers') or {})
        observed_hops.append((str(url), hdrs))
        if 'a.example.com' in str(url):
            return _make_mock_http_response(
                status_code=302,
                headers={'Location': 'https://b.example.com/2'},
            )
        return _make_mock_http_response(status_code=200, body=b'ok')

    with (
        patch('socket.getaddrinfo', return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', 443))]),
        patch('requests.Session.request', new=_fake_session_request),
    ):
        with requests.Session() as sess:
            resp = safe_request(
                'GET',
                'https://a.example.com/1',
                session=sess,
                headers={'Authorization': 'Bearer secret', 'Cookie': 'sid=123', 'X-Safe': '1'},
            )
        assert resp.status_code == 200
        assert len(observed_hops) == 2
        hop2_headers = {k.lower(): v for k, v in observed_hops[1][1].items()}
        assert 'authorization' not in hop2_headers
        assert 'cookie' not in hop2_headers
        assert hop2_headers.get('x-safe') == '1'

    # >5 redirects raises TooManyRedirects
    hop_counter = [0]

    def _loop_request(self, method, url, *args, **kwargs):
        hop_counter[0] += 1
        return _make_mock_http_response(
            status_code=302,
            headers={'Location': f'https://a.example.com/{hop_counter[0]}'},
        )

    with (
        patch('socket.getaddrinfo', return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', 443))]),
        patch('requests.Session.request', new=_loop_request),
    ):
        with requests.Session() as sess:
            with pytest.raises(requests.TooManyRedirects):
                safe_request('GET', 'https://a.example.com/0', session=sess, max_redirects=5)
