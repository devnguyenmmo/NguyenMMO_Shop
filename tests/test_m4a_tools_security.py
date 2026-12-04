"""Milestone M4a security & DoS hardening tests for tools blueprint and templates.

All tests run strictly against isolated temporary SQLite databases and isolated
temporary UPLOAD_FOLDER directories. Never touches port 5000, PostgreSQL 55432,
or the live repository uploads/ directory.
"""

from __future__ import annotations

import base64
import gzip
import io
import os
from pathlib import Path
import re
import socket
import struct
import time
from unittest.mock import MagicMock, patch
import zlib

import pytest
import zstandard as zstd

from tests.security_e2e_helpers import (
    IsolatedShopApp,
    create_api_key_for_user,
    get_csrf_token,
    login_web_user,
    seed_user,
)

_TINY_PNG = base64.b64decode(
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII='
)

_TINY_JPEG = (
    b'\xff\xd8'
    + b'\xff\xe0\x00\x10JFIF\x00\x01\x01\x01\x00H\x00H\x00\x00'
    + b'\xff\xdb\x00C\x00' + (b'\x01' * 64)
    + b'\xff\xc0\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x11\x00'
    + b'\xff\xc4\x00\x1f\x00\x00\x01\x05\x01\x01\x01\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b'
    + b'\xff\xda\x00\x08\x01\x01\x00\x00?\x00\x7f\x00'
    + b'\xff\xd9'
)


def _grant_vip(app, user_id: int) -> None:
    from models import UserToolVip
    with app.app_context():
        UserToolVip.grant_or_extend(user_id, '__all__', 30, commit=True)


def _mock_http_response(*, status_code=200, body=b'<html></html>', headers=None, json_data=None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = dict(headers or {})
    resp.content = body
    resp.text = body.decode('utf-8', errors='replace') if len(body) < 1024 * 1024 else ''
    resp.cookies = {}
    if json_data is not None:
        resp.json.return_value = json_data
    else:
        resp.json.side_effect = ValueError('No JSON')

    def _iter_content(chunk_size=8192, decode_unicode=False):
        for i in range(0, len(body), chunk_size):
            yield body[i:i + chunk_size]

    resp.iter_content = _iter_content
    return resp


def test_m4a_upload_isolation_ownership_and_path_traversal():
    with IsolatedShopApp() as env:
        upload_dir = Path(env.temp_dir) / 'isolated_uploads'
        upload_dir.mkdir(parents=True, exist_ok=True)
        env.app.config['UPLOAD_FOLDER'] = str(upload_dir)

        u1 = seed_user(env.app, 'm4a_u1', 'm4a_u1@example.test', 'StrongPass123!')
        u2 = seed_user(env.app, 'm4a_u2', 'm4a_u2@example.test', 'StrongPass123!')
        _grant_vip(env.app, u1['id'])
        _grant_vip(env.app, u2['id'])

        c1 = env.app.test_client()
        assert login_web_user(c1, u1['username'], 'StrongPass123!').status_code == 302
        csrf1 = get_csrf_token(c1, '/account/')

        up = c1.post(
            '/tools/upload-image',
            data={'file': (io.BytesIO(_TINY_PNG), 'avatar.png')},
            content_type='multipart/form-data',
            headers={'X-CSRFToken': csrf1},
        )
        assert up.status_code == 200
        fname = (up.get_json() or {})['filename']
        assert re.fullmatch(rf'upload_{u1["id"]}_[0-9a-f]{{32}}\.png', fname)
        assert (upload_dir / fname).is_file()

        # User 2 cannot use User 1's uploaded file (cross-user IDOR)
        c2 = env.app.test_client()
        assert login_web_user(c2, u2['username'], 'StrongPass123!').status_code == 302
        csrf2 = get_csrf_token(c2, '/account/')
        with patch('routes.tools.FacebookAPI', side_effect=AssertionError('FacebookAPI must not run for unauthorized file')):
            r_cross = c2.post(
                '/tools/fb-change-avatar',
                json={'access_token': 'tok', 'image_path': fname},
                headers={'X-CSRFToken': csrf2},
            )
            assert r_cross.status_code == 403
            assert (r_cross.get_json() or {}).get('success') is False

            # User 1 cannot traverse or supply arbitrary local paths
            for bad_path in (
                '.env',
                'key_ai.txt',
                '../' + fname,
                '..\\' + fname,
                '/etc/passwd',
                str(upload_dir / fname),
            ):
                for ep in ('/tools/fb-change-avatar', '/tools/fb-change-cover'):
                    r_bad = c1.post(
                        ep,
                        json={'access_token': 'tok', 'image_path': bad_path},
                        headers={'X-CSRFToken': csrf1},
                    )
                    assert r_bad.status_code == 400
                    assert (r_bad.get_json() or {}).get('success') is False


def test_m4a_upload_magic_bytes_exif_strip_size_cap_and_cleanup():
    with IsolatedShopApp() as env:
        upload_dir = Path(env.temp_dir) / 'isolated_uploads'
        upload_dir.mkdir(parents=True, exist_ok=True)
        env.app.config['UPLOAD_FOLDER'] = str(upload_dir)

        user = seed_user(env.app, 'm4a_up', 'm4a_up@example.test', 'StrongPass123!')
        _grant_vip(env.app, user['id'])
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client, '/account/')

        # Stale file should be cleaned up on next upload
        stale_file = upload_dir / f'upload_{user["id"]}_{"a" * 32}.png'
        stale_file.write_bytes(_TINY_PNG)
        old_ts = time.time() - 7200
        os.utime(stale_file, (old_ts, old_ts))

        # Reject masqueraded HTML/SVG/GIF polyglot and pixel bomb
        ihdr_bomb = struct.pack('>IIBBBBB', 50000, 50000, 8, 2, 0, 0, 0)
        ihdr_crc = zlib.crc32(b'IHDR' + ihdr_bomb) & 0xFFFFFFFF
        iend_crc = zlib.crc32(b'IEND') & 0xFFFFFFFF
        pixel_bomb = (
            b'\x89PNG\r\n\x1a\n'
            + struct.pack('>I', len(ihdr_bomb)) + b'IHDR' + ihdr_bomb + struct.pack('>I', ihdr_crc)
            + struct.pack('>I', 0) + b'IEND' + struct.pack('>I', iend_crc)
        )
        for bad_name, bad_bytes in (
            ('evil.png', b'<html><script>alert(1)</script></html>'),
            ('evil.svg', b'<svg onload=alert(1)></svg>'),
            ('mismatch.jpg', _TINY_PNG),
            ('poly.gif', b'GIF89a<html><script>alert(1)</script></html>'),
            ('bomb.png', pixel_bomb),
            ('evil.png\x00.php', _TINY_PNG),
        ):
            r = env.client.post(
                '/tools/upload-image',
                data={'file': (io.BytesIO(bad_bytes), bad_name)},
                content_type='multipart/form-data',
                headers={'X-CSRFToken': csrf},
            )
            assert r.status_code == 400, f'Expected 400 for {bad_name!r}, got {r.status_code}'

        # Reject > 5MB
        over_5mb = _TINY_PNG + (b'\x00' * (5 * 1024 * 1024 + 10))
        r_big = env.client.post(
            '/tools/upload-image',
            data={'file': (io.BytesIO(over_5mb), 'big.png')},
            content_type='multipart/form-data',
            headers={'X-CSRFToken': csrf},
        )
        assert r_big.status_code == 413

        # JPEG with EXIF APP1 segment gets stripped cleanly
        exif_payload = b'Exif\x00\x00SECRET_GPS_COORD'
        app1 = b'\xff\xe1' + struct.pack('>H', len(exif_payload) + 2) + exif_payload
        exif_jpg = _TINY_JPEG[:2] + app1 + _TINY_JPEG[2:]
        r_ok = env.client.post(
            '/tools/upload-image',
            data={'file': (io.BytesIO(exif_jpg), 'photo.jpg')},
            content_type='multipart/form-data',
            headers={'X-CSRFToken': csrf},
        )
        assert r_ok.status_code == 200
        saved_name = (r_ok.get_json() or {})['filename']
        saved_bytes = (upload_dir / saved_name).read_bytes()
        assert b'SECRET_GPS_COORD' not in saved_bytes
        assert not stale_file.exists()


def test_m4a_ssrf_proxy_safety_and_no_verify_false():
    import routes.facebook_api as fb_api_mod
    import routes.tools as tools_mod

    tools_src = Path(tools_mod.__file__).read_text(encoding='utf-8')
    fb_src = Path(fb_api_mod.__file__).read_text(encoding='utf-8')
    assert 'verify=False' not in tools_src
    assert 'verify = False' not in tools_src
    assert 'verify=False' not in fb_src
    assert 'disable_warnings' not in tools_src
    assert 'disable_warnings' not in fb_src

    for bad_proxy in ('127.0.0.1:8080', 'http://169.254.169.254:80', '10.0.0.1:3128', 'http://[::1]:8080'):
        with pytest.raises(ValueError):
            tools_mod._normalize_proxy_config(bad_proxy)

    with patch('requests.Session.request', side_effect=AssertionError('SSRF must not reach Session.request')):
        for bad_url in (
            'http://127.0.0.1:8080/?comment_id=1',
            'http://169.254.169.254/latest/meta-data/?comment_id=1',
            'https://evil.example.com/?comment_id=1',
            'file:///etc/passwd?comment_id=1',
        ):
            res = tools_mod._check_cmt_check_comment(bad_url)
            assert 'error' in res


def test_m4a_decompression_bomb_caps_and_regex_linear_time():
    import routes.tools as tools_mod

    zstd_bomb = zstd.ZstdCompressor(level=3).compress(b'A' * (25 * 1024 * 1024))
    gzip_bomb = gzip.compress(b'B' * (25 * 1024 * 1024))
    zlib_bomb = zlib.compress(b'C' * (25 * 1024 * 1024))

    for enc, bomb in (('zstd', zstd_bomb), ('gzip', gzip_bomb), ('deflate', zlib_bomb)):
        fake_resp = _mock_http_response(body=bomb, headers={'Content-Encoding': enc})
        with pytest.raises(ValueError):
            tools_mod._check_cmt_decode_json_response(fake_resp)
        with pytest.raises(ValueError):
            tools_mod._check_cmt_decode_response_bytes(bomb, enc, fake_resp)

    # Adversarial HTML with repeated creation_time and no matching comment_id completes quickly
    adversarial = ('"creation_time":1700000000,' * 20000) + 'tail'
    t0 = time.monotonic()
    data = tools_mod._check_cmt_extract_comment_data(adversarial, '999999999999')
    assert time.monotonic() - t0 < 1.0
    assert data['creation_time'] is not None


def test_m4a_secrets_bounds_auth_and_error_masking():
    import routes.tools as tools_mod

    tools_src = Path(tools_mod.__file__).read_text(encoding='utf-8')
    for literal in (
        'K30be6b52dde4458883a81ffcc4b06e9d',
        'cfe308225fdb5ae2825222f4deb16744',
        'levandung4530490@gmail.com',
        '3563871556260',
        'C:/Users/ADMIN/.claude/settings.json',
    ):
        assert literal not in tools_src, f'Hardcoded secret/path literal {literal!r} still in routes/tools.py'

    assert tools_mod._CHECK_CMT_EXECUTOR._max_workers == 16

    with IsolatedShopApp(env_overrides={'ANTHROPIC_AUTH_TOKEN': 'sk-ant-test-secret'}) as env:
        user = seed_user(env.app, 'm4a_sec_u', 'm4a_sec_u@example.test', 'StrongPass123!')
        _grant_vip(env.app, user['id'])

        # 7 handlers must reject unauthenticated callers (401/302, never 200/500)
        for method, path in (
            ('GET', '/tools/facebook-groups'),
            ('POST', '/tools/facebook-groups'),
            ('POST', '/tools/fb-upload-post'),
            ('POST', '/tools/fb-comment-post'),
            ('POST', '/tools/fb-update-birthday'),
            ('POST', '/tools/fb-send-friend-request'),
            ('POST', '/tools/fb-update-privacy'),
            ('GET', '/tools/weather'),
        ):
            r_unauth = env.client.open(path, method=method, follow_redirects=False)
            assert r_unauth.status_code in (302, 401), f'Unauth {method} {path} returned {r_unauth.status_code}'

        # Bearer token resolved once in _enforce_csrf -> _enforce_tools_access does NOT call resolve_request_user()
        raw_key = create_api_key_for_user(env.app, user['id'], name='m4a-bearer')
        with patch('routes.tools.resolve_request_user', side_effect=AssertionError('Redundant resolve_request_user call!')):
            r_bearer = env.client.get(
                '/tools/api/get-cookie-token/history',
                headers={'Authorization': f'Bearer {raw_key}'},
            )
            assert r_bearer.status_code == 200

        # Login web client for remaining tests
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client, '/account/')

        # getauth-login max 5 lines + stderr masking
        lines_6 = '\n'.join(f'u{i}@outlook.com|Pass123!' for i in range(6))
        r_ga6 = env.client.post('/tools/api/getauth-login', json={'line': lines_6}, headers={'X-CSRFToken': csrf})
        assert r_ga6.status_code == 400

        fake_proc = MagicMock(returncode=1, stdout='', stderr='Traceback SECRET_STDERR_PATH=/root/secret')
        with patch('routes.tools.subprocess.run', return_value=fake_proc):
            r_ga_err = env.client.post(
                '/tools/api/getauth-login',
                json={'line': 'a@outlook.com|Pass123!'},
                headers={'X-CSRFToken': csrf},
            )
        assert r_ga_err.status_code == 200
        assert 'SECRET_STDERR_PATH' not in r_ga_err.get_data(as_text=True)

        # chat-ai bounds (8000 chars, 20 history turns)
        assert env.client.post(
            '/tools/chat-ai',
            json={'message': 'x' * 8001},
            headers={'X-CSRFToken': csrf},
        ).status_code == 400
        assert env.client.post(
            '/tools/chat-ai',
            json={'message': 'hi', 'history': [{'role': 'user', 'content': 'a'}] * 21},
            headers={'X-CSRFToken': csrf},
        ).status_code == 400

        # check-cmt max 50 URLs
        urls_51 = '\n'.join(f'https://www.facebook.com/p?comment_id={i}' for i in range(51))
        assert env.client.post(
            '/tools/api/check-cmt/sentlink',
            json={'url': urls_51},
            headers={'X-CSRFToken': csrf},
        ).status_code == 400
        assert env.client.post(
            '/tools/api/check-cmt/check-batch',
            json={'url': urls_51},
            headers={'X-CSRFToken': csrf},
        ).status_code == 400

        # Masking str(e) on forced exceptions across Facebook & tool endpoints
        with patch('routes.tools.FacebookAPI', side_effect=RuntimeError('SECRET_FB_TOKEN_XYZ')):
            for ep, payload in (
                ('/tools/fb-change-name', {'access_token': 't', 'first_name': 'A'}),
                ('/tools/fb-get-friends', {'access_token': 't'}),
                ('/tools/fb-upload-post', {'access_token': 't', 'caption': 'hi'}),
                ('/tools/fb-comment-post', {'access_token': 't', 'post_id': '1', 'comment_text': 'hi'}),
                ('/tools/fb-update-birthday', {'access_token': 't', 'day': 1, 'month': 1, 'year': 2000}),
                ('/tools/fb-send-friend-request', {'access_token': 't', 'user_id': '1'}),
                ('/tools/fb-update-privacy', {'access_token': 't', 'post_id': '1', 'privacy_option': 'ONLY_ME'}),
            ):
                r_err = env.client.post(ep, json=payload, headers={'X-CSRFToken': csrf})
                assert r_err.status_code == 500
                assert 'SECRET_FB_TOKEN_XYZ' not in r_err.get_data(as_text=True)

        with patch('routes.tools.FacebookJoinedGroups', side_effect=RuntimeError('SECRET_GRP_ERR')):
            r_grp = env.client.post(
                '/tools/facebook-groups',
                json={'access_token': 't', 'uid': '1'},
                headers={'X-CSRFToken': csrf},
            )
            assert r_grp.status_code == 500
            assert 'SECRET_GRP_ERR' not in r_grp.get_data(as_text=True)

        with patch('routes.tools.safe_request', side_effect=RuntimeError('SECRET_AVATAR_ERR')):
            r_av = env.client.get('/tools/random-avatar')
            assert r_av.status_code == 500
            assert 'SECRET_AVATAR_ERR' not in r_av.get_data(as_text=True)


def test_m4a_expensive_tool_rate_limit_and_templates_xss_csrf():
    with IsolatedShopApp() as env:
        user = seed_user(env.app, 'm4a_rl_u', 'm4a_rl_u@example.test', 'StrongPass123!')
        _grant_vip(env.app, user['id'])
        assert login_web_user(env.client, user['username'], 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client, '/account/')

        # Upload endpoint uses tight 'uploads' preset (15/60s) -> 429 + Retry-After
        hit_429 = None
        for _ in range(20):
            r = env.client.post(
                '/tools/upload-image',
                data={},
                content_type='multipart/form-data',
                headers={'X-CSRFToken': csrf},
            )
            if r.status_code == 429:
                hit_429 = r
                break
        assert hit_429 is not None
        assert int(hit_429.headers.get('Retry-After', '0')) >= 1

        # Rendered tool templates contain safeHttpUrl / escaped sinks & X-CSRFToken headers
        for route_path in ('/tools/check-cmt', '/tools/binh-luan', '/tools/fb-comment', '/tools/get-cookie-token'):
            html = env.client.get(route_path).get_data(as_text=True)
            assert 'X-CSRFToken' in html, f'{route_path} missing X-CSRFToken in fetch() calls'

        check_html = env.client.get('/tools/check-cmt').get_data(as_text=True)
        assert 'safeHttpUrl(' in check_html
        assert 'href="${escapeHtml(item.url' not in check_html

        bl_html = env.client.get('/tools/binh-luan').get_data(as_text=True)
        assert 'safeHttpUrl(' in bl_html
        assert 'href="${escapeHtml(url)}"' not in bl_html
        assert '<span>${message}</span>' not in bl_html

        fb_html = env.client.get('/tools/fb-comment').get_data(as_text=True)
        assert '${data.message' not in fb_html
        assert '${error.message' not in fb_html

        tok_html = env.client.get('/tools/get-cookie-token').get_data(as_text=True)
        assert '<span class="token-label">${label}</span>' not in tok_html
        assert "copyToClipboard('${id}')" not in tok_html
