"""Opaque-box E2E tests for DoS & DDoS resilience (Milestone M_E1: F1, F2, F3).

Covers:
- F1: Trusted Proxy & IP Extraction (7 Tier 1 + 7 Tier 2 = 14 tests)
- F2: Rate Limiting & Burst Protection (9 Tier 1 + 7 Tier 2 = 16 tests)
- F3: Payload, Upload Size, Decompression & Algorithmic DoS (8 Tier 1 + 9 Tier 2 = 17 tests)

All tests use ``IsolatedShopApp`` (and ``LiveWaitressServer`` for live TCP/HTTP
checks) with ``WTF_CSRF_ENABLED=True`` and ``RATE_LIMIT_ENABLED=True``.
Only external third-party network/subprocess I/O is ever patched; application
security controls are never mocked.
"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import gzip
import http.client
import io
import math
import os
import socket
import tempfile
import time
from unittest.mock import MagicMock, patch

import pytest
import zstandard as zstd

from tests.security_e2e_helpers import (
    IsolatedShopApp,
    LiveWaitressServer,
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


def _assert_429_with_retry_after(resp, *, expect_json: bool = True) -> int:
    assert resp.status_code == 429, f'Expected 429, got {resp.status_code}: {resp.get_data(as_text=True)[:200]}'
    raw_retry = resp.headers.get('Retry-After')
    assert raw_retry is not None, '429 response missing Retry-After header'
    retry_after = int(raw_retry)
    assert retry_after >= 1, f'Expected Retry-After >= 1, got {retry_after}'
    if expect_json:
        payload = resp.get_json(silent=True) or {}
        assert payload.get('success') is False
    return retry_after


def _grant_all_tools_vip(app, user_id: int) -> None:
    from models import UserToolVip
    with app.app_context():
        UserToolVip.grant_or_extend(user_id, '__all__', 30, commit=True)


def _http_request(host: str, port: int, method: str, path: str, headers: dict | None = None, body: bytes | None = None):
    conn = http.client.HTTPConnection(host, port, timeout=5)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, dict(resp.getheaders()), data
    finally:
        conn.close()


def _make_fake_session_get_response(
    *,
    body: bytes = b'<html></html>',
    headers: dict[str, str] | None = None,
    status_code: int = 200,
    chunk_size: int = 8192,
    chunk_counter: list[int] | None = None,
):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = dict(headers or {})
    resp.cookies = {}
    resp.text = body.decode('utf-8', errors='replace') if len(body) < 1024 * 1024 else ''

    def _iter_content(chunk_size=chunk_size, decode_unicode=False):
        for i in range(0, len(body), chunk_size):
            if chunk_counter is not None:
                chunk_counter[0] += 1
            yield body[i:i + chunk_size]

    resp.iter_content = _iter_content
    return resp


# =============================================================================
# F1 — Trusted Proxy & IP Extraction (Tier 1 & Tier 2)
# =============================================================================


def test_f1_t1_untrusted_peer_cf_connecting_ip_spoof_ignored():
    with IsolatedShopApp(env_overrides={'TRUST_PROXY_HEADERS': '1', 'TRUSTED_PROXY_CIDRS': '127.0.0.1/32'}) as env:
        statuses = []
        last_resp = None
        for i in range(35):
            last_resp = env.client.post(
                '/api/orders',
                json={'product_id': 1, 'quantity': 1},
                headers={'CF-Connecting-IP': f'203.0.113.{i + 1}'},
                environ_base={'REMOTE_ADDR': '198.51.100.50'},
            )
            statuses.append(last_resp.status_code)
            if last_resp.status_code == 429:
                break

        assert 429 in statuses, f'Untrusted peer bypassed rate limit via CF-Connecting-IP: {statuses}'
        assert len(statuses) <= 31
        _assert_429_with_retry_after(last_resp, expect_json=True)

        other = env.client.post(
            '/api/orders',
            json={'product_id': 1, 'quantity': 1},
            environ_base={'REMOTE_ADDR': '198.51.100.51'},
        )
        assert other.status_code == 401


def test_f1_t1_untrusted_peer_x_real_ip_and_xff_spoof_ignored():
    with IsolatedShopApp(env_overrides={'TRUST_PROXY_HEADERS': '1', 'TRUSTED_PROXY_CIDRS': '127.0.0.1/32'}) as env:
        hit_429 = None
        for i in range(35):
            resp = env.client.post(
                '/api/orders',
                json={'product_id': 1, 'quantity': 1},
                headers={
                    'X-Real-IP': f'203.0.113.{i + 1}',
                    'X-Forwarded-For': f'192.0.2.{i + 1}, 198.18.0.{i + 1}',
                },
                environ_base={'REMOTE_ADDR': '198.51.100.60'},
            )
            if resp.status_code == 429:
                hit_429 = resp
                break

        assert hit_429 is not None, 'Untrusted peer bypassed rate limit via X-Real-IP / X-Forwarded-For'
        _assert_429_with_retry_after(hit_429, expect_json=True)

        other = env.client.post(
            '/api/orders',
            json={'product_id': 1, 'quantity': 1},
            environ_base={'REMOTE_ADDR': '198.51.100.61'},
        )
        assert other.status_code == 401


def test_f1_t1_empty_trusted_proxy_cidrs_ignores_headers_on_loopback():
    with IsolatedShopApp(env_overrides={'TRUST_PROXY_HEADERS': '1', 'TRUSTED_PROXY_CIDRS': ''}) as env:
        hit_429 = None
        for i in range(35):
            resp = env.client.post(
                '/api/orders',
                json={'product_id': 1, 'quantity': 1},
                headers={
                    'CF-Connecting-IP': f'203.0.113.{i + 1}',
                    'X-Forwarded-For': f'192.0.2.{i + 1}',
                },
                environ_base={'REMOTE_ADDR': '127.0.0.1'},
            )
            if resp.status_code == 429:
                hit_429 = resp
                break

        assert hit_429 is not None, 'Loopback should not trust proxy headers when TRUSTED_PROXY_CIDRS=""'
        _assert_429_with_retry_after(hit_429, expect_json=True)


def test_f1_t1_trusted_proxy_cf_connecting_ip_isolates_clients():
    with IsolatedShopApp(env_overrides={'TRUST_PROXY_HEADERS': '1', 'TRUSTED_PROXY_CIDRS': '127.0.0.1/32'}) as env:
        hit_429 = None
        for _ in range(35):
            resp = env.client.post(
                '/api/orders',
                json={'product_id': 1, 'quantity': 1},
                headers={'CF-Connecting-IP': '203.0.113.10'},
                environ_base={'REMOTE_ADDR': '127.0.0.1'},
            )
            if resp.status_code == 429:
                hit_429 = resp
                break

        assert hit_429 is not None
        _assert_429_with_retry_after(hit_429, expect_json=True)

        other_client = env.client.post(
            '/api/orders',
            json={'product_id': 1, 'quantity': 1},
            headers={'CF-Connecting-IP': '203.0.113.20'},
            environ_base={'REMOTE_ADDR': '127.0.0.1'},
        )
        assert other_client.status_code == 401


def test_f1_t1_trusted_proxy_xff_rightmost_untrusted_hop_selected():
    with IsolatedShopApp(env_overrides={'TRUST_PROXY_HEADERS': '1', 'TRUSTED_PROXY_CIDRS': '127.0.0.1/32,10.0.0.0/8'}) as env:
        hit_429 = None
        for i in range(35):
            resp = env.client.post(
                '/api/orders',
                json={'product_id': 1, 'quantity': 1},
                headers={'X-Forwarded-For': f'192.0.2.{i + 1}, 203.0.113.77, 10.1.2.3'},
                environ_base={'REMOTE_ADDR': '127.0.0.1'},
            )
            if resp.status_code == 429:
                hit_429 = resp
                break

        assert hit_429 is not None, 'Left-most spoofed XFF hop allowed rate-limit bypass'
        _assert_429_with_retry_after(hit_429, expect_json=True)

        legit = env.client.post(
            '/api/orders',
            json={'product_id': 1, 'quantity': 1},
            headers={'X-Forwarded-For': '192.0.2.1, 203.0.113.88, 10.1.2.3'},
            environ_base={'REMOTE_ADDR': '127.0.0.1'},
        )
        assert legit.status_code == 401


def test_f1_t1_live_waitress_untrusted_loopback_blocks_spoof():
    with IsolatedShopApp(env_overrides={'TRUST_PROXY_HEADERS': '1', 'TRUSTED_PROXY_CIDRS': ''}) as env:
        with LiveWaitressServer(env.app) as srv:
            hit_429 = None
            for i in range(35):
                status, hdrs, _ = _http_request(
                    '127.0.0.1',
                    srv.port,
                    'POST',
                    '/api/orders',
                    headers={
                        'Content-Type': 'application/json',
                        'CF-Connecting-IP': f'203.0.113.{i + 1}',
                    },
                    body=b'{"product_id":1,"quantity":1}',
                )
                if status == 429:
                    hit_429 = {k.lower(): v for k, v in hdrs.items()}
                    break

            assert hit_429 is not None, 'Live Waitress loopback trusted spoofed CF-Connecting-IP when TRUSTED_PROXY_CIDRS=""'
            assert int(hit_429.get('retry-after', '0')) >= 1


def test_f1_t1_live_waitress_trusted_loopback_isolates_clients():
    with IsolatedShopApp(env_overrides={'TRUST_PROXY_HEADERS': '1', 'TRUSTED_PROXY_CIDRS': '127.0.0.1/32'}) as env:
        with LiveWaitressServer(env.app) as srv:
            hit_429 = None
            for _ in range(35):
                status, hdrs, _ = _http_request(
                    '127.0.0.1',
                    srv.port,
                    'POST',
                    '/api/orders',
                    headers={
                        'Content-Type': 'application/json',
                        'CF-Connecting-IP': '203.0.113.40',
                    },
                    body=b'{"product_id":1,"quantity":1}',
                )
                if status == 429:
                    hit_429 = {k.lower(): v for k, v in hdrs.items()}
                    break

            assert hit_429 is not None
            assert int(hit_429.get('retry-after', '0')) >= 1

            other_status, _, _ = _http_request(
                '127.0.0.1',
                srv.port,
                'POST',
                '/api/orders',
                headers={
                    'Content-Type': 'application/json',
                    'CF-Connecting-IP': '203.0.113.41',
                },
                body=b'{"product_id":1,"quantity":1}',
            )
            assert other_status == 401


def test_f1_t2_malformed_ip_in_forwarded_headers_rejected():
    with IsolatedShopApp(env_overrides={'TRUST_PROXY_HEADERS': '1', 'TRUSTED_PROXY_CIDRS': '127.0.0.1/32'}) as env:
        bad_ips = ['not-an-ip', '999.999.1.1', '1.2.3.4; DROP TABLE', '']
        hit_429 = None
        for i in range(35):
            bad_val = bad_ips[i % len(bad_ips)] or f'bad-{i}'
            resp = env.client.post(
                '/api/orders',
                json={'product_id': 1, 'quantity': 1},
                headers={'CF-Connecting-IP': bad_val},
                environ_base={'REMOTE_ADDR': '127.0.0.1'},
            )
            if resp.status_code == 429:
                hit_429 = resp
                break

        assert hit_429 is not None, 'Malformed CF-Connecting-IP values were accepted as distinct rate-limit buckets'
        _assert_429_with_retry_after(hit_429, expect_json=True)


def test_f1_t2_ipv6_trusted_proxy_and_canonicalization():
    with IsolatedShopApp(env_overrides={'TRUST_PROXY_HEADERS': '1', 'TRUSTED_PROXY_CIDRS': '::1/128'}) as env:
        statuses = []
        last_resp = None
        for i in range(32):
            ip_variant = '2001:0db8:0002::10' if i < 16 else '2001:db8:2::10'
            last_resp = env.client.post(
                '/api/orders',
                json={'product_id': 1, 'quantity': 1},
                headers={'CF-Connecting-IP': ip_variant},
                environ_base={'REMOTE_ADDR': '::1'},
            )
            statuses.append(last_resp.status_code)
            if last_resp.status_code == 429:
                break

        assert 429 in statuses and len(statuses) <= 31, (
            f'Non-canonical IPv6 variants split into separate buckets: {statuses}'
        )
        _assert_429_with_retry_after(last_resp, expect_json=True)

        other = env.client.post(
            '/api/orders',
            json={'product_id': 1, 'quantity': 1},
            headers={'CF-Connecting-IP': '2001:db8:2::11'},
            environ_base={'REMOTE_ADDR': '::1'},
        )
        assert other.status_code == 401


def test_f1_t2_xff_all_hops_trusted_no_crash():
    with IsolatedShopApp(env_overrides={'TRUST_PROXY_HEADERS': '1', 'TRUSTED_PROXY_CIDRS': '127.0.0.1/32,10.0.0.0/8'}) as env:
        hit_429 = None
        for _ in range(35):
            resp = env.client.post(
                '/api/orders',
                json={'product_id': 1, 'quantity': 1},
                headers={'X-Forwarded-For': '10.0.0.1, 10.0.0.2'},
                environ_base={'REMOTE_ADDR': '127.0.0.1'},
            )
            assert resp.status_code != 500
            if resp.status_code == 429:
                hit_429 = resp
                break

        assert hit_429 is not None
        _assert_429_with_retry_after(hit_429, expect_json=True)


def test_f1_t2_xff_rightmost_malformed_hop_does_not_bypass():
    with IsolatedShopApp(env_overrides={'TRUST_PROXY_HEADERS': '1', 'TRUSTED_PROXY_CIDRS': '127.0.0.1/32'}) as env:
        hit_429 = None
        for i in range(35):
            resp = env.client.post(
                '/api/orders',
                json={'product_id': 1, 'quantity': 1},
                headers={'X-Forwarded-For': f'198.51.100.{i + 1}, garbage-{i}'},
                environ_base={'REMOTE_ADDR': '127.0.0.1'},
            )
            assert resp.status_code != 500
            if resp.status_code == 429:
                hit_429 = resp
                break

        assert hit_429 is not None, 'Malformed right-most XFF hop fell back to left-most spoofed IP'
        _assert_429_with_retry_after(hit_429, expect_json=True)


def test_f1_t2_cidr_subnet_boundary_vs_adjacent_ip():
    with IsolatedShopApp(env_overrides={'TRUST_PROXY_HEADERS': '1', 'TRUSTED_PROXY_CIDRS': '10.10.0.0/24'}) as env:
        hit_429_trusted = None
        for _ in range(35):
            resp = env.client.post(
                '/api/orders',
                json={'product_id': 1, 'quantity': 1},
                headers={'CF-Connecting-IP': '203.0.113.50'},
                environ_base={'REMOTE_ADDR': '10.10.0.254'},
            )
            if resp.status_code == 429:
                hit_429_trusted = resp
                break
        assert hit_429_trusted is not None

        other_client = env.client.post(
            '/api/orders',
            json={'product_id': 1, 'quantity': 1},
            headers={'CF-Connecting-IP': '203.0.113.51'},
            environ_base={'REMOTE_ADDR': '10.10.0.254'},
        )
        assert other_client.status_code == 401

        hit_429_outside = None
        for i in range(35):
            resp = env.client.post(
                '/api/orders',
                json={'product_id': 1, 'quantity': 1},
                headers={'CF-Connecting-IP': f'203.0.113.{100 + i}'},
                environ_base={'REMOTE_ADDR': '10.10.1.1'},
            )
            if resp.status_code == 429:
                hit_429_outside = resp
                break
        assert hit_429_outside is not None, 'Adjacent peer 10.10.1.1 outside /24 was trusted'


def test_f1_t2_spoofed_headers_cannot_exhaust_buckets_for_legit_user():
    with IsolatedShopApp(env_overrides={'TRUST_PROXY_HEADERS': '1', 'TRUSTED_PROXY_CIDRS': '127.0.0.1/32'}) as env:
        attacker_429 = False
        for i in range(35):
            resp = env.client.post(
                '/api/orders',
                json={'product_id': 1, 'quantity': 1},
                headers={
                    'CF-Connecting-IP': f'203.0.113.{i + 1}',
                    'X-Real-IP': f'192.0.2.{i + 1}',
                    'X-Forwarded-For': f'198.18.0.{i + 1}',
                },
                environ_base={'REMOTE_ADDR': '198.51.100.99'},
            )
            if resp.status_code == 429:
                attacker_429 = True
                break
        assert attacker_429

        home = env.client.get('/', environ_base={'REMOTE_ADDR': '198.51.100.100'})
        stock = env.client.get('/api/products-stock', environ_base={'REMOTE_ADDR': '198.51.100.100'})
        assert home.status_code == 200
        assert stock.status_code == 200


def test_f1_t2_login_history_records_real_ip_not_spoofed_header():
    with IsolatedShopApp(env_overrides={'TRUST_PROXY_HEADERS': '1', 'TRUSTED_PROXY_CIDRS': '127.0.0.1/32'}) as env:
        seed_user(env.app, 'alice_ip', 'alice_ip@example.com', 'StrongPass123!')
        login_resp = login_web_user(
            env.client,
            'alice_ip',
            'StrongPass123!',
            headers={'CF-Connecting-IP': '1.2.3.4'},
            environ_base={'REMOTE_ADDR': '198.51.100.77'},
        )
        assert login_resp.status_code == 302

        acct = env.client.get('/account/', environ_base={'REMOTE_ADDR': '198.51.100.77'})
        assert acct.status_code == 200
        html = acct.get_data(as_text=True)
        assert '198.51.100.77' in html
        assert '1.2.3.4' not in html


# =============================================================================
# F2 — Rate Limiting & Burst Protection (Tier 1 & Tier 2)
# =============================================================================


def test_f2_t1_general_endpoint_burst_throttled_while_other_ip_succeeds():
    with IsolatedShopApp() as env:
        hit_429 = None
        for _ in range(650):
            resp = env.client.get('/api/products-stock', environ_base={'REMOTE_ADDR': '203.0.113.10'})
            if resp.status_code == 429:
                hit_429 = resp
                break

        assert hit_429 is not None, 'General endpoint allowed >=650 req/60s without 429'
        _assert_429_with_retry_after(hit_429, expect_json=True)

        legit = env.client.get('/api/products-stock', environ_base={'REMOTE_ADDR': '203.0.113.11'})
        assert legit.status_code == 200


def test_f2_t1_web_auth_login_burst_throttled_with_retry_after():
    with IsolatedShopApp() as env:
        seed_user(env.app, 'legit_web', 'legit_web@example.com', 'StrongPass123!')
        seed_user(env.app, 'legit_web_2', 'legit_web_2@example.com', 'StrongPass123!')
        get_login = env.client.get('/auth/login', environ_base={'REMOTE_ADDR': '198.51.100.10'})
        csrf_token = extract_csrf_token(get_login.get_data(as_text=True))
        assert csrf_token

        hit_429 = None
        for _ in range(35):
            resp = env.client.post(
                '/auth/login',
                data={'username': 'legit_web', 'password': 'WrongPassword!', 'csrf_token': csrf_token},
                environ_base={'REMOTE_ADDR': '198.51.100.10'},
                follow_redirects=False,
            )
            if resp.status_code == 429:
                hit_429 = resp
                break

        assert hit_429 is not None
        _assert_429_with_retry_after(hit_429, expect_json=False)

        other_client = env.app.test_client()
        ok_login = login_web_user(
            other_client,
            'legit_web_2',
            'StrongPass123!',
            environ_base={'REMOTE_ADDR': '198.51.100.11'},
        )
        assert ok_login.status_code == 302
        assert ok_login.headers.get('Location', '').endswith('/')


def test_f2_t1_api_auth_login_burst_throttled_with_retry_after():
    with IsolatedShopApp() as env:
        seed_user(env.app, 'api_brute', 'api_brute@example.com', 'StrongPass123!')
        seed_user(env.app, 'api_legit_2', 'api_legit_2@example.com', 'StrongPass123!')

        hit_429 = None
        for _ in range(35):
            resp = env.client.post(
                '/api/auth/login',
                json={'username': 'api_brute', 'password': 'WrongPassword!'},
                environ_base={'REMOTE_ADDR': '198.51.100.22'},
            )
            if resp.status_code == 429:
                hit_429 = resp
                break

        assert hit_429 is not None, '/api/auth/login allowed >=35 failed attempts without 429'
        _assert_429_with_retry_after(hit_429, expect_json=True)

        ok_other = env.client.post(
            '/api/auth/login',
            json={'username': 'api_legit_2', 'password': 'StrongPass123!'},
            environ_base={'REMOTE_ADDR': '198.51.100.23'},
        )
        assert ok_other.status_code == 200


def test_f2_t1_register_endpoints_tight_rate_limit_with_retry_after():
    with IsolatedShopApp() as env:
        api_429 = None
        for i in range(15):
            resp = env.client.post(
                '/api/auth/register',
                json={
                    'username': f'apireg_{i}',
                    'email': f'apireg_{i}@example.com',
                    'password': 'StrongPassword123!',
                },
                environ_base={'REMOTE_ADDR': '198.51.100.12'},
            )
            if resp.status_code == 429:
                api_429 = resp
                break
        assert api_429 is not None
        _assert_429_with_retry_after(api_429, expect_json=True)

        web_client = env.app.test_client()
        login_page = web_client.get('/auth/login', environ_base={'REMOTE_ADDR': '198.51.100.13'})
        csrf_token = extract_csrf_token(login_page.get_data(as_text=True))
        assert csrf_token

        web_429 = None
        for i in range(20):
            resp = web_client.post(
                '/auth/register',
                data={
                    'username': f'webreg_{i}',
                    'email': f'webreg_{i}@example.com',
                    'password': 'StrongPassword123!',
                    'confirm_password': 'StrongPassword123!',
                    'csrf_token': csrf_token,
                },
                environ_base={'REMOTE_ADDR': '198.51.100.13'},
                follow_redirects=False,
            )
            if resp.status_code == 429:
                web_429 = resp
                break
        assert web_429 is not None, 'Web /auth/register allowed >=20 attempts without 429'
        _assert_429_with_retry_after(web_429, expect_json=False)


def test_f2_t1_money_order_burst_throttled():
    with IsolatedShopApp() as env:
        first_30 = []
        throttled = []
        for idx in range(35):
            resp = env.client.post(
                '/api/orders',
                json={'product_id': 1, 'quantity': 1},
                environ_base={'REMOTE_ADDR': '198.51.100.14'},
            )
            if idx < 30:
                first_30.append(resp.status_code)
            else:
                throttled.append(resp)

        assert all(code != 429 for code in first_30), f'Unexpected early 429 in first 30: {first_30}'
        for resp in throttled:
            _assert_429_with_retry_after(resp, expect_json=True)


def test_f2_t1_tools_endpoints_rate_limited():
    with IsolatedShopApp() as env:
        u1 = seed_user(env.app, 'tool_u1', 'tool_u1@example.com', 'StrongPass123!')
        u2 = seed_user(env.app, 'tool_u2', 'tool_u2@example.com', 'StrongPass123!')
        _grant_all_tools_vip(env.app, u1['id'])
        _grant_all_tools_vip(env.app, u2['id'])

        c1 = env.app.test_client()
        assert login_web_user(c1, 'tool_u1', 'StrongPass123!', environ_base={'REMOTE_ADDR': '198.51.100.15'}).status_code == 302
        csrf1 = get_csrf_token(c1, environ_base={'REMOTE_ADDR': '198.51.100.15'})
        assert csrf1

        hit_429 = None
        for _ in range(250):
            resp = c1.post(
                '/tools/chat-ai',
                json={'message': ''},
                headers={'X-CSRFToken': csrf1},
                environ_base={'REMOTE_ADDR': '198.51.100.15'},
            )
            if resp.status_code == 429:
                hit_429 = resp
                break
        assert hit_429 is not None, '/tools/chat-ai allowed >=250 requests without 429'
        _assert_429_with_retry_after(hit_429, expect_json=True)

        c2 = env.app.test_client()
        assert login_web_user(c2, 'tool_u2', 'StrongPass123!', environ_base={'REMOTE_ADDR': '198.51.100.16'}).status_code == 302
        csrf2 = get_csrf_token(c2, environ_base={'REMOTE_ADDR': '198.51.100.16'})
        other = c2.post(
            '/tools/chat-ai',
            json={'message': ''},
            headers={'X-CSRFToken': csrf2},
            environ_base={'REMOTE_ADDR': '198.51.100.16'},
        )
        assert other.status_code in (400, 403)
        assert other.status_code != 429


def test_f2_t1_telegram_login_and_webhook_rate_limited():
    with IsolatedShopApp(
        env_overrides={
            'TELEGRAM_BOT_TOKEN': '123456:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi',
            'TELEGRAM_MODE': 'webhook',
            'TELEGRAM_ALLOW_IN_TESTS': '1',
        }
    ) as env:
        login_429 = None
        for _ in range(150):
            resp = env.client.get('/telegram/login', environ_base={'REMOTE_ADDR': '198.51.100.17'})
            if resp.status_code == 429:
                login_429 = resp
                break
        assert login_429 is not None, '/telegram/login is exempt from rate limiting'
        _assert_429_with_retry_after(login_429, expect_json=False)

        webhook_429 = None
        for _ in range(260):
            resp = env.client.post(
                '/telegram/webhook/wrong-secret',
                json={'update_id': 1},
                environ_base={'REMOTE_ADDR': '198.51.100.18'},
            )
            if resp.status_code == 429:
                webhook_429 = resp
                break
        assert webhook_429 is not None, '/telegram/webhook/* is exempt from rate limiting'
        _assert_429_with_retry_after(webhook_429, expect_json=True)

        other_login = env.client.get('/telegram/login', environ_base={'REMOTE_ADDR': '198.51.100.19'})
        assert other_login.status_code != 429


def test_f2_t1_weather_and_account_time_count_rate_limited():
    with IsolatedShopApp() as env:
        seeded = seed_category_and_product(env.app)
        pid = seeded['product_id']

        weather_429 = None
        for _ in range(250):
            resp = env.client.get('/api/weather/forecast', environ_base={'REMOTE_ADDR': '198.51.100.20'})
            if resp.status_code == 429:
                weather_429 = resp
                break
        assert weather_429 is not None, '/api/weather/forecast allowed >=250 requests without 429'
        _assert_429_with_retry_after(weather_429, expect_json=True)

        count_429 = None
        for _ in range(250):
            resp = env.client.get(
                f'/api/products/{pid}/account-time-count',
                environ_base={'REMOTE_ADDR': '198.51.100.21'},
            )
            if resp.status_code == 429:
                count_429 = resp
                break
        assert count_429 is not None, '/api/products/<id>/account-time-count allowed >=250 requests without 429'
        _assert_429_with_retry_after(count_429, expect_json=True)


def test_f2_t1_max_keys_eviction_never_blocks_new_legit_key():
    from utils.rate_limit import FixedWindowLimiter

    lim = FixedWindowLimiter(max_keys=50)
    for i in range(50):
        ok, retry = lim.hit(f'attacker:{i}', 10, 60, now=1000.0)
        assert ok is True and retry == 0

    ok_new, retry_new = lim.hit('legit:new_ip', 10, 60, now=1001.0)
    assert ok_new is True and retry_new == 0, (
        f'FixedWindowLimiter self-DoS blocked legitimate new key when MAX_KEYS full: {(ok_new, retry_new)}'
    )
    assert len(lim._buckets) <= 50


def test_f2_t2_payment_poll_boundary_240_allowed_241_blocked():
    with IsolatedShopApp() as env:
        for idx in range(240):
            resp = env.client.get('/wallet/api/check-payment/1', environ_base={'REMOTE_ADDR': '198.51.100.30'})
            assert resp.status_code != 429, f'Blocked early at request {idx + 1}'

        resp_241 = env.client.get('/wallet/api/check-payment/1', environ_base={'REMOTE_ADDR': '198.51.100.30'})
        _assert_429_with_retry_after(resp_241, expect_json=True)


def test_f2_t2_valid_logins_never_lock_out_username():
    with IsolatedShopApp() as env:
        seed_user(env.app, 'legituser', 'legituser@example.com', 'StrongPass123!')

        for i in range(25):
            ip = f'198.51.100.{40 + i}'
            c = env.app.test_client()
            resp = login_web_user(c, 'legituser', 'StrongPass123!', environ_base={'REMOTE_ADDR': ip})
            assert resp.status_code == 302, f'Web valid login #{i + 1} locked out with status {resp.status_code}'
            assert resp.headers.get('Location', '').endswith('/')

        for i in range(25):
            ip = f'198.51.100.{80 + i}'
            resp = env.client.post(
                '/api/auth/login',
                json={'username': 'legituser', 'password': 'StrongPass123!'},
                environ_base={'REMOTE_ADDR': ip},
            )
            assert resp.status_code == 200, f'API valid login #{i + 1} failed with status {resp.status_code}'


def test_f2_t2_distributed_failed_logins_throttle_target_username():
    with IsolatedShopApp() as env:
        seed_user(env.app, 'targetuser', 'targetuser@example.com', 'StrongPass123!')

        for i in range(25):
            c = env.app.test_client()
            resp = login_web_user(
                c,
                'targetuser',
                'WrongPassword!',
                environ_base={'REMOTE_ADDR': f'198.51.100.{100 + i}'},
            )
            assert resp.status_code in (200, 429)

        c26 = env.app.test_client()
        resp26 = login_web_user(
            c26,
            'targetuser',
            'StrongPass123!',
            environ_base={'REMOTE_ADDR': '198.51.100.200'},
        )
        assert resp26.status_code != 302, 'Distributed brute force failed to throttle targetuser'
        acct = c26.get('/account/', environ_base={'REMOTE_ADDR': '198.51.100.200'}, follow_redirects=False)
        assert acct.status_code == 302
        assert '/auth/login' in acct.headers.get('Location', '')


def test_f2_t2_static_and_health_ready_exempt_from_rate_limit():
    with IsolatedShopApp() as env:
        for _ in range(1300):
            resp = env.client.get('/static/css/style.css', environ_base={'REMOTE_ADDR': '198.51.100.35'})
            assert resp.status_code != 429

        for _ in range(500):
            resp = env.client.get('/health/ready', environ_base={'REMOTE_ADDR': '198.51.100.35'})
            assert resp.status_code != 429


def test_f2_t2_admin_user_not_blocked_by_burst_while_unauth_blocked():
    with IsolatedShopApp() as env:
        seed_user(env.app, 'admin_burst', 'admin_burst@example.com', 'AdminPass123!', role='admin')
        admin_client = env.app.test_client()
        assert login_web_user(
            admin_client,
            'admin_burst',
            'AdminPass123!',
            environ_base={'REMOTE_ADDR': '198.51.100.36'},
        ).status_code == 302

        for _ in range(350):
            resp = admin_client.get('/admin/', environ_base={'REMOTE_ADDR': '198.51.100.36'})
            assert resp.status_code == 200

        hit_429 = False
        for _ in range(35):
            resp = env.client.post(
                '/api/orders',
                json={'product_id': 1, 'quantity': 1},
                environ_base={'REMOTE_ADDR': '198.51.100.37'},
            )
            if resp.status_code == 429:
                hit_429 = True
                break
        assert hit_429


def test_f2_t2_window_reset_and_retry_after_header_contract():
    from utils.rate_limit import FixedWindowLimiter

    lim = FixedWindowLimiter(max_keys=50)
    for _ in range(5):
        ok, retry = lim.hit('contract:k', 5, 60, now=100.0)
        assert ok is True and retry == 0

    ok_blocked, retry_blocked = lim.hit('contract:k', 5, 60, now=110.0)
    assert ok_blocked is False
    assert 1 <= retry_blocked <= 60

    ok_reset, retry_reset = lim.hit('contract:k', 5, 60, now=161.0)
    assert ok_reset is True and retry_reset == 0

    with IsolatedShopApp() as env:
        resp_429 = None
        for _ in range(31):
            resp_429 = env.client.post(
                '/api/orders',
                json={'product_id': 1, 'quantity': 1},
                environ_base={'REMOTE_ADDR': '198.51.100.38'},
            )
        retry_hdr = _assert_429_with_retry_after(resp_429, expect_json=True)
        assert 1 <= retry_hdr <= 60
        body = resp_429.get_json()
        assert int(body.get('retry_after', -1)) == retry_hdr


def test_f2_t2_concurrent_threads_live_waitress_and_limiter_safety():
    from utils.rate_limit import FixedWindowLimiter

    lim = FixedWindowLimiter(max_keys=20)
    errors = []

    def _hit_worker(tid: int):
        try:
            for j in range(30):
                lim.hit(f'thread:{tid}:{j}', 5, 60)
        except Exception as exc:
            errors.append(exc)

    with ThreadPoolExecutor(max_workers=16) as pool:
        list(pool.map(_hit_worker, range(16)))
    assert not errors
    assert len(lim._buckets) <= 20

    with IsolatedShopApp(env_overrides={'TRUSTED_PROXY_CIDRS': ''}) as env:
        with LiveWaitressServer(env.app, threads=8) as srv:
            def _post_order(_idx: int):
                status, hdrs, _ = _http_request(
                    '127.0.0.1',
                    srv.port,
                    'POST',
                    '/api/orders',
                    headers={'Content-Type': 'application/json'},
                    body=b'{"product_id":1,"quantity":1}',
                )
                return status, {k.lower(): v for k, v in hdrs.items()}

            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(_post_order, range(45)))

            statuses = [s for s, _ in results]
            assert all(s in (401, 429) for s in statuses), f'Unexpected status codes: {set(statuses)}'
            assert 429 in statuses
            for status, hdrs in results:
                if status == 429:
                    assert int(hdrs.get('retry-after', '0')) >= 1


# =============================================================================
# F3 — Payload, Upload Size, Decompression & Algorithmic DoS (Tier 1 & Tier 2)
# =============================================================================


def test_f3_t1_oversized_request_body_rejected_413():
    with IsolatedShopApp() as env:
        oversized = b'{"username":"' + (b'a' * (33 * 1024 * 1024)) + b'"}'
        resp = env.client.post(
            '/api/auth/login',
            data=oversized,
            content_type='application/json',
        )
        assert resp.status_code == 413
        data = resp.get_json(silent=True) or {}
        assert data.get('success') is False

        normal = env.client.post(
            '/api/auth/login',
            json={'username': 'nobody', 'password': 'WrongPassword123!'},
        )
        assert normal.status_code == 401
        normal_data = normal.get_json(silent=True) or {}
        assert normal_data.get('success') is False


def test_f3_t1_malformed_json_rejected_400_no_500():
    with IsolatedShopApp() as env:
        seed_user(env.app, 'json_user', 'json_user@example.com', 'StrongPass123!')

        resp_login = env.client.post(
            '/api/auth/login',
            data='{invalid json',
            content_type='application/json',
        )
        assert resp_login.status_code == 400

        c = env.app.test_client()
        assert login_web_user(c, 'json_user', 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(c)
        assert csrf

        resp_order = c.post(
            '/api/orders',
            data='{invalid json',
            content_type='application/json',
            headers={'X-CSRFToken': csrf},
        )
        assert resp_order.status_code == 400


def test_f3_t1_api_pagination_per_page_bounded():
    with IsolatedShopApp() as env:
        from models import db, Category, Order, Product

        user_info = seed_user(env.app, 'page_user', 'page_user@example.com', 'StrongPass123!')
        with env.app.app_context():
            cat = Category(name='Paginate Cat')
            db.session.add(cat)
            db.session.flush()
            for i in range(105):
                db.session.add(Product(
                    name=f'Prod {i}',
                    price=10.0,
                    cost_price=0.0,
                    stock=1,
                    category_id=cat.id,
                    category=cat.name,
                    is_deleted=False,
                ))
            for _ in range(105):
                db.session.add(Order(
                    user_id=user_info['id'],
                    total_amount=10.0,
                    status='pending',
                ))
            db.session.commit()

        assert login_web_user(env.client, 'page_user', 'StrongPass123!').status_code == 302

        resp_prods = env.client.get('/api/products?per_page=100000')
        assert resp_prods.status_code in (200, 400, 422)
        if resp_prods.status_code == 200:
            payload = resp_prods.get_json() or {}
            data = payload.get('data') if isinstance(payload.get('data'), dict) else payload
            items = data.get('items') if 'items' in data else (data.get('products') or data.get('orders'))
            assert isinstance(items, list) and 1 <= len(items) <= 100, (
                f'/api/products returned {len(items) if isinstance(items, list) else items!r} items for per_page=100000'
            )

        resp_orders = env.client.get('/api/orders/my-orders?per_page=100000')
        assert resp_orders.status_code in (200, 400, 422)
        if resp_orders.status_code == 200:
            payload = resp_orders.get_json() or {}
            data = payload.get('data') if isinstance(payload.get('data'), dict) else payload
            if 'per_page' in data:
                assert int(data['per_page']) <= 100
            orders = data.get('items') if 'items' in data else (data.get('orders') or data.get('products'))
            assert isinstance(orders, list) and 1 <= len(orders) <= 100, (
                f'/api/orders/my-orders returned {len(orders) if isinstance(orders, list) else orders!r} items for per_page=100000'
            )


def test_f3_t1_order_quantity_upper_and_lower_bounds():
    with IsolatedShopApp() as env:
        from models import db, Order, Product, User

        user_info = seed_user(env.app, 'qty_buyer', 'qty_buyer@example.com', 'StrongPass123!', balance=1_000_000.0)
        seeded = seed_category_and_product(env.app, price=10.0)
        pid = seeded['product_id']

        with env.app.app_context():
            contact_prod = Product(
                name='Contact Admin Qty Test',
                description='Virtual stock 999 contact_admin product',
                price=0.0,
                cost_price=0.0,
                stock=999,
                category_id=seeded['category_id'],
                category=seeded['category_name'],
                contact_admin=True,
                is_deleted=False,
            )
            db.session.add(contact_prod)
            db.session.commit()
            contact_pid = contact_prod.id

        assert login_web_user(env.client, 'qty_buyer', 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client)
        assert csrf

        for bad_qty in (0, -1, 10001, 999999999):
            resp_api = env.client.post(
                '/api/orders',
                json={'product_id': pid, 'quantity': bad_qty},
                headers={'X-CSRFToken': csrf},
            )
            assert resp_api.status_code in (400, 422), (
                f'POST /api/orders accepted invalid quantity={bad_qty} with {resp_api.status_code}'
            )

            resp_web = env.client.post(
                f'/products/{pid}/buy',
                data={'quantity': str(bad_qty), 'csrf_token': csrf},
                follow_redirects=False,
            )
            assert resp_web.status_code in (302, 400, 422)
            assert resp_web.status_code != 500
            if resp_web.status_code == 302:
                assert '/orders/' not in resp_web.headers.get('Location', ''), (
                    f'POST /products/{pid}/buy created an order for invalid quantity={bad_qty}'
                )

        # Unmask BuyProductForm.quantity max=10000 on contact_admin=True product (not limited by stock=3)
        resp_over = env.client.post(
            f'/products/{contact_pid}/buy',
            data={'quantity': '10001', 'csrf_token': csrf},
            follow_redirects=False,
        )
        assert resp_over.status_code in (302, 400, 422)
        assert resp_over.status_code != 500
        if resp_over.status_code == 302:
            assert '/orders/' not in resp_over.headers.get('Location', ''), (
                f'BuyProductForm accepted quantity=10001 on contact_admin product (Location={resp_over.headers.get("Location")})'
            )
        with env.app.app_context():
            assert Order.query.filter_by(user_id=user_info['id']).count() == 0, (
                'Order created for quantity=10001 on contact_admin product'
            )

        # Boundary 10000 is within BuyProductForm bound
        resp_max_ok = env.client.post(
            f'/products/{contact_pid}/buy',
            data={'quantity': '10000', 'csrf_token': csrf},
            follow_redirects=False,
        )
        assert resp_max_ok.status_code == 302
        assert '/orders/' in resp_max_ok.headers.get('Location', ''), (
            f'BuyProductForm rejected valid boundary quantity=10000 (Location={resp_max_ok.headers.get("Location")})'
        )

        with env.app.app_context():
            assert Order.query.filter_by(user_id=user_info['id']).count() == 1
            u = db.session.get(User, user_info['id'])
            assert float(u.balance) == 1_000_000.0


def test_f3_t1_oversized_upload_rejected_valid_png_ok():
    with IsolatedShopApp() as env:
        import appcmt

        user_info = seed_user(env.app, 'uploader', 'uploader@example.com', 'StrongPass123!')
        _grant_all_tools_vip(env.app, user_info['id'])
        assert login_web_user(env.client, 'uploader', 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client)
        assert csrf

        created_paths = []
        try:
            big_png = _TINY_VALID_PNG + (b'\x00' * (6 * 1024 * 1024))
            resp_big_1 = env.client.post(
                '/tools/upload-image',
                data={'file': (io.BytesIO(big_png), 'big.png')},
                content_type='multipart/form-data',
                headers={'X-CSRFToken': csrf},
            )
            if resp_big_1.status_code == 200:
                b1 = resp_big_1.get_json(silent=True) or {}
                if b1.get('filename'):
                    created_paths.append(os.path.join(tempfile.gettempdir(), b1['filename']))
            assert resp_big_1.status_code in (400, 413), f'/tools/upload-image accepted 6MB upload: {resp_big_1.status_code}'

            resp_big_2 = env.client.post(
                '/upload_image',
                data={'file': (io.BytesIO(big_png), 'big.png')},
                content_type='multipart/form-data',
                headers={'X-CSRFToken': csrf},
            )
            if resp_big_2.status_code == 200:
                b2 = resp_big_2.get_json(silent=True) or {}
                if b2.get('filename'):
                    created_paths.append(os.path.join(appcmt.UPLOAD_DIR, b2['filename']))
            assert resp_big_2.status_code in (400, 413), f'/upload_image accepted 6MB upload: {resp_big_2.status_code}'

            resp_ok_1 = env.client.post(
                '/tools/upload-image',
                data={'file': (io.BytesIO(_TINY_VALID_PNG), 'ok.png')},
                content_type='multipart/form-data',
                headers={'X-CSRFToken': csrf},
            )
            assert resp_ok_1.status_code == 200
            d1 = resp_ok_1.get_json() or {}
            if d1.get('filename'):
                created_paths.append(os.path.join(tempfile.gettempdir(), d1['filename']))

            resp_ok_2 = env.client.post(
                '/upload_image',
                data={'file': (io.BytesIO(_TINY_VALID_PNG), 'ok.png')},
                content_type='multipart/form-data',
                headers={'X-CSRFToken': csrf},
            )
            assert resp_ok_2.status_code == 200
            d2 = resp_ok_2.get_json() or {}
            if d2.get('filename'):
                created_paths.append(os.path.join(appcmt.UPLOAD_DIR, d2['filename']))
        finally:
            for p in created_paths:
                try:
                    if os.path.isfile(p):
                        os.remove(p)
                except OSError:
                    pass


def test_f3_t1_zstd_decompression_bomb_bounded():
    from services import facebook_comment_checker as fcc

    bomb_compressed = zstd.ZstdCompressor(level=3).compress(b'A' * (30 * 1024 * 1024))
    assert len(bomb_compressed) < 100 * 1024

    # Direct check on decompression primitive (must raise or cap well below 30 MB)
    fake_resp = _make_fake_session_get_response(body=bomb_compressed, headers={'Content-Encoding': 'zstd'})
    try:
        decoded = fcc._decode_response_bytes(bomb_compressed, 'zstd', fake_resp)
    except Exception:
        decoded = None
    if decoded is not None:
        assert len(decoded) <= 10 * 1024 * 1024, (
            f'_decode_response_bytes expanded zstd bomb to {len(decoded)} chars without cap'
        )

    # Full E2E check through /tools/api/check-cmt/sentlink
    with IsolatedShopApp() as env:
        user_info = seed_user(env.app, 'zstd_vip', 'zstd_vip@example.com', 'StrongPass123!')
        _grant_all_tools_vip(env.app, user_info['id'])
        assert login_web_user(env.client, 'zstd_vip', 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client)
        assert csrf

        def _fake_session_request(self_sess, method, url, **kwargs):
            if url == 'https://www.facebook.com/':
                return _make_fake_session_get_response(body=b'<html></html>')
            return _make_fake_session_get_response(
                body=bomb_compressed,
                headers={'Content-Encoding': 'zstd'},
            )

        orig_getaddrinfo = socket.getaddrinfo

        def _safe_getaddrinfo(host, port, *args, **kwargs):
            if host in ('www.facebook.com', 'facebook.com', 'm.facebook.com'):
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('157.240.1.35', port or 443))]
            return orig_getaddrinfo(host, port, *args, **kwargs)

        t0 = time.monotonic()
        with patch('requests.Session.request', new=_fake_session_request), patch('socket.getaddrinfo', new=_safe_getaddrinfo):
            resp = env.client.post(
                '/tools/api/check-cmt/sentlink',
                json={'url': 'https://www.facebook.com/permalink.php?story_fbid=1&id=2&comment_id=999'},
                headers={'X-CSRFToken': csrf},
            )
        elapsed = time.monotonic() - t0
        assert elapsed < 10.0
        assert resp.status_code != 500
        if resp.status_code == 200:
            payload = resp.get_json() or {}
            items = payload.get('results') or []
            assert len(items) == 1
            assert items[0].get('trang_thai') == 'Lỗi' or bool(items[0].get('error')) or (
                decoded is not None and len(decoded) <= 15 * 1024 * 1024
            )


def test_f3_t1_batch_and_line_limits_enforced():
    with IsolatedShopApp() as env:
        user_info = seed_user(env.app, 'batch_vip', 'batch_vip@example.com', 'StrongPass123!')
        _grant_all_tools_vip(env.app, user_info['id'])
        assert login_web_user(env.client, 'batch_vip', 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client)
        assert csrf

        lines_25 = '\n'.join(f'u{i}@outlook.com|Pass123!' for i in range(25))
        with patch('routes.tools.subprocess.run', side_effect=AssertionError('subprocess.run must not be called')):
            r_ga = env.client.post(
                '/tools/api/getauth-login',
                json={'line': lines_25},
                headers={'X-CSRFToken': csrf},
            )
        assert r_ga.status_code in (400, 413, 422)

        urls_250 = '\n'.join(
            f'https://www.facebook.com/permalink.php?story_fbid=1&id=2&comment_id={1000 + i}'
            for i in range(250)
        )
        with patch('requests.Session.request', side_effect=AssertionError('Session.request must not be called on rejected batch')):
            r_sent = env.client.post(
                '/tools/api/check-cmt/sentlink',
                json={'url': urls_250},
                headers={'X-CSRFToken': csrf},
            )
            r_batch = env.client.post(
                '/tools/api/check-cmt/check-batch',
                json={'url': urls_250},
                headers={'X-CSRFToken': csrf},
            )
        assert r_sent.status_code in (400, 413, 422), f'sentlink accepted 250 URLs: {r_sent.status_code}'
        assert r_batch.status_code in (400, 413, 422), f'check-batch accepted 250 URLs: {r_batch.status_code}'


def test_f3_t1_comment_console_start_batch_limits():
    with IsolatedShopApp() as env:
        import appcmt

        user_info = seed_user(env.app, 'cmt_batch', 'cmt_batch@example.com', 'StrongPass123!')
        _grant_all_tools_vip(env.app, user_info['id'])
        assert login_web_user(env.client, 'cmt_batch', 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client)
        assert csrf

        try:
            with patch(
                'appcmt.validate_comment_tokens',
                side_effect=AssertionError('validate_comment_tokens must not be called on oversized batch'),
            ):
                r_tok = env.client.post(
                    '/start',
                    json={
                        'tokens': '\n'.join(f'EAAAA{i:020d}' for i in range(500)),
                        'post_ids': '1000001',
                        'fixed': 'hello',
                        'use_proxy': False,
                    },
                    headers={'X-CSRFToken': csrf},
                )
                assert r_tok.status_code in (400, 413, 422), (
                    f'/start accepted 500 tokens: {r_tok.status_code} {r_tok.get_data(as_text=True)[:200]}'
                )

                r_posts = env.client.post(
                    '/start',
                    json={
                        'tokens': 'EAAAA00000000000000000001',
                        'post_ids': '\n'.join(str(1000000 + i) for i in range(2500)),
                        'fixed': 'hello',
                        'use_proxy': False,
                    },
                    headers={'X-CSRFToken': csrf},
                )
                assert r_posts.status_code in (400, 413, 422), (
                    f'/start accepted 2500 post_ids: {r_posts.status_code} {r_posts.get_data(as_text=True)[:200]}'
                )
        finally:
            appcmt._jobs.pop(user_info['id'], None)


def test_f3_t2_non_dict_json_payloads_rejected_cleanly():
    with IsolatedShopApp() as env:
        user_info = seed_user(env.app, 'nondict', 'nondict@example.com', 'StrongPass123!')
        _grant_all_tools_vip(env.app, user_info['id'])
        assert login_web_user(env.client, 'nondict', 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client)
        assert csrf

        endpoints = [
            '/api/auth/login',
            '/api/orders',
            '/tools/api/check-cmt/sentlink',
            '/tools/chat-ai',
            '/tools/solve-captcha',
        ]
        for raw_json in ('[]', '123', '"str"', 'null'):
            for ep in endpoints:
                resp = env.client.post(
                    ep,
                    data=raw_json,
                    content_type='application/json',
                    headers={'X-CSRFToken': csrf},
                )
                assert resp.status_code in (400, 422), (
                    f'{ep} with body={raw_json} returned {resp.status_code} instead of 400/422'
                )


def test_f3_t2_pagination_boundary_values():
    with IsolatedShopApp() as env:
        from models import db, Category, Order, Product

        user_info = seed_user(env.app, 'pg_bva', 'pg_bva@example.com', 'StrongPass123!')
        with env.app.app_context():
            cat = Category(name='BVA Cat')
            db.session.add(cat)
            db.session.flush()
            for i in range(105):
                db.session.add(Product(
                    name=f'BVA Prod {i}',
                    price=10.0,
                    cost_price=0.0,
                    stock=1,
                    category_id=cat.id,
                    category=cat.name,
                    is_deleted=False,
                ))
            for _ in range(105):
                db.session.add(Order(
                    user_id=user_info['id'],
                    total_amount=10.0,
                    status='pending',
                ))
            db.session.commit()

        assert login_web_user(env.client, 'pg_bva', 'StrongPass123!').status_code == 302

        for ep in ('/api/products', '/api/orders/my-orders'):
            for per_page in (0, -1, 1, 100, 101):
                resp = env.client.get(f'{ep}?per_page={per_page}')
                assert resp.status_code in (200, 400, 422)
                if resp.status_code == 200:
                    payload = resp.get_json() or {}
                    data = payload.get('data') if isinstance(payload.get('data'), dict) else payload
                    items = data.get('items') if 'items' in data else (data.get('products') or data.get('orders'))
                    assert isinstance(items, list)
                    if per_page >= 100:
                        assert 1 <= len(items) <= 100, (
                            f'{ep}?per_page={per_page} returned {len(items)} items (expected 1..100)'
                        )
                    elif per_page == 1:
                        assert len(items) == 1
                    else:
                        assert len(items) <= 100
            for page in (0, -1, 9999999):
                resp = env.client.get(f'{ep}?page={page}')
                assert resp.status_code in (200, 400, 422)


def test_f3_t2_order_quantity_type_confusion_and_bva():
    with IsolatedShopApp() as env:
        from models import db, Order, User

        user_info = seed_user(env.app, 'bva_buyer', 'bva_buyer@example.com', 'StrongPass123!', balance=1_000_000.0)
        seeded = seed_category_and_product(env.app, price=10.0)
        pid = seeded['product_id']

        assert login_web_user(env.client, 'bva_buyer', 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client)
        assert csrf

        for bad_qty in (True, False, 1.5, 'abc', 10001):
            resp_api = env.client.post(
                '/api/orders',
                json={'product_id': pid, 'quantity': bad_qty},
                headers={'X-CSRFToken': csrf},
            )
            assert resp_api.status_code in (400, 422)

            resp_web = env.client.post(
                f'/products/{pid}/buy',
                data={'quantity': str(bad_qty), 'csrf_token': csrf},
                follow_redirects=False,
            )
            assert resp_web.status_code in (302, 400, 422)
            assert resp_web.status_code != 500
            if resp_web.status_code == 302:
                assert '/orders/' not in resp_web.headers.get('Location', '')

        # Boundary 10000 must not 500 (stock is 3 so insufficient stock -> 400)
        resp_bva_api = env.client.post(
            '/api/orders',
            json={'product_id': pid, 'quantity': 10000},
            headers={'X-CSRFToken': csrf},
        )
        assert resp_bva_api.status_code == 400

        with env.app.app_context():
            assert Order.query.filter_by(user_id=user_info['id']).count() == 0
            u = db.session.get(User, user_info['id'])
            assert float(u.balance) == 1_000_000.0


def test_f3_t2_chat_ai_and_solve_captcha_input_caps():
    with IsolatedShopApp(env_overrides={'ANTHROPIC_AUTH_TOKEN': 'test-dummy-token'}) as env:
        user_info = seed_user(env.app, 'cap_vip', 'cap_vip@example.com', 'StrongPass123!')
        _grant_all_tools_vip(env.app, user_info['id'])
        assert login_web_user(env.client, 'cap_vip', 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client)
        assert csrf

        with patch('requests.post', side_effect=AssertionError('requests.post must not be called on oversized inputs')), \
                patch('requests.Session.request', side_effect=AssertionError('requests.Session.request must not be called on oversized inputs')):
            r_msg = env.client.post(
                '/tools/chat-ai',
                json={'message': 'x' * (500 * 1024)},
                headers={'X-CSRFToken': csrf},
            )
            assert r_msg.status_code in (400, 413), f'/tools/chat-ai accepted 500KB message: {r_msg.status_code}'

            r_hist = env.client.post(
                '/tools/chat-ai',
                json={
                    'message': 'hi',
                    'history': [{'role': 'user', 'content': 'h' * 1024} for _ in range(500)],
                },
                headers={'X-CSRFToken': csrf},
            )
            assert r_hist.status_code in (400, 413), f'/tools/chat-ai accepted 500-item history: {r_hist.status_code}'

            big_b64 = base64.b64encode(b'A' * (4 * 1024 * 1024)).decode('ascii')
            r_cap = env.client.post(
                '/tools/solve-captcha',
                json={'img': f'data:image/png;base64,{big_b64}'},
                headers={'X-CSRFToken': csrf},
            )
            assert r_cap.status_code in (400, 413), f'/tools/solve-captcha accepted >5MB payload: {r_cap.status_code}'


def test_f3_t2_upload_malformed_multipart_and_missing_file():
    with IsolatedShopApp() as env:
        user_info = seed_user(env.app, 'bad_up', 'bad_up@example.com', 'StrongPass123!')
        _grant_all_tools_vip(env.app, user_info['id'])
        assert login_web_user(env.client, 'bad_up', 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client)
        assert csrf

        for ep in ('/tools/upload-image', '/upload_image'):
            r_missing = env.client.post(
                ep,
                data={},
                content_type='multipart/form-data',
                headers={'X-CSRFToken': csrf},
            )
            assert r_missing.status_code in (400, 413, 415)

            r_empty = env.client.post(
                ep,
                data={'file': (io.BytesIO(b''), '')},
                content_type='multipart/form-data',
                headers={'X-CSRFToken': csrf},
            )
            assert r_empty.status_code in (400, 413, 415)

            r_corrupt = env.client.post(
                ep,
                data=b'--corrupt-boundary\r\nContent-Disposition: broken\r\n',
                content_type='multipart/form-data; boundary=corrupt-boundary',
                headers={'X-CSRFToken': csrf},
            )
            assert r_corrupt.status_code in (400, 413, 415)

            r_octet = env.client.post(
                ep,
                data=b'\x00\x01\x02\x03',
                content_type='application/octet-stream',
                headers={'X-CSRFToken': csrf},
            )
            assert r_octet.status_code in (400, 413, 415)


def test_f3_t2_gzip_bomb_and_uncompressed_stream_cap():
    from routes import tools as tools_mod
    from services import facebook_comment_checker as fcc

    gzip_bomb = gzip.compress(b'A' * (30 * 1024 * 1024))
    zstd_bomb = zstd.ZstdCompressor(level=3).compress(b'A' * (30 * 1024 * 1024))

    fake_gz_resp = _make_fake_session_get_response(body=gzip_bomb, headers={'Content-Encoding': 'gzip'})
    try:
        decoded_gz = fcc._decode_response_bytes(gzip_bomb, 'gzip', fake_gz_resp)
    except Exception:
        decoded_gz = None
    if decoded_gz is not None:
        assert len(decoded_gz) <= 10 * 1024 * 1024

    # Directly verify routes.tools._check_cmt_decode_json_response caps gzip & zstd bombs
    for enc, bomb in (('gzip', gzip_bomb), ('zstd', zstd_bomb)):
        fake_cmt_resp = _make_fake_session_get_response(
            body=bomb,
            headers={'Content-Encoding': enc},
        )
        fake_cmt_resp.content = bomb
        try:
            decoded_cmt = tools_mod._check_cmt_decode_json_response(fake_cmt_resp)
        except Exception:
            decoded_cmt = None
        if decoded_cmt is not None:
            cmt_text = decoded_cmt.get('text') or ''
            assert len(cmt_text) <= 10 * 1024 * 1024, (
                f'_check_cmt_decode_json_response expanded {enc} bomb to {len(cmt_text)} chars without cap'
            )

    with IsolatedShopApp() as env:
        user_info = seed_user(env.app, 'stream_vip', 'stream_vip@example.com', 'StrongPass123!')
        _grant_all_tools_vip(env.app, user_info['id'])
        assert login_web_user(env.client, 'stream_vip', 'StrongPass123!').status_code == 302
        csrf = get_csrf_token(env.client)
        assert csrf

        chunks_read = [0]
        big_stream = b'B' * (10 * 1024 * 1024)

        def _fake_session_request(self_sess, method, url, **kwargs):
            if url == 'https://www.facebook.com/':
                return _make_fake_session_get_response(body=b'<html></html>')
            return _make_fake_session_get_response(
                body=big_stream,
                headers={'Content-Type': 'text/html'},
                chunk_size=8192,
                chunk_counter=chunks_read,
            )

        orig_getaddrinfo = socket.getaddrinfo

        def _safe_getaddrinfo(host, port, *args, **kwargs):
            if host in ('www.facebook.com', 'facebook.com', 'm.facebook.com'):
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('157.240.1.35', port or 443))]
            return orig_getaddrinfo(host, port, *args, **kwargs)

        with patch('requests.Session.request', new=_fake_session_request), patch('socket.getaddrinfo', new=_safe_getaddrinfo):
            resp = env.client.post(
                '/tools/api/check-cmt/check-batch',
                json={'url': 'https://www.facebook.com/permalink.php?story_fbid=1&id=2&comment_id=555'},
                headers={'X-CSRFToken': csrf},
            )

        assert resp.status_code != 500
        max_chunks = math.ceil(fcc.MAX_RESPONSE_BYTES / 8192) + 1
        assert chunks_read[0] <= max_chunks, (
            f'Stream read {chunks_read[0]} chunks (> {max_chunks} cap for 5MB)'
        )


def test_f3_t2_account_time_count_boundary_floats():
    with IsolatedShopApp() as env:
        seed_user(env.app, 'time_user', 'time_user@example.com', 'StrongPass123!')
        seeded = seed_category_and_product(env.app)
        pid = seeded['product_id']
        assert login_web_user(env.client, 'time_user', 'StrongPass123!').status_code == 302

        for qs in ('min_hours=nan&max_hours=inf', 'min_hours=-5', 'min_hours=abc', 'max_hours=-inf'):
            resp = env.client.get(f'/api/products/{pid}/account-time-count?{qs}')
            assert resp.status_code in (200, 400), f'Unexpected status {resp.status_code} for {qs}'
            raw = resp.get_data(as_text=True)
            assert 'NaN' not in raw and 'Infinity' not in raw


def test_f3_t2_live_waitress_oversized_headers_and_body():
    with IsolatedShopApp() as env:
        with LiveWaitressServer(env.app) as srv:
            # 1. Oversized HTTP header block (> 270 KB)
            s_hdr = socket.create_connection(('127.0.0.1', srv.port), timeout=5)
            try:
                huge_header = (b'GET /auth/login HTTP/1.1\r\nHost: 127.0.0.1\r\n'
                               + b'X-Pad: ' + (b'A' * (270 * 1024)) + b'\r\n\r\n')
                s_hdr.sendall(huge_header)
                raw_resp = b''
                while True:
                    try:
                        chunk = s_hdr.recv(4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    raw_resp += chunk
                    if b'\r\n\r\n' in raw_resp:
                        break
                assert raw_resp, 'Expected HTTP 431/414/400 response on huge header, got empty close'
                status_line = raw_resp.split(b'\r\n', 1)[0]
                assert any(code in status_line for code in (b'431', b'414', b'400')), (
                    f'Expected 431/414/400 on huge header, got {status_line!r}'
                )
            finally:
                s_hdr.close()

            # 2. Oversized request-line (> 270 KB)
            s_rl = socket.create_connection(('127.0.0.1', srv.port), timeout=5)
            try:
                huge_rl = (b'GET /auth/login?q=' + (b'a' * (270 * 1024))
                           + b' HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
                s_rl.sendall(huge_rl)
                raw_rl = b''
                while True:
                    try:
                        chunk = s_rl.recv(4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    raw_rl += chunk
                    if b'\r\n\r\n' in raw_rl:
                        break
                assert raw_rl, 'Expected HTTP 414/431/400 response on huge request-line, got empty close'
                rl_status_line = raw_rl.split(b'\r\n', 1)[0]
                assert any(code in rl_status_line for code in (b'414', b'431', b'400')), (
                    f'Expected 414/431/400 on huge request-line, got {rl_status_line!r}'
                )
            finally:
                s_rl.close()

            # 3. Oversized request body (> 32 MB Content-Length)
            body_bytes = b'{"username":"' + (b'z' * (33 * 1024 * 1024)) + b'"}'
            try:
                status, _, _ = _http_request(
                    '127.0.0.1',
                    srv.port,
                    'POST',
                    '/api/auth/login',
                    headers={'Content-Type': 'application/json'},
                    body=body_bytes,
                )
                assert status == 413
            except (ConnectionError, OSError):
                pass  # Waitress may reset socket early when Content-Length exceeds limit

            # 4. Server remains healthy for legitimate traffic
            ok_status, _, _ = _http_request('127.0.0.1', srv.port, 'GET', '/auth/login')
            assert ok_status == 200


def test_f3_t2_live_waitress_concurrent_slow_sockets_no_starvation():
    with IsolatedShopApp() as env:
        with LiveWaitressServer(env.app, threads=8, channel_timeout=5) as srv:
            slow_sockets = []
            try:
                for _ in range(15):
                    sock = socket.create_connection(('127.0.0.1', srv.port), timeout=5)
                    sock.sendall(b'GET /auth/login HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: ')
                    slow_sockets.append(sock)

                t0 = time.monotonic()
                for _ in range(3):
                    status, _, _ = _http_request('127.0.0.1', srv.port, 'GET', '/auth/login')
                    assert status == 200
                elapsed = time.monotonic() - t0
                assert elapsed < 3.0, f'Slow sockets starved Waitress threads ({elapsed:.2f}s)'
            finally:
                for sock in slow_sockets:
                    try:
                        sock.close()
                    except Exception:
                        pass
