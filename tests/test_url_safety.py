"""Unit tests for utils/url_safety.py (SSRF, redirects, proxies, safe href links)."""
import os
import socket
import sys
import unittest
from unittest.mock import MagicMock, patch

import requests

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from utils.url_safety import (
    is_safe_redirect_target,
    safe_http_url,
    safe_redirect_target,
    safe_request,
    validate_external_url,
    validate_proxy_url,
    validate_redirect_hop,
    _validate_host_public_ips,
)


def _mock_addrinfo(ip):
    family = socket.AF_INET6 if ':' in ip else socket.AF_INET
    return [(family, socket.SOCK_STREAM, 6, '', (ip, 443))]


class ExternalUrlValidationTests(unittest.TestCase):
    def test_rejects_disallowed_schemes_controls_creds_and_backslash(self):
        bad_urls = [
            '',
            '   ',
            None,
            'file:///etc/passwd',
            'ftp://example.com/file',
            'gopher://127.0.0.1:6379/_INFO',
            'javascript:alert(1)',
            'data:text/html,<script>alert(1)</script>',
            'https://user:pass@93.184.216.34/',
            'https://user@93.184.216.34/',
            'https://93.184.216.34\r\n/evil',
            'https://93.184.216.34/\tadmin',
            'https://93.184.216.34\\@127.0.0.1',
            'https://93.184.216.34:99999/test',
        ]
        for url in bad_urls:
            with self.subTest(url=url):
                ok, _ = validate_external_url(url)
                self.assertFalse(ok)

    def test_rejects_internal_loopback_metadata_cgnat_and_obfuscated_ips(self):
        internal_urls = [
            'http://127.0.0.1/',
            'http://127.0.0.2:8080/',
            'http://169.254.169.254/latest/meta-data/',
            'http://10.0.0.1/',
            'http://172.16.0.1/',
            'http://192.168.1.1/',
            'http://100.64.0.1/',
            'http://0.0.0.0/',
            'http://[::1]/',
            'http://[::ffff:127.0.0.1]/',
            'http://[::ffff:169.254.169.254]/',
            'http://[fc00::1]/',
            'http://[fe80::1]/',
            'http://[2002:7f00:0001::1]/',  # 6to4 -> 127.0.0.1
            'http://[2001:0:53aa:64c::80ff:fffe]/',  # Teredo client -> 127.0.0.1
            'http://localhost/admin',
            'http://api.localhost/admin',
            'http://metadata.google.internal/',
            'http://printer.local/',
            'http://2130706433/',
            'http://0x7f000001/',
            'http://0177.0.0.1/',
        ]
        for url in internal_urls:
            with self.subTest(url=url):
                ok, _ = validate_external_url(url)
                self.assertFalse(ok)

    def test_allow_http_and_allowed_hosts_rules(self):
        with patch('utils.url_safety.socket.getaddrinfo', return_value=_mock_addrinfo('157.240.1.35')):
            self.assertTrue(validate_external_url('https://www.facebook.com/post/1')[0])
            self.assertTrue(validate_external_url('http://www.facebook.com/post/1', allow_http=True)[0])
            self.assertFalse(validate_external_url('http://www.facebook.com/post/1', allow_http=False)[0])

            # Exact, wildcard, leading dot, and empty list
            self.assertTrue(
                validate_external_url('https://www.facebook.com/x', allowed_hosts=['*.facebook.com'])[0]
            )
            self.assertFalse(
                validate_external_url('https://facebook.com/x', allowed_hosts=['*.facebook.com'])[0]
            )
            self.assertFalse(
                validate_external_url('https://evilfacebook.com/x', allowed_hosts=['*.facebook.com'])[0]
            )
            self.assertTrue(
                validate_external_url('https://facebook.com/x', allowed_hosts=['.facebook.com'])[0]
            )
            self.assertTrue(
                validate_external_url('https://m.facebook.com/x', allowed_hosts=['.facebook.com'])[0]
            )
            self.assertFalse(
                validate_external_url('https://www.facebook.com/x', allowed_hosts=[])[0]
            )

    def test_dns_resolving_to_private_or_mixed_ip_rejected(self):
        mixed = _mock_addrinfo('93.184.216.34') + _mock_addrinfo('10.0.0.5')
        with patch('utils.url_safety.socket.getaddrinfo', return_value=mixed):
            ok, _ = validate_external_url('https://rebind.example.com/')
            self.assertFalse(ok)

        with patch('utils.url_safety.socket.getaddrinfo', side_effect=OSError('nxdomain')):
            ok, _ = validate_external_url('https://nxdomain.example.com/')
            self.assertFalse(ok)

    def test_rejects_malformed_bracketed_urls_without_raising_value_error(self):
        for bad in (
            'https://[invalid/',
            'https://foo]bar/',
            'http://[invalid:8080',
            '//[invalid',
            'https://[::1',
        ):
            with self.subTest(bad=bad):
                ok, _ = validate_external_url(bad)
                self.assertFalse(ok)
                ok_hop, _ = validate_redirect_hop('https://example.com/', bad)
                self.assertFalse(ok_hop)

    def test_rejects_ipv6_zone_ids(self):
        for zoned in (
            'http://[2001:4860:4860::8888%eth0]/',
            'http://[2001:4860:4860::8888%25eth0]/',
            'https://[fe80::1%eth0]/',
        ):
            with self.subTest(zoned=zoned):
                self.assertFalse(validate_external_url(zoned)[0])
        self.assertFalse(_validate_host_public_ips('2001:4860:4860::8888%eth0', 80)[0])
        self.assertFalse(validate_proxy_url('http://[2001:4860:4860::8888%eth0]:8080')[0])


class SafeRequestAndRedirectHopTests(unittest.TestCase):
    def test_safe_request_rejects_verify_false(self):
        with self.assertRaises(ValueError):
            safe_request('GET', 'https://93.184.216.34/', verify=False)

    def test_safe_request_blocks_redirect_to_metadata_before_second_call(self):
        session = MagicMock()
        r1 = MagicMock(status_code=302, headers={'Location': 'http://169.254.169.254/latest/meta-data/'})
        session.request.return_value = r1

        with patch('utils.url_safety.socket.getaddrinfo', return_value=_mock_addrinfo('157.240.1.35')):
            with self.assertRaises(ValueError):
                safe_request('GET', 'https://www.facebook.com/a', session=session)

        session.request.assert_called_once()
        r1.close.assert_called_once()

    def test_safe_request_follows_safe_redirect_and_caps_max_redirects(self):
        session = MagicMock()
        r1 = MagicMock(status_code=302, headers={'Location': 'https://m.facebook.com/final'})
        r2 = MagicMock(status_code=200, headers={})
        session.request.side_effect = [r1, r2]

        with patch('utils.url_safety.socket.getaddrinfo', return_value=_mock_addrinfo('157.240.1.35')):
            resp = safe_request(
                'GET',
                'https://www.facebook.com/start',
                session=session,
                allowed_hosts=['.facebook.com'],
                allow_redirects=True,  # must be forced to False internally
            )
        self.assertIs(resp, r2)
        self.assertEqual(session.request.call_count, 2)
        self.assertFalse(session.request.call_args_list[0].kwargs['allow_redirects'])
        self.assertTrue(session.request.call_args_list[0].kwargs['verify'])

        # Loop exceeding max_redirects
        loop_session = MagicMock()
        loop_session.request.return_value = MagicMock(status_code=302, headers={'Location': 'https://www.facebook.com/loop'})
        with patch('utils.url_safety.socket.getaddrinfo', return_value=_mock_addrinfo('157.240.1.35')):
            with self.assertRaises(requests.TooManyRedirects):
                safe_request('GET', 'https://www.facebook.com/loop', session=loop_session, max_redirects=2)

    def test_validate_redirect_hop_blocks_protocol_relative_internal(self):
        ok, _ = validate_redirect_hop('https://www.facebook.com/a', '//127.0.0.1/admin')
        self.assertFalse(ok)
        ok, _ = validate_redirect_hop('https://www.facebook.com/a', '\\\\127.0.0.1/admin')
        self.assertFalse(ok)

    def test_safe_request_validates_proxies_before_request(self):
        for bad_proxies in (
            {'https': 'http://127.0.0.1:8080'},
            {'http': 'http://169.254.169.254:80'},
            'http://10.0.0.1:3128',
            ['http://8.8.8.8:8080'],
        ):
            with self.subTest(bad_proxies=bad_proxies):
                session = MagicMock()
                with self.assertRaises(ValueError):
                    safe_request('GET', 'https://8.8.8.8/', session=session, proxies=bad_proxies)
                session.request.assert_not_called()

        session = MagicMock()
        session.request.return_value = MagicMock(status_code=200, headers={})
        resp = safe_request(
            'GET',
            'https://8.8.8.8/',
            session=session,
            proxies={'http': '', 'https': 'http://8.8.8.8:8080'},
        )
        self.assertEqual(resp.status_code, 200)
        session.request.assert_called_once()

    def test_safe_request_downgrades_post_and_strips_auth_headers_cross_origin(self):
        for code in (301, 302, 303):
            with self.subTest(status_code=code):
                session = MagicMock()
                r1 = MagicMock(status_code=code, headers={'Location': 'https://other.example.com/landing'})
                r2 = MagicMock(status_code=200, headers={})
                session.request.side_effect = [r1, r2]
                orig_headers = {
                    'Authorization': 'Bearer secret',
                    'Cookie': 'sid=abc',
                    'Proxy-Authorization': 'Basic xyz',
                    'Content-Length': '12',
                    'Content-Type': 'application/json',
                    'Accept': 'application/json',
                }
                with patch('utils.url_safety.socket.getaddrinfo', return_value=_mock_addrinfo('93.184.216.34')):
                    resp = safe_request(
                        'POST',
                        'https://start.example.com/submit',
                        session=session,
                        data={'k': 'v'},
                        json={'k': 'v'},
                        headers=orig_headers,
                    )
                self.assertIs(resp, r2)
                self.assertEqual(session.request.call_count, 2)
                second_call = session.request.call_args_list[1]
                self.assertEqual(second_call.args[0], 'GET')
                self.assertNotIn('data', second_call.kwargs)
                self.assertNotIn('json', second_call.kwargs)
                sent_headers = second_call.kwargs['headers']
                for stripped in ('Authorization', 'Cookie', 'Proxy-Authorization', 'Content-Length', 'Content-Type'):
                    self.assertNotIn(stripped, sent_headers)
                self.assertEqual(sent_headers['Accept'], 'application/json')
                # Caller's dict must not be mutated
                self.assertIn('Authorization', orig_headers)

        # Same-origin redirect keeps Authorization/Cookie
        session_same = MagicMock()
        r1 = MagicMock(status_code=302, headers={'Location': '/next'})
        r2 = MagicMock(status_code=200, headers={})
        session_same.request.side_effect = [r1, r2]
        with patch('utils.url_safety.socket.getaddrinfo', return_value=_mock_addrinfo('93.184.216.34')):
            safe_request(
                'GET',
                'https://start.example.com/first',
                session=session_same,
                headers={'Authorization': 'Bearer keep', 'Cookie': 'a=1'},
            )
        same_headers = session_same.request.call_args_list[1].kwargs['headers']
        self.assertEqual(same_headers['Authorization'], 'Bearer keep')
        self.assertEqual(same_headers['Cookie'], 'a=1')


class ProxyAndRedirectHelperTests(unittest.TestCase):
    def test_validate_proxy_url(self):
        for good in (
            'http://user:pass@8.8.8.8:8080',
            '8.8.8.8:8080',
            'user:pass@8.8.8.8:3128',
            'socks5://8.8.8.8:1080',
            'socks5h://user:pass@8.8.8.8:1080',
        ):
            with self.subTest(good=good):
                self.assertTrue(validate_proxy_url(good)[0])

        for bad in (
            'http://127.0.0.1:8080',
            'http://169.254.169.254:80',
            '10.0.0.5:3128',
            'http://[::1]:8080',
            'http://[invalid:8080',
            'http://[2001:4860:4860::8888%eth0]:8080',
            'http://8.8.8.8',  # missing port
            'http://8.8.8.8:99999',
            'http://8.8.8.8:8080/smuggle',
            'http://8.8.8.8:8080?q=1',
            'ftp://8.8.8.8:21',
            'http://8.8.8.8:8080\n',
            'http://8.8.8.8:8080\\',
        ):
            with self.subTest(bad=bad):
                self.assertFalse(validate_proxy_url(bad)[0])

        with patch('utils.url_safety.socket.getaddrinfo', return_value=_mock_addrinfo('192.168.1.10')):
            self.assertFalse(validate_proxy_url('http://proxy.internal.test:8080')[0])

    def test_safe_redirect_target(self):
        self.assertTrue(is_safe_redirect_target('/'))
        self.assertTrue(is_safe_redirect_target('/admin/orders?page=2#top'))
        self.assertEqual(safe_redirect_target('/orders?p=1'), '/orders?p=1')
        self.assertEqual(
            safe_redirect_target('https://shop.example.com/admin/users?page=3', same_host='shop.example.com'),
            '/admin/users?page=3',
        )

        unsafe = [
            'https://evil.com/phish',
            'http://evil.com',
            '//evil.com',
            '///evil.com',
            '/\\evil.com',
            '\\/evil.com',
            '\\evil.com',
            '/\t/evil.com',
            '/\r\nLocation: https://evil.com',
            ' /admin',
            'javascript:alert(1)',
            '//[invalid',
            'https://[invalid/x',
            'https://foo]bar/x',
            '',
            None,
        ]
        for target in unsafe:
            with self.subTest(target=target):
                self.assertFalse(is_safe_redirect_target(target))
                self.assertEqual(safe_redirect_target(target, fallback='/home'), '/home')
                self.assertFalse(is_safe_redirect_target(target, same_host='example.com'))
                self.assertEqual(safe_redirect_target(target, fallback='/home', same_host='example.com'), '/home')

        self.assertFalse(is_safe_redirect_target('https://evil.com/admin', same_host='shop.example.com'))

    def test_safe_http_url(self):
        self.assertEqual(safe_http_url('https://example.com/a?b=1'), 'https://example.com/a?b=1')
        self.assertEqual(safe_http_url('http://example.com'), 'http://example.com')
        self.assertEqual(safe_http_url('/tools', allow_relative=True), '/tools')
        self.assertIsNone(safe_http_url('/tools', allow_relative=False))

        for bad in (
            'javascript:alert(1)',
            'java\tscript:alert(1)',
            'data:text/html,<script>',
            'vbscript:msgbox(1)',
            '//evil.com',
            '/\\evil.com',
            'https://user:pass@example.com',
            'http://example.com\n',
            'https://[invalid/',
            'https://foo]bar/',
            '//[invalid',
            '',
            None,
        ):
            with self.subTest(bad=bad):
                self.assertIsNone(safe_http_url(bad))


if __name__ == '__main__':
    unittest.main()
