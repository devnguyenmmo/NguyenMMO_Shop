"""Shared SSRF, open-redirect, proxy URL, and safe-link validation primitives."""

import ipaddress
import re
import socket
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests

_CGNAT_NET = ipaddress.ip_network('100.64.0.0/10')
_DISALLOWED_HOST_EXACT = frozenset({'localhost', 'localhost.localdomain'})
_DISALLOWED_HOST_SUFFIXES = ('.localhost', '.local', '.internal', '.localdomain')
_AUTH_PATH_SPLIT_RE = re.compile(r'[?#]')


def _has_control_or_newline(value):
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _safe_urlsplit(value):
    try:
        return urlsplit(value)
    except ValueError:
        return None


def _url_origin(url):
    parts = _safe_urlsplit(url)
    if parts is None:
        return None
    return (parts.scheme.lower(), parts.netloc.lower())


def _authority_and_path(url):
    return _AUTH_PATH_SPLIT_RE.split(url, maxsplit=1)[0]


def _is_disallowed_ip(ip_obj):
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            return _is_disallowed_ip(ip_obj.ipv4_mapped)
        if ip_obj.sixtofour is not None and _is_disallowed_ip(ip_obj.sixtofour):
            return True
        if ip_obj.teredo is not None:
            client_ip, server_ip = ip_obj.teredo
            if _is_disallowed_ip(client_ip) or _is_disallowed_ip(server_ip):
                return True
    elif isinstance(ip_obj, ipaddress.IPv4Address):
        if ip_obj in _CGNAT_NET:
            return True

    return (
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _is_disallowed_hostname(host):
    if host in _DISALLOWED_HOST_EXACT:
        return True
    return any(host.endswith(suffix) for suffix in _DISALLOWED_HOST_SUFFIXES)


def _parse_ip_literal(host):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    # Catch non-canonical numeric IPv4 literals (decimal/octal/hex e.g. 2130706433, 0x7f000001).
    try:
        packed = socket.inet_aton(host)
    except OSError:
        return None
    return ipaddress.IPv4Address(packed)


def _validate_host_public_ips(host, port):
    cleaned_host = (host or '').strip().lower().rstrip('.')
    if not cleaned_host or '%' in cleaned_host or _is_disallowed_hostname(cleaned_host):
        return False, 'Host nội bộ không được phép'

    ip_literal = _parse_ip_literal(cleaned_host)
    if ip_literal is not None:
        if _is_disallowed_ip(ip_literal):
            return False, 'Địa chỉ IP nội bộ không được phép'
        return True, ''

    try:
        addrinfo = socket.getaddrinfo(cleaned_host, port, type=socket.SOCK_STREAM)
    except OSError:
        return False, 'Không phân giải được tên miền'

    if not addrinfo:
        return False, 'Không phân giải được tên miền'

    for entry in addrinfo:
        sockaddr = entry[4]
        if not sockaddr:
            return False, 'Địa chỉ phân giải không hợp lệ'
        raw_ip = sockaddr[0].split('%', 1)[0]
        try:
            resolved_ip = ipaddress.ip_address(raw_ip)
        except ValueError:
            return False, 'Địa chỉ phân giải không hợp lệ'
        if _is_disallowed_ip(resolved_ip):
            return False, 'Tên miền trỏ tới IP nội bộ không được phép'

    return True, ''


def _host_matches_allowed(host, allowed_hosts):
    patterns = []
    for item in allowed_hosts:
        if not isinstance(item, str):
            continue
        pat = item.strip().lower().rstrip('.')
        if pat:
            patterns.append(pat)
    if not patterns:
        return False
    for pat in patterns:
        if pat.startswith('*.'):
            suffix = pat[1:]  # '.example.com'
            if host.endswith(suffix) and len(host) > len(suffix):
                return True
        elif pat.startswith('.'):
            bare = pat[1:]
            if host == bare or host.endswith(pat):
                return True
        elif host == pat:
            return True
    return False


def validate_external_url(url, allowed_hosts=None, allow_http=True):
    """Validate an outbound HTTP(S) URL against SSRF and credential smuggling."""
    if not isinstance(url, str):
        return False, 'URL không hợp lệ'
    if not url.strip() or _has_control_or_newline(url):
        return False, 'URL chứa ký tự không hợp lệ'
    if '\\' in _authority_and_path(url):
        return False, 'URL chứa ký tự backslash không hợp lệ'

    parts = _safe_urlsplit(url.strip())
    if parts is None:
        return False, 'URL không hợp lệ'
    scheme = parts.scheme.lower()
    allowed_schemes = {'http', 'https'} if allow_http else {'https'}
    if scheme not in allowed_schemes:
        return False, 'Giao thức URL không được phép'

    if parts.username is not None or parts.password is not None or '@' in parts.netloc:
        return False, 'URL không được chứa thông tin đăng nhập'

    host = (parts.hostname or '').strip().lower().rstrip('.')
    if not host or '%' in host:
        return False, 'URL thiếu tên miền đích' if not host else 'Host nội bộ không được phép'

    try:
        port = parts.port
    except ValueError:
        return False, 'Cổng URL không hợp lệ'
    if port is not None and not (1 <= port <= 65535):
        return False, 'Cổng URL không hợp lệ'

    if allowed_hosts is not None and not _host_matches_allowed(host, allowed_hosts):
        return False, 'Tên miền đích không nằm trong danh sách cho phép'

    target_port = port if port is not None else (443 if scheme == 'https' else 80)
    return _validate_host_public_ips(host, target_port)


def validate_redirect_hop(base_url, location, allowed_hosts=None, allow_http=True):
    """Resolve and validate a single HTTP redirect Location header."""
    if not isinstance(location, str) or not location.strip() or _has_control_or_newline(location):
        return False, 'Redirect Location không hợp lệ'
    cleaned_loc = location.strip()
    if '\\' in _authority_and_path(cleaned_loc):
        return False, 'Redirect Location chứa ký tự backslash không hợp lệ'
    try:
        resolved = urljoin(base_url, cleaned_loc)
    except ValueError:
        return False, 'Redirect Location không hợp lệ'
    ok, reason = validate_external_url(resolved, allowed_hosts=allowed_hosts, allow_http=allow_http)
    if not ok:
        return False, reason
    return True, resolved


def _validate_request_proxies(proxies_arg):
    if proxies_arg is None:
        return
    if isinstance(proxies_arg, str):
        if proxies_arg.strip():
            ok, reason = validate_proxy_url(proxies_arg)
            if not ok:
                raise ValueError(reason)
        return
    if isinstance(proxies_arg, dict):
        for proxy_val in proxies_arg.values():
            if proxy_val is None or (isinstance(proxy_val, str) and not proxy_val.strip()):
                continue
            ok, reason = validate_proxy_url(proxy_val)
            if not ok:
                raise ValueError(reason)
        return
    raise ValueError('Cấu hình proxy không hợp lệ')


def safe_request(
    method,
    url,
    *,
    session=None,
    allowed_hosts=None,
    allow_http=True,
    max_redirects=5,
    timeout=15,
    verify=True,
    **kwargs,
):
    """Perform an outbound HTTP(S) request with TLS verification and per-hop SSRF validation."""
    if verify is False or not verify:
        raise ValueError('TLS verification cannot be disabled')

    request_kwargs = dict(kwargs)
    request_kwargs.pop('allow_redirects', None)
    if 'proxies' in request_kwargs:
        _validate_request_proxies(request_kwargs['proxies'])
    if isinstance(request_kwargs.get('headers'), dict):
        request_kwargs['headers'] = dict(request_kwargs['headers'])
    elif request_kwargs.get('headers') is not None:
        request_kwargs['headers'] = dict(request_kwargs['headers'])

    requester = session if session is not None else requests
    current_url = url
    current_method = method

    for _ in range(max_redirects + 1):
        ok, reason = validate_external_url(
            current_url,
            allowed_hosts=allowed_hosts,
            allow_http=allow_http,
        )
        if not ok:
            raise ValueError(reason)

        resp = requester.request(
            current_method,
            current_url,
            timeout=timeout,
            verify=True,
            allow_redirects=False,
            **request_kwargs,
        )
        has_location = bool(resp.headers) and ('Location' in resp.headers or 'location' in resp.headers)
        if 300 <= resp.status_code < 400 and has_location:
            location = resp.headers['Location'] if 'Location' in resp.headers else resp.headers['location']
            resp.close()
            hop_ok, hop_result = validate_redirect_hop(
                current_url,
                location,
                allowed_hosts=allowed_hosts,
                allow_http=allow_http,
            )
            if not hop_ok:
                raise ValueError(hop_result)

            upper_method = str(current_method).upper()
            if (resp.status_code in (301, 302) and upper_method == 'POST') or (
                resp.status_code == 303 and upper_method not in ('GET', 'HEAD')
            ):
                current_method = 'GET'
                for body_key in ('data', 'json', 'files'):
                    request_kwargs.pop(body_key, None)
                if isinstance(request_kwargs.get('headers'), dict):
                    for h_key in list(request_kwargs['headers'].keys()):
                        if h_key.lower() in ('content-length', 'content-type'):
                            request_kwargs['headers'].pop(h_key, None)

            if _url_origin(current_url) != _url_origin(hop_result):
                if isinstance(request_kwargs.get('headers'), dict):
                    for h_key in list(request_kwargs['headers'].keys()):
                        if h_key.lower() in ('authorization', 'cookie', 'proxy-authorization'):
                            request_kwargs['headers'].pop(h_key, None)

            current_url = hop_result
            continue
        return resp

    raise requests.TooManyRedirects('Too many redirects')


def validate_proxy_url(proxy_url):
    """Validate a proxy URL (allows proxy auth, requires valid port, blocks internal IPs)."""
    if not isinstance(proxy_url, str):
        return False, 'Proxy URL không hợp lệ'
    if not proxy_url.strip() or _has_control_or_newline(proxy_url) or '\\' in proxy_url:
        return False, 'Proxy URL chứa ký tự không hợp lệ'

    raw = proxy_url.strip()
    candidate = raw if '://' in raw else f'http://{raw}'
    parts = _safe_urlsplit(candidate)
    if parts is None:
        return False, 'Proxy URL không hợp lệ'

    scheme = parts.scheme.lower()
    if scheme not in {'http', 'https', 'socks5', 'socks5h'}:
        return False, 'Giao thức proxy không được phép'

    if parts.path not in ('', '/') or parts.query or parts.fragment:
        return False, 'Proxy URL không được chứa đường dẫn hoặc tham số'

    host = (parts.hostname or '').strip().lower().rstrip('.')
    if not host or '%' in host:
        return False, 'Proxy URL thiếu địa chỉ máy chủ' if not host else 'Host nội bộ không được phép'

    try:
        port = parts.port
    except ValueError:
        return False, 'Cổng proxy không hợp lệ'
    if port is None or not (1 <= port <= 65535):
        return False, 'Proxy URL phải có cổng hợp lệ (1-65535)'

    return _validate_host_public_ips(host, port)


def _normalize_redirect_candidate(target, same_host=None):
    if not isinstance(target, str) or not target or _has_control_or_newline(target):
        return None
    if target != target.strip() or '\\' in target:
        return None

    candidate = target
    if same_host is not None:
        parts = _safe_urlsplit(target)
        if parts is None:
            return None
        if parts.scheme or parts.netloc:
            if parts.scheme.lower() not in ('http', 'https'):
                return None
            if parts.username is not None or parts.password is not None or '@' in parts.netloc:
                return None
            if parts.netloc.lower() != same_host.lower():
                return None
            candidate = urlunsplit(('', '', parts.path or '/', parts.query, parts.fragment))

    parts = _safe_urlsplit(candidate)
    if parts is None:
        return None
    if parts.scheme or parts.netloc:
        return None
    if not parts.path.startswith('/') or parts.path.startswith('//'):
        return None
    if not candidate.startswith('/') or candidate.startswith('//'):
        return None
    return candidate


def is_safe_redirect_target(target, same_host=None):
    """Return True if target is a safe relative redirect (or matches same_host)."""
    return _normalize_redirect_candidate(target, same_host=same_host) is not None


def safe_redirect_target(target, fallback='/', same_host=None):
    """Return a validated relative redirect path, or fallback if unsafe."""
    normalized = _normalize_redirect_candidate(target, same_host=same_host)
    return normalized if normalized is not None else fallback


def safe_http_url(url, allow_relative=True):
    """Sanitize a user-supplied link URL for safe href rendering (blocks javascript:/data:/vbscript:)."""
    if not isinstance(url, str) or _has_control_or_newline(url):
        return None
    cleaned = url.strip()
    if not cleaned or '\\' in _authority_and_path(cleaned):
        return None

    parts = _safe_urlsplit(cleaned)
    if parts is None:
        return None
    if parts.scheme:
        scheme = parts.scheme.lower()
        if scheme not in ('http', 'https'):
            return None
        if parts.username is not None or parts.password is not None or '@' in parts.netloc:
            return None
        if not (parts.hostname or '').strip():
            return None
        try:
            port = parts.port
        except ValueError:
            return None
        if port is not None and not (1 <= port <= 65535):
            return None
        return cleaned

    if not allow_relative:
        return None
    return cleaned if is_safe_redirect_target(cleaned) else None
