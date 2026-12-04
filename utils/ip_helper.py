"""
Utility functions for getting real client IP address
Handles various proxy scenarios: Cloudflare, Nginx, local development
"""

from functools import lru_cache
import hmac
import ipaddress
import os

from flask import current_app, g, has_app_context, request

DEFAULT_TRUSTED_PROXY_CIDRS = ('127.0.0.1/8', '::1/128')
_TRUTHY = {'1', 'true', 'yes', 'on'}
_FALSY = {'0', 'false', 'no', 'off'}


def _parse_ip(raw):
    """Parse and normalize an IPv4/IPv6 literal, unwrapping IPv4-mapped IPv6."""
    if not isinstance(raw, str):
        return None
    val = raw.strip()
    if not val or len(val) > 64 or '%' in val:
        return None
    try:
        ip_obj = ipaddress.ip_address(val)
    except ValueError:
        return None
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


@lru_cache(maxsize=64)
def _parse_trusted_cidrs_tuple(entries):
    networks = []
    for entry in entries:
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            continue
    return tuple(networks)


def _get_trusted_networks():
    raw = DEFAULT_TRUSTED_PROXY_CIDRS
    if has_app_context() and 'TRUSTED_PROXY_CIDRS' in current_app.config:
        cfg_val = current_app.config['TRUSTED_PROXY_CIDRS']
        if cfg_val is not None:
            raw = cfg_val
    elif 'TRUSTED_PROXY_CIDRS' in os.environ:
        raw = os.environ['TRUSTED_PROXY_CIDRS']

    if isinstance(raw, str):
        entries = tuple(p.strip() for p in raw.split(',') if p.strip())
    elif isinstance(raw, (list, tuple, set, frozenset)):
        entries = tuple(str(p).strip() for p in raw if str(p).strip())
    else:
        entries = ()
    return _parse_trusted_cidrs_tuple(entries)


def _is_failover_authenticated():
    if has_app_context() and (
        getattr(g, 'failover_verified', False)
        or getattr(g, '_failover_authenticated', False)
    ):
        return True
    if has_app_context() and 'FAILOVER_ENABLED' in current_app.config:
        failover_enabled = _parse_bool_flag(current_app.config['FAILOVER_ENABLED'])
    else:
        failover_enabled = os.environ.get('FAILOVER_ENABLED') == '1'
    if not failover_enabled:
        return False
    secret = os.environ.get('FAILOVER_ORIGIN_SECRET', '')
    if len(secret.strip()) < 32:
        return False
    supplied = request.headers.get('X-Failover-Key', '')
    if not supplied:
        return False
    return hmac.compare_digest(supplied.encode('utf-8'), secret.encode('utf-8'))


def _parse_bool_flag(val):
    if isinstance(val, str):
        lowered = val.strip().lower()
        if lowered in _TRUTHY:
            return True
        if lowered in _FALSY:
            return False
        return False
    return bool(val)


def _should_trust_proxy_headers(failover_authed):
    if has_app_context() and 'TRUST_PROXY_HEADERS' in current_app.config:
        cfg_val = current_app.config['TRUST_PROXY_HEADERS']
        if cfg_val is not None:
            return _parse_bool_flag(cfg_val)
    env_val = os.environ.get('TRUST_PROXY_HEADERS', '').strip()
    if env_val != '':
        return env_val.lower() in _TRUTHY
    if failover_authed:
        return True
    if has_app_context() and current_app.config.get('TESTING'):
        return False
    return True


def _extract_rightmost_untrusted_xff(trusted_nets):
    header_values = request.headers.getlist('X-Forwarded-For')
    if not header_values:
        return None
    tokens = []
    for value in header_values:
        if value:
            tokens.extend(value.split(','))
    last_trusted = None
    for token in reversed(tokens):
        hop_ip = _parse_ip(token)
        if hop_ip is None:
            break
        if any(hop_ip in net for net in trusted_nets):
            last_trusted = str(hop_ip)
            continue
        return str(hop_ip)
    return last_trusted


def get_real_ip():
    """
    Get the real client IP address, trusting proxy headers only from trusted peers.

    Priority order (when peer is trusted or failover-authenticated):
    1. CF-Connecting-IP (Cloudflare)
    2. X-Real-IP (Nginx/reverse proxy)
    3. Right-most untrusted hop in X-Forwarded-For
    4. Validated request.remote_addr (fallback '127.0.0.1')

    Returns:
        str: Validated client IP address (<= 45 chars)
    """
    peer_ip = _parse_ip(request.remote_addr)
    fallback = str(peer_ip) if peer_ip is not None else '127.0.0.1'

    failover_authed = _is_failover_authenticated()
    if not _should_trust_proxy_headers(failover_authed):
        return fallback

    trusted_nets = _get_trusted_networks()
    peer_trusted = failover_authed or (
        peer_ip is not None and any(peer_ip in net for net in trusted_nets)
    )
    if not peer_trusted:
        return fallback

    # 1. Cloudflare
    cf_ip = _parse_ip(request.headers.get('CF-Connecting-IP'))
    if cf_ip is not None:
        return str(cf_ip)

    # 2. Nginx / Worker X-Real-IP
    real_ip = _parse_ip(request.headers.get('X-Real-IP'))
    if real_ip is not None:
        return str(real_ip)

    # 3. X-Forwarded-For: right-most untrusted hop
    xff_ip = _extract_rightmost_untrusted_xff(trusted_nets)
    if xff_ip is not None:
        return xff_ip

    return fallback


def parse_user_agent(user_agent_string):
    """
    Parse User-Agent string to extract browser name and version.

    Args:
        user_agent_string (str): Raw User-Agent header

    Returns:
        str: Friendly browser name (e.g., "Chrome 120", "Firefox 115")
    """
    if not user_agent_string:
        return 'Unknown Browser'

    ua = user_agent_string.lower()

    # Chrome (check before Safari as Chrome includes Safari in UA)
    if 'chrome' in ua and 'edg' not in ua:
        try:
            version = ua.split('chrome/')[1].split('.')[0]
            return f'Chrome {version}'
        except:
            return 'Chrome'

    # Edge (Chromium-based)
    if 'edg/' in ua or 'edge/' in ua:
        try:
            if 'edg/' in ua:
                version = ua.split('edg/')[1].split('.')[0]
            else:
                version = ua.split('edge/')[1].split('.')[0]
            return f'Edge {version}'
        except:
            return 'Edge'

    # Firefox
    if 'firefox' in ua:
        try:
            version = ua.split('firefox/')[1].split('.')[0]
            return f'Firefox {version}'
        except:
            return 'Firefox'

    # Safari (check after Chrome/Edge)
    if 'safari' in ua and 'chrome' not in ua:
        try:
            version = ua.split('version/')[1].split('.')[0]
            return f'Safari {version}'
        except:
            return 'Safari'

    # Opera
    if 'opr/' in ua or 'opera' in ua:
        try:
            if 'opr/' in ua:
                version = ua.split('opr/')[1].split('.')[0]
            else:
                version = ua.split('opera/')[1].split('.')[0]
            return f'Opera {version}'
        except:
            return 'Opera'

    # Mobile browsers
    if 'mobile' in ua or 'android' in ua:
        if 'chrome' in ua:
            return 'Chrome Mobile'
        elif 'safari' in ua:
            return 'Safari Mobile'
        else:
            return 'Mobile Browser'

    # Fallback: return first 50 chars
    return user_agent_string[:50] + ('...' if len(user_agent_string) > 50 else '')
