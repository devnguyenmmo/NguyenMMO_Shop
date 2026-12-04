"""check.py - Chạy độc lập check comment Facebook, không phụ thuộc app.py."""
import html
import io
import json
import random
import re
import socket
import sys
import time
import zlib
from datetime import datetime
from urllib.parse import parse_qs, urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection as _Urllib3HTTPConnection
from urllib3.connection import HTTPSConnection as _Urllib3HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool as _Urllib3HTTPConnectionPool
from urllib3.connectionpool import HTTPSConnectionPool as _Urllib3HTTPSConnectionPool
from urllib3.exceptions import ConnectTimeoutError as _Urllib3ConnectTimeoutError
from urllib3.util import connection as _urllib3_connection

from utils.url_safety import (
    safe_request,
    validate_external_url,
    validate_proxy_url,
)

try:
    import zstandard as zstd
except ImportError:
    zstd = None

try:
    import brotli as _brotli
except ImportError:
    try:
        import brotlicffi as _brotli
    except ImportError:
        _brotli = None


# ============== Cấu hình ==============
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36",
]

ACCEPT_LANGS = [
    "en-US,en;q=0.9",
    "en-GB,en;q=0.9",
    "vi-VN,vi;q=0.9,en;q=0.8",
]

PLATFORMS = ['"Windows"', '"macOS"', '"Linux"']

MAX_RESPONSE_BYTES = 5 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 10 * 1024 * 1024
FETCH_CONNECT_TIMEOUT = 8
FETCH_TIMEOUT = 20
FETCH_RETRIES = 2
ALLOWED_FACEBOOK_HOSTS = (
    "facebook.com",
    "*.facebook.com",
    "fb.com",
    "*.fb.com",
    "fbcdn.net",
    "*.fbcdn.net",
)
_HARD_ERROR_ROUTE_MARKERS = (
    '"canonicalRouteName":"comet.fbweb.CometErrorRoute"',
    '"canonicalRouteName": "comet.fbweb.CometErrorRoute"',
    "<title>Error</title>",
)
_AGE_GATE_ROUTE_MARKERS = (
    "CometAgeInappropriateLoggedOutErrorRoute",
)
_LOGIN_REQUIRED_ROUTE_MARKERS = (
    '"canonicalRouteName":"comet.fbweb.CometLoginRoute"',
    '"canonicalRouteName": "comet.fbweb.CometLoginRoute"',
    "CometContentUnavailableLoggedOutRoute",
)

RECHECK_REASON_AGE_GATED = "Bài viết giới hạn độ tuổi khi chưa đăng nhập"
RECHECK_REASON_LOGIN_REQUIRED = "Bài viết yêu cầu đăng nhập Facebook"
RECHECK_REASON_BROKEN_OR_UNAVAILABLE = "Link bài viết lỗi hoặc nội dung đã bị ẩn/xóa"
RECHECK_REASON_EMPTY_RESPONSE = "Facebook không trả về dữ liệu (có thể bị giới hạn tạm thời)"


def _validate_proxies_arg(proxies):
    if not proxies:
        return True, ""
    if isinstance(proxies, str):
        return validate_proxy_url(proxies)
    if isinstance(proxies, dict):
        for proxy_val in proxies.values():
            if not proxy_val:
                continue
            ok, reason = validate_proxy_url(str(proxy_val))
            if not ok:
                return False, reason
        return True, ""
    return False, "Cấu hình proxy không hợp lệ"


_LOGIN_CANONICAL_RE = re.compile(
    r'<link\b[^>]*\brel=["\']canonical["\'][^>]*\bhref=["\']https?://[^"\']*facebook\.com/login(?:[/?#"\']|$)',
    re.IGNORECASE,
)
_LOGIN_REDIRECT_SCRIPT_RE = re.compile(
    r'facebook\.com(?:\\/|/)login(?:\\/|/)\?next=',
    re.IGNORECASE,
)
_TARGET_URL_ECHO_PREFIX = r'(?:comment_id(?:%3D|=)|"focusCommentID"\s*:\s*"|"comment_id"\s*:\s*")'


def _is_login_required_response(text, response_url=None):
    if response_url:
        path = (urlparse(str(response_url)).path or "").lower()
        if path == "/login" or path.startswith("/login/"):
            return True
    if not text:
        return False
    if _has_any_marker(text, _LOGIN_REQUIRED_ROUTE_MARKERS):
        return True
    if _LOGIN_CANONICAL_RE.search(text):
        return True
    if "<title>Redirecting...</title>" in text and _LOGIN_REDIRECT_SCRIPT_RE.search(text):
        return True
    if (
        "<title>Facebook</title>" in text
        and 'name="email"' in text
        and 'name="pass"' in text
    ):
        return True
    return False


def _is_non_content_response(text, response_url=None):
    return (
        _is_login_required_response(text, response_url=response_url)
        or _has_any_marker(text, _AGE_GATE_ROUTE_MARKERS)
        or _has_any_marker(text, _HARD_ERROR_ROUTE_MARKERS)
    )


class _IPv4FirstConnectionMixin:
    """Prefer IPv4 (AF_INET) before IPv6 because Facebook redirects dual-stack IPv6 requests to /login."""

    def _new_conn(self):
        dns_host = getattr(self, "_dns_host", self.host)
        host = dns_host.strip("[]") if isinstance(dns_host, str) else dns_host
        try:
            host.encode("idna")
        except UnicodeError:
            return super()._new_conn()

        try:
            ipv4_infos = socket.getaddrinfo(host, self.port, socket.AF_INET, socket.SOCK_STREAM)
        except socket.gaierror:
            return super()._new_conn()

        if not ipv4_infos:
            return super()._new_conn()

        last_err = None
        for _, _, _, _, sa in ipv4_infos:
            try:
                sock = _urllib3_connection.create_connection(
                    (sa[0], self.port),
                    self.timeout,
                    source_address=getattr(self, "source_address", None),
                    socket_options=getattr(self, "socket_options", None),
                )
                sys.audit("http.client.connect", self, self.host, self.port)
                return sock
            except (socket.timeout, TimeoutError, OSError) as exc:
                last_err = exc

        try:
            return super()._new_conn()
        except Exception:
            if isinstance(last_err, (socket.timeout, TimeoutError)):
                raise _Urllib3ConnectTimeoutError(
                    self,
                    f"Connection to {self.host} timed out. (connect timeout={self.timeout})",
                ) from last_err
            raise


class _IPv4FirstHTTPConnection(_IPv4FirstConnectionMixin, _Urllib3HTTPConnection):
    pass


class _IPv4FirstHTTPSConnection(_IPv4FirstConnectionMixin, _Urllib3HTTPSConnection):
    pass


class _IPv4FirstHTTPConnectionPool(_Urllib3HTTPConnectionPool):
    ConnectionCls = _IPv4FirstHTTPConnection


class _IPv4FirstHTTPSConnectionPool(_Urllib3HTTPSConnectionPool):
    ConnectionCls = _IPv4FirstHTTPSConnection


class _IPv4FirstHTTPAdapter(HTTPAdapter):
    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        super().init_poolmanager(connections, maxsize, block=block, **pool_kwargs)
        self.poolmanager.pool_classes_by_scheme = {
            "http": _IPv4FirstHTTPConnectionPool,
            "https": _IPv4FirstHTTPSConnectionPool,
        }


# ============== Helper ==============
def create_session(proxies=None):
    ok, reason = _validate_proxies_arg(proxies)
    if not ok:
        raise ValueError(reason or "Proxy không hợp lệ")
    s = requests.Session()
    s.trust_env = False
    if proxies:
        s.proxies.update(proxies)
    else:
        adapter = _IPv4FirstHTTPAdapter()
        s.mount("https://", adapter)
        s.mount("http://", adapter)
    return s


def _request_timeout(read_timeout=None):
    read_val = FETCH_TIMEOUT if read_timeout is None else read_timeout
    return (min(FETCH_CONNECT_TIMEOUT, read_val), read_val)


def get_facebook_cookies(session=None, proxies=None, max_retries=FETCH_RETRIES):
    owns_session = session is None
    s = session or create_session(proxies=proxies)
    headers = {
        "User-Agent": random.choice(USER_AGENTS),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": random.choice(ACCEPT_LANGS),
        "Upgrade-Insecure-Requests": "1",
        "Connection": "keep-alive",
        "Sec-Fetch-Dest": "document",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "none",
        "Sec-Fetch-User": "?1",
    }
    last_exc = None
    try:
        for attempt in range(max(1, int(max_retries or 1))):
            resp = None
            try:
                # stream=True: only read response headers (Set-Cookie), never block
                # downloading/reading Facebook's ~380KB+ chunked homepage body.
                resp = safe_request(
                    "GET",
                    "https://www.facebook.com/",
                    session=s,
                    allowed_hosts=ALLOWED_FACEBOOK_HOSTS,
                    allow_http=False,
                    headers=headers,
                    timeout=_request_timeout(min(15, FETCH_TIMEOUT)),
                    stream=True,
                    verify=True,
                )
                return "; ".join([f"{c.name}={c.value}" for c in s.cookies])
            except requests.exceptions.RequestException as exc:
                last_exc = exc
                if attempt == max(1, int(max_retries or 1)) - 1:
                    raise
                time.sleep(0.25 * (attempt + 1))
            finally:
                if resp is not None:
                    try:
                        resp.close()
                    except Exception:
                        pass
        raise last_exc
    finally:
        if owns_session:
            try:
                s.close()
            except Exception:
                pass


def get_headers(path, query, cookie_str):
    return {
        "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
        "accept-encoding": "gzip, deflate",
        "accept-language": "en-US,en;q=0.9",
        "cache-control": "no-cache",
        "cookie": cookie_str,
        "dpr": "1.75",
        "priority": "u=0, i",
        "sec-ch-prefers-color-scheme": "dark",
        "sec-ch-ua": '"Google Chrome";v="147", "Not.A/Brand";v="8", "Chromium";v="147"',
        "sec-ch-ua-full-version-list": '"Google Chrome";v="147.0.7727.56", "Not.A/Brand";v="8.0.0.0", "Chromium";v="147.0.7727.56"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-model": '""',
        "sec-ch-ua-platform": '"Windows"',
        "sec-ch-ua-platform-version": '"19.0.0"',
        "sec-fetch-dest": "document",
        "sec-fetch-mode": "navigate",
        "sec-fetch-site": "same-origin",
        "sec-fetch-user": "?1",
        "upgrade-insecure-requests": "1",
        "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36",
        "viewport-width": "866",
    }


def _bounded_zlib_decompress(raw_bytes, wbits, max_bytes=MAX_DECOMPRESSED_BYTES):
    decomp = zlib.decompressobj(wbits)
    out = bytearray()
    pos = 0
    chunk_size = 65536
    while pos < len(raw_bytes):
        remaining = max_bytes - len(out)
        if remaining <= 0:
            raise ValueError("Decompressed response exceeds size limit")
        chunk = raw_bytes[pos:pos + chunk_size]
        pos += chunk_size
        part = decomp.decompress(chunk, remaining + 1)
        out.extend(part)
        if len(out) > max_bytes or decomp.unconsumed_tail:
            raise ValueError("Decompressed response exceeds size limit")
    remaining = max_bytes - len(out)
    tail = decomp.flush(remaining + 1)
    out.extend(tail)
    if len(out) > max_bytes:
        raise ValueError("Decompressed response exceeds size limit")
    return bytes(out)


def _decode_response_bytes(raw_bytes, content_encoding, response):
    raw_bytes = raw_bytes or b""
    enc = (content_encoding or "").lower()
    if "zstd" in enc and zstd is not None and raw_bytes.startswith(b"\x28\xb5\x2f\xfd"):
        dctx = zstd.ZstdDecompressor()
        decompressed = bytearray()
        buffer = io.BytesIO(raw_bytes)
        with dctx.stream_reader(buffer) as reader:
            while True:
                to_read = min(8192, (MAX_DECOMPRESSED_BYTES - len(decompressed)) + 1)
                if to_read <= 0:
                    raise ValueError("Decompressed response exceeds size limit")
                chunk = reader.read(to_read)
                if not chunk:
                    break
                decompressed.extend(chunk)
                if len(decompressed) > MAX_DECOMPRESSED_BYTES:
                    raise ValueError("Decompressed response exceeds size limit")
        return bytes(decompressed).decode("utf-8", errors="replace")

    if "gzip" in enc:
        try:
            decompressed = _bounded_zlib_decompress(raw_bytes, 16 + zlib.MAX_WBITS)
            return decompressed.decode("utf-8", errors="replace")
        except zlib.error:
            pass
    elif "deflate" in enc:
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                decompressed = _bounded_zlib_decompress(raw_bytes, wbits)
                return decompressed.decode("utf-8", errors="replace")
            except zlib.error:
                continue
    elif "br" in enc and _brotli is not None:
        try:
            decomp = _brotli.Decompressor()
            out = bytearray()
            for pos in range(0, len(raw_bytes), 65536):
                part = decomp.process(raw_bytes[pos:pos + 65536])
                out.extend(part)
                if len(out) > MAX_DECOMPRESSED_BYTES:
                    raise ValueError("Decompressed response exceeds size limit")
            return bytes(out).decode("utf-8", errors="replace")
        except _brotli.error:
            pass

    if len(raw_bytes) > MAX_DECOMPRESSED_BYTES:
        raise ValueError("Response exceeds maximum allowed size")
    try:
        return raw_bytes.decode("utf-8", errors="replace")
    except Exception:
        return (getattr(response, "text", "") or "")[:MAX_DECOMPRESSED_BYTES]


def _fetch_text(session, url, headers, max_retries=FETCH_RETRIES):
    ok, reason = validate_external_url(url, allowed_hosts=ALLOWED_FACEBOOK_HOSTS, allow_http=True)
    if not ok:
        raise ValueError(reason or "URL không được phép")

    last_exc = None
    for attempt in range(max_retries):
        response = None
        try:
            response = safe_request(
                "GET",
                url,
                session=session,
                allowed_hosts=ALLOWED_FACEBOOK_HOSTS,
                allow_http=True,
                headers=headers,
                timeout=_request_timeout(),
                stream=True,
                verify=True,
            )
            raw_chunks = []
            total_bytes = 0
            for chunk in response.iter_content(chunk_size=8192):
                if not chunk:
                    continue
                remaining = MAX_RESPONSE_BYTES - total_bytes
                if remaining <= 0:
                    break
                if len(chunk) > remaining:
                    raw_chunks.append(chunk[:remaining])
                    total_bytes += remaining
                    break
                raw_chunks.append(chunk)
                total_bytes += len(chunk)
            raw_bytes = b"".join(raw_chunks)
            text = _decode_response_bytes(raw_bytes, response.headers.get("Content-Encoding", ""), response)
            return response, text
        except requests.exceptions.RequestException as exc:
            last_exc = exc
            if attempt == max_retries - 1:
                raise
            time.sleep(0.25 * (attempt + 1))
        finally:
            if response is not None:
                try:
                    response.close()
                except Exception:
                    pass
    raise last_exc


# ============== Trích xuất dữ liệu comment ==============
ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
PHOTO_RENDERER = "StoryAttachmentPhotoStyleRenderer"
COMMENT_IMAGE_MODULE = "CometUFICommentImageAttachmentStyle.react"
NON_COMMENT_IMAGE_MARKERS = (
    "emoji.php", "/emoji/", "static.xx.fbcdn.net/images/emoji",
    "profile.php", "t1.30497-1", "t1.6435-1", "t1.0-1",
    "rsrc.php", "/reactions/", "/icons/",
)


def decode_escapes(value):
    """Decode HTML entities, escaped slashes and JSON unicode escapes safely."""
    text = html.unescape(str(value or "")).replace("\\/", "/")

    def decode_surrogate(match):
        try:
            high = int(match.group(1), 16)
            low = int(match.group(2), 16)
            return chr(0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00))
        except (TypeError, ValueError):
            return match.group(0)

    def decode_single(match):
        try:
            return chr(int(match.group(1), 16))
        except (TypeError, ValueError):
            return match.group(0)

    text = re.sub(
        r"\\u([Dd][89AaBb][0-9A-Fa-f]{2})\\u([Dd][CcDdEeFf][0-9A-Fa-f]{2})",
        decode_surrogate,
        text,
    )
    return re.sub(r"\\u([0-9A-Fa-f]{4})", decode_single, text)


def strip_zero_width(value):
    return ZERO_WIDTH_RE.sub("", str(value or ""))


def normalize_text(value):
    text = strip_zero_width(decode_escapes(value))
    text = re.sub(r"<br\s*/?>", " ", text, flags=re.IGNORECASE)
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", text).strip().casefold()


def safe_json_parse(value):
    try:
        return json.loads(value) if isinstance(value, str) else value
    except (TypeError, ValueError, json.JSONDecodeError):
        return None


def walk_json(node, callback, path=()):
    """Depth-first JSON walk without assuming a stable Facebook schema."""
    callback(node, path)
    if isinstance(node, dict):
        for key, child in node.items():
            walk_json(child, callback, path + (str(key),))
    elif isinstance(node, list):
        for index, child in enumerate(node):
            walk_json(child, callback, path + (str(index),))


def find_target_comment_nodes(node, target):
    target_raw = str(target or "").strip()
    target_normalized = normalize_text(target_raw)
    is_probable_id = bool(re.fullmatch(r"[A-Za-z0-9:_-]{5,}", target_raw))
    matches = []
    seen = set()

    _COMMENT_NODE_SHAPE_KEYS = (
        "body",
        "translatable_body",
        "preferred_body",
        "attachments",
        "author",
        "created_time",
        "legacy_fbid",
        "id",
    )

    def _looks_like_comment_node(value):
        if value.get("__typename") == "Comment":
            return True
        return any(k in value for k in _COMMENT_NODE_SHAPE_KEYS)

    def inspect(value, path):
        if not isinstance(value, dict):
            return
        matched = False
        if is_probable_id:
            for key in ("id", "legacy_fbid"):
                if str(value.get(key) or "") == target_raw:
                    matched = True
                    break
            if not matched and _looks_like_comment_node(value):
                for key in ("comment_id", "feedback_id"):
                    if str(value.get(key) or "") == target_raw:
                        matched = True
                        break
        if not matched and not is_probable_id:
            for body_key in ("body", "translatable_body", "preferred_body"):
                body = value.get(body_key)
                body_text = body.get("text") if isinstance(body, dict) else body
                normalized_body = normalize_text(body_text)
                if target_normalized and target_normalized in normalized_body:
                    matched = True
                    break
        if matched and id(value) not in seen:
            seen.add(id(value))
            matches.append(value)

    walk_json(node, inspect)
    return matches


def node_contains_target_comment(node, target):
    return bool(find_target_comment_nodes(node, target))


def _path_is_attachment(path):
    return any(
        "attachment" in str(part).lower() or "comment_renderer" in str(part).lower()
        for part in path
    )


def _contains_comment_image_module(obj):
    if not isinstance(obj, dict):
        return False
    for key, value in obj.items():
        key_text = str(key)
        value_text = str(value or "")
        if "CometFeedStoryUFICommentAttachment_attachment" in key_text:
            if "__module_operation_" in key_text or COMMENT_IMAGE_MODULE in value_text:
                return True
        if COMMENT_IMAGE_MODULE in value_text:
            return True
    return False


def is_comment_photo_attachment(obj, path=()):
    """Require a strong photo marker inside an attachment path/comment renderer."""
    if not isinstance(obj, dict):
        return False
    typename = str(obj.get("__typename") or "")
    style_list = obj.get("style_list") or []
    style_photo = isinstance(style_list, list) and any(str(item).lower() == "photo" for item in style_list)
    renderer_marker = typename == PHOTO_RENDERER
    module_marker = _contains_comment_image_module(obj)
    attachment_path = _path_is_attachment(path)

    media = obj.get("media") if isinstance(obj.get("media"), dict) else {}
    target = obj.get("target") if isinstance(obj.get("target"), dict) else {}
    nested_photo = media.get("__typename") == "Photo" or target.get("__typename") == "Photo"
    url = str(obj.get("url") or "")
    photo_link = "photo.php?" in url and "fbid=" in url

    if renderer_marker or style_photo or module_marker:
        return True
    return attachment_path and (nested_photo or photo_link)


def _first_nested_dict(node, predicate):
    found = None

    def inspect(value, path):
        nonlocal found
        if found is None and isinstance(value, dict) and predicate(value):
            found = value

    walk_json(node, inspect)
    return found or {}


def extract_photo_info(obj):
    photo_node = _first_nested_dict(
        obj,
        lambda value: value.get("__typename") == "Photo" and (
            isinstance(value.get("massive_image"), dict)
            or isinstance(value.get("image"), dict)
            or isinstance(value.get("blurred_image"), dict)
        ),
    )
    if not photo_node:
        photo_node = _first_nested_dict(obj, lambda value: value.get("__typename") == "Photo")
    target_node = _first_nested_dict(obj, lambda value: value.get("__typename") == "Photo" and value.get("id"))

    def find_named_image(image_key):
        return _first_nested_dict(
            obj,
            lambda value: isinstance(value.get(image_key), dict) and bool(value[image_key].get("uri")),
        ).get(image_key, {})

    photo_url = ""
    def find_photo_url(value, path):
        nonlocal photo_url
        if photo_url or not isinstance(value, dict):
            return
        candidate = str(value.get("url") or "")
        if "photo.php?" in candidate and "fbid=" in candidate:
            photo_url = decode_escapes(candidate)

    walk_json(obj, find_photo_url)
    image = photo_node.get("image") if isinstance(photo_node.get("image"), dict) else {}
    blurred = photo_node.get("blurred_image") if isinstance(photo_node.get("blurred_image"), dict) else {}
    massive = photo_node.get("massive_image") if isinstance(photo_node.get("massive_image"), dict) else {}
    if not image.get("uri"):
        image = find_named_image("image")
    if not blurred.get("uri"):
        blurred = find_named_image("blurred_image")
    if not massive:
        massive_holder = _first_nested_dict(obj, lambda value: isinstance(value.get("massive_image"), dict))
        massive = massive_holder.get("massive_image", {})
    photo_id = str(photo_node.get("id") or target_node.get("id") or "")
    if not photo_id and photo_url:
        match = re.search(r"[?&]fbid=(\d+)", photo_url)
        photo_id = match.group(1) if match else ""

    return {
        "photoId": photo_id,
        "type": "comment_photo_attachment",
        "url": photo_url,
        "imageUri": decode_escapes(image.get("uri") or ""),
        "blurredImageUri": decode_escapes(blurred.get("uri") or ""),
        "width": massive.get("width") or image.get("width"),
        "height": massive.get("height") or image.get("height"),
        "accessibilityCaption": str(photo_node.get("accessibility_caption") or ""),
    }


def extract_photo_attachments_from_comment_node(node):
    images = []
    evidence = []
    seen = set()

    def inspect(value, path):
        if not is_comment_photo_attachment(value, path):
            return
        info = extract_photo_info(value)
        has_resolvable_photo = bool(
            info.get("url") or info.get("imageUri") or info.get("blurredImageUri")
        )
        if not has_resolvable_photo:
            if info.get("photoId"):
                evidence.append(
                    f"Rejected Photo id {info['photoId']} because it has no attachment URL or image URI"
                )
            return
        image_key = info.get("photoId") or info.get("imageUri") or info.get("url")
        if not image_key or image_key in seen:
            return
        joined = " ".join(str(part).lower() for part in path)
        all_urls = " ".join(str(value.get(key) or "") for key in ("url", "uri", "src"))
        if any(marker in all_urls.lower() for marker in NON_COMMENT_IMAGE_MARKERS):
            evidence.append(f"Rejected avatar/emoji/icon at {joined or 'comment node'}")
            return
        seen.add(image_key)
        images.append(info)
        typename = str(value.get("__typename") or "")
        if typename == PHOTO_RENDERER:
            evidence.append("Found StoryAttachmentPhotoStyleRenderer inside target comment node")
        if _contains_comment_image_module(value):
            evidence.append("Found CometUFICommentImageAttachmentStyle.react inside target comment node")
        if info.get("photoId"):
            evidence.append(f"Found Photo media id {info['photoId']}")

    walk_json(node, inspect)
    return images, evidence


def _extract_images_from_raw_comment_object(raw_object):
    """Fallback for a bounded JSON-like object that cannot be parsed."""
    strong = PHOTO_RENDERER in raw_object or COMMENT_IMAGE_MODULE in raw_object
    strong = strong or bool(re.search(r'"style_list"\s*:\s*\[[^\]]*"photo"', raw_object))
    if not strong:
        return []
    url_match = re.search(r'"url"\s*:\s*"([^"\\]*(?:\\.[^"\\]*)*photo\.php\?[^"\\]+)"', raw_object)
    image_match = re.search(r'"image"\s*:\s*\{[^{}]*"uri"\s*:\s*"([^"\\]*(?:\\.[^"\\]*)*)"', raw_object)
    blurred_match = re.search(r'"blurred_image"\s*:\s*\{[^{}]*"uri"\s*:\s*"([^"\\]*(?:\\.[^"\\]*)*)"', raw_object)
    id_match = re.search(r'"__typename"\s*:\s*"Photo"\s*,\s*"id"\s*:\s*"(\d+)"', raw_object)
    if not any((url_match, image_match, blurred_match)):
        return []
    url = decode_escapes(url_match.group(1)) if url_match else ""
    image_uri = decode_escapes(image_match.group(1)) if image_match else ""
    if any(marker in (url + image_uri).lower() for marker in NON_COMMENT_IMAGE_MARKERS):
        return []
    return [{
        "photoId": id_match.group(1) if id_match else "",
        "type": "comment_photo_attachment",
        "url": url,
        "imageUri": image_uri,
        "blurredImageUri": decode_escapes(blurred_match.group(1)) if blurred_match else "",
        "width": None,
        "height": None,
        "accessibilityCaption": "",
    }]


def _detect_html_comment_image(response_text, target):
    article_starts = list(re.finditer(r'<(?:div|article)\b[^>]*\brole=["\']article["\'][^>]*>', response_text, re.I))
    target_normalized = normalize_text(target)
    for index, match in enumerate(article_starts):
        end = article_starts[index + 1].start() if index + 1 < len(article_starts) else len(response_text)
        block = response_text[match.start():end]
        if target_normalized not in normalize_text(block):
            continue
        photo_link = re.search(r'href=["\']([^"\']*photo\.php\?[^"\']*fbid=(\d+)[^"\']*)["\']', block, re.I)
        attachment_marker = re.search(r'data-visualcompletion=["\']media-vc-image["\']|comment[^"\']*attachment', block, re.I)
        if not photo_link and not attachment_marker:
            return True, [], ["Found target HTML article, but no comment photo attachment marker"]
        image_matches = re.findall(r'<img\b[^>]*\bsrc=["\']([^"\']+)["\'][^>]*>', block, re.I)
        image_uri = next((decode_escapes(uri) for uri in image_matches if not any(marker in uri.lower() for marker in NON_COMMENT_IMAGE_MARKERS)), "")
        if not image_uri and not photo_link:
            return True, [], ["Rejected avatar/emoji images in target HTML article"]
        return True, [{
            "photoId": photo_link.group(2) if photo_link else "",
            "type": "comment_photo_attachment",
            "url": decode_escapes(photo_link.group(1)) if photo_link else "",
            "imageUri": image_uri,
            "blurredImageUri": "",
            "width": None,
            "height": None,
            "accessibilityCaption": "",
        }], ["Found photo marker inside the same role=article comment block"]
    return False, [], []


def detect_comment_image(response_text, target, comment_objects=None, comment_text=""):
    """Detect photo attachments only within the matched comment node/block."""
    evidence = []
    found_comment = False
    parsed_target_node = False
    comment_objects = comment_objects or []
    json_candidates = list(comment_objects)
    json_candidates.extend(
        html.unescape(match.group(1))
        for match in re.finditer(
            r'<script\b[^>]*type=["\']application/json["\'][^>]*>([\s\S]*?)</script>',
            response_text,
            re.IGNORECASE,
        )
    )
    seen_candidates = set()

    for raw_object in json_candidates:
        if not raw_object or raw_object in seen_candidates:
            continue
        seen_candidates.add(raw_object)
        node = safe_json_parse(raw_object)
        if node is None:
            continue
        for target_node in find_target_comment_nodes(node, target):
            found_comment = True
            parsed_target_node = True
            evidence.append("Found target comment in a bounded JSON comment node")
            images, node_evidence = extract_photo_attachments_from_comment_node(target_node)
            evidence.extend(node_evidence)
            if images:
                return {
                    "foundComment": True, "hasImage": True, "confidence": "high",
                    "reason": "Photo attachment found inside the same parsed comment node",
                    "comment": {"text": comment_text or "", "author": "", "commentId": str(target), "legacyFbid": str(target)},
                    "images": images, "evidence": evidence,
                }

    if parsed_target_node:
        return {
            "foundComment": True, "hasImage": False, "confidence": "high",
            "reason": "Found comment, but no photo attachment inside the same comment object",
            "comment": {"text": comment_text or "", "author": "", "commentId": str(target), "legacyFbid": str(target)},
            "images": [], "evidence": evidence,
        }

    normalized_comment_text = normalize_text(comment_text)
    for raw_object in comment_objects:
        text_matches = bool(normalized_comment_text) and normalized_comment_text in normalize_text(raw_object)
        if str(target) not in raw_object and not text_matches:
            continue
        found_comment = True
        images = _extract_images_from_raw_comment_object(raw_object)
        if images:
            return {
                "foundComment": True, "hasImage": True, "confidence": "medium",
                "reason": "Photo marker found inside the same bounded raw comment object",
                "comment": {"text": comment_text or "", "author": "", "commentId": str(target), "legacyFbid": str(target)},
                "images": images,
                "evidence": ["Found target and strong photo attachment marker in the same bounded object"],
            }

    html_found, html_images, html_evidence = _detect_html_comment_image(response_text, target)
    if html_found:
        return {
            "foundComment": True, "hasImage": bool(html_images), "confidence": "medium",
            "reason": "Checked the same role=article HTML comment block",
            "comment": {"text": comment_text or "", "author": "", "commentId": str(target), "legacyFbid": str(target)},
            "images": html_images, "evidence": html_evidence,
        }

    if not found_comment and _is_non_content_response(response_text):
        return {
            "foundComment": False, "hasImage": False, "confidence": "low",
            "reason": "Target comment was not found in response",
            "comment": {"text": "", "author": "", "commentId": str(target), "legacyFbid": ""},
            "images": [], "evidence": [],
        }

    target_text = str(target or "")
    cleaned_response = (
        re.sub(
            _TARGET_URL_ECHO_PREFIX + re.escape(target_text),
            "",
            response_text,
            flags=re.IGNORECASE,
        )
        if target_text and not found_comment
        else response_text
    )
    if found_comment or (target_text and target_text in cleaned_response):
        return {
            "foundComment": True, "hasImage": False, "confidence": "low",
            "reason": "Target was found, but its complete comment attachment node could not be verified",
            "comment": {"text": comment_text or "", "author": "", "commentId": str(target), "legacyFbid": str(target)},
            "images": [], "evidence": evidence,
        }
    return {
        "foundComment": False, "hasImage": False, "confidence": "low",
        "reason": "Target comment was not found in response",
        "comment": {"text": "", "author": "", "commentId": str(target), "legacyFbid": ""},
        "images": [], "evidence": [],
    }


def _extract_comment_data(text_unescaped, comment_id):
    count = text_unescaped.count(comment_id)

    href_pattern = rf'href=["\']([^"\']*(?:\?|&|&amp;)comment_id={re.escape(comment_id)}[^"\']*)["\']'
    href_matches = re.findall(href_pattern, text_unescaped)
    href_result = None
    if href_matches:
        seen = set()
        for href in href_matches:
            if href not in seen:
                seen.add(href)
                href_result = href
                break

    creation_time = None
    creation_ts = None
    comment_created_time = None
    comment_ts = None
    if comment_id:
        search_pos = 0
        for _ in range(20):
            found_idx = text_unescaped.find(comment_id, search_pos)
            if found_idx == -1:
                break
            window_start = max(0, found_idx - 2200)
            window_end = min(len(text_unescaped), found_idx + len(comment_id) + 2200)
            window = text_unescaped[window_start:window_end]
            if not creation_ts:
                m_ct = re.search(r'creation_time["\']?\s*:\s*(\d{10})', window)
                if m_ct:
                    creation_ts = m_ct.group(1)
            if not comment_ts:
                m_cmt = re.search(r'"created_time"\s*:\s*(\d{10})', window)
                if m_cmt:
                    comment_ts = m_cmt.group(1)
            if creation_ts and comment_ts:
                break
            search_pos = found_idx + len(comment_id)
    if not creation_ts:
        m_first = re.search(r'creation_time["\']?\s*:\s*(\d{10})', text_unescaped)
        if m_first:
            creation_ts = m_first.group(1)
    if creation_ts:
        creation_time = datetime.fromtimestamp(int(creation_ts)).strftime("%d/%m/%Y %H:%M:%S")
    if comment_ts:
        comment_created_time = datetime.fromtimestamp(int(comment_ts)).strftime("%d/%m/%Y %H:%M:%S")

    def _clean_text_fragment(raw_line):
        if not raw_line:
            return ""
        line = re.sub(r"<br\s*/?>", "\n", raw_line, flags=re.IGNORECASE)
        line = re.sub(r"</p\s*>", "\n", line, flags=re.IGNORECASE)
        line = re.sub(r"<[^>]+>", "", line)
        line = html.unescape(line)

        if '\\u' in line:
            try:
                def decode_surrogate(m):
                    try:
                        high = int(m.group(1), 16)
                        low = int(m.group(2), 16)
                        return chr(0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00))
                    except:
                        return m.group(0)
                line = re.sub(r'\\u([Dd][89AaBb][0-9A-Fa-f]{2})\\u([Dd][CcDdEeFf][0-9A-Fa-f]{2})', decode_surrogate, line)

                def decode_single(m):
                    try:
                        return chr(int(m.group(1), 16))
                    except:
                        return m.group(0)
                line = re.sub(r'\\u([0-9A-Fa-f]{4})', decode_single, line)
            except Exception:
                pass

        line = line.replace("\\n", "\n").replace("\\t", " ").replace("\\/", "/")
        line = re.sub(r"\s+", " ", line).strip()
        return line

    comment_content = None

    def find_object_boundaries(text, id_pos):
        brace_count = 0
        start = id_pos
        for i in range(id_pos, -1, -1):
            if text[i] == '}':
                brace_count += 1
            elif text[i] == '{':
                if brace_count == 0:
                    start = i
                    break
                brace_count -= 1

        brace_count = 1
        end = id_pos
        for i in range(start + 1, len(text)):
            if text[i] == '{':
                brace_count += 1
            elif text[i] == '}':
                brace_count -= 1
                if brace_count == 0:
                    end = i + 1
                    break
        return start, end

    def extract_text_from_object(obj_text):
        for pattern in (
            r'"body"\s*:\s*\{\s*"text"\s*:\s*"([^"]*(?:\\.[^"]*)*)"',
            r'"translatable_body"\s*:\s*\{\s*"text"\s*:\s*"([^"]*(?:\\.[^"]*)*)"',
            r'"preferred_body"\s*:\s*\{\s*"text"\s*:\s*"([^"]*(?:\\.[^"]*)*)"',
        ):
            body_match = re.search(pattern, obj_text)
            if not body_match:
                continue
            line = _clean_text_fragment(body_match.group(1))
            if line and line.lower() not in ("không có", "none", "null"):
                return line
        return None

    comment_objects = []
    seen_objects = set()

    for legacy_match in re.finditer(rf'"legacy_fbid"\s*:\s*"{re.escape(comment_id)}"', text_unescaped):
        obj_start, obj_end = find_object_boundaries(text_unescaped, legacy_match.start())
        obj_text = text_unescaped[obj_start:obj_end]
        if obj_text not in seen_objects:
            seen_objects.add(obj_text)
            comment_objects.append(obj_text)

    for id_match in re.finditer(rf'"id"\s*:\s*"{re.escape(comment_id)}"', text_unescaped):
        obj_start, obj_end = find_object_boundaries(text_unescaped, id_match.start())
        obj_text = text_unescaped[obj_start:obj_end]
        if obj_text in seen_objects:
            continue
        if '"body"' not in obj_text and '"translatable_body"' not in obj_text and '"preferred_body"' not in obj_text:
            continue
        seen_objects.add(obj_text)
        comment_objects.append(obj_text)

    for obj_text in comment_objects:
        line = extract_text_from_object(obj_text)
        if line:
            comment_content = line
            break

    if not comment_content:
        attachment_patterns = [
            r'"sticker"',
            r'"attachment_type"\s*:\s*"(photo|video|sticker|animated_image)"',
            r'"media"',
        ]
        for obj_text in comment_objects:
            if any(re.search(pattern, obj_text) for pattern in attachment_patterns):
                comment_content = "[Sticker/Hình ảnh/Video]"
                break

    image_detection = detect_comment_image(
        text_unescaped,
        comment_id,
        comment_objects=comment_objects,
        comment_text=comment_content or "",
    )

    def _parse_count(raw):
        if not raw:
            return 0
        raw = raw.replace(",", "").strip()
        raw_lower = raw.lower()
        multiplier = 1
        if raw_lower.endswith("k"):
            multiplier = 1000
            raw = raw[:-1]
        elif raw_lower.endswith("m"):
            multiplier = 1000000
            raw = raw[:-1]
        elif raw_lower.endswith("b"):
            multiplier = 1000000000
            raw = raw[:-1]
        try:
            return int(float(raw) * multiplier)
        except (ValueError, TypeError):
            return 0

    def _first_int(patterns, source):
        for p in patterns:
            m = re.search(p, source, re.DOTALL)
            if m:
                return _parse_count(m.group(1))
        return 0

    like_count = _first_int([
        r'"i18n_reaction_count"\s*:\s*"([^"]+)"',
        r'"reaction_count"\s*:\s*\{[^\}]*"count"\s*:\s*(\d+)'
    ], text_unescaped)

    share_count = _first_int([
        r'"i18n_share_count"\s*:\s*"([^"]+)"',
        r'"share_count"\s*:\s*\{[^\}]*"count"\s*:\s*(\d+)'
    ], text_unescaped)

    def _find_comment_total_count(source):
        pos = 0
        for _ in range(20):
            idx = source.find('"comment_rendering_instance"', pos)
            if idx == -1:
                break
            cidx = source.find('"comments"', idx, idx + 1500)
            if cidx != -1:
                m = re.search(r'"total_count"\s*:\s*(\d+)', source[cidx:cidx + 800])
                if m:
                    return _parse_count(m.group(1))
            pos = idx + len('"comment_rendering_instance"')

        pos = 0
        for _ in range(20):
            idx = source.find('"comments_count_summary_renderer"', pos)
            if idx == -1:
                break
            m = re.search(r'"total_count"\s*:\s*(\d+)', source[idx:idx + 800])
            if m:
                return _parse_count(m.group(1))
            pos = idx + len('"comments_count_summary_renderer"')

        return _first_int([r'"total_count"\s*:\s*(\d+)'], source)

    cmt_count = _find_comment_total_count(text_unescaped)

    total_score = like_count + (cmt_count * 2) + (share_count * 3)

    source_dialect = "foreign"
    title_match = re.search(r"<title>([^<]+)</title>", text_unescaped)
    if title_match:
        title_text = title_match.group(1)
        vi_chars = r"[àáảãạăằắẳẵặâầấẩẫậèéẻẽẹêềếểễệìíỉĩịòóỏõọôồốổỗộơờớởỡợùúủũụưừứửữựỳýỷỹỵđÀÁẢÃẠĂẰẮẲẴẶÂẦẤẨẪẬÈÉẺẼẸÊỀẾỂỄỆÌÍỈĨỊÒÓỎÕỌÔỒỐỔỖỘƠỜỚỞỠỢÙÚỦŨỤƯỪỨỬỮỰỲÝỶỸỴĐ]"
        if re.search(vi_chars, title_text):
            source_dialect = "vi_VN"

    if source_dialect == "foreign":
        all_dialects = re.findall(r'"translatability_for_viewer"\s*:\s*\{\s*"source_dialect"\s*:\s*"([^"]+)"', text_unescaped)
        vi_count = 0
        other_count = 0
        for d in all_dialects:
            if d == "vi_VN":
                vi_count += 1
            else:
                other_count += 1
        if vi_count > other_count:
            source_dialect = "vi_VN"

    return {
        "count": count,
        "href": href_result,
        "creation_time": creation_time,
        "comment_created_time": comment_created_time,
        "comment_content": comment_content,
        "like_count": like_count,
        "share_count": share_count,
        "cmt_count": cmt_count,
        "total_score": total_score,
        "source_dialect": source_dialect,
        "has_image": image_detection.get("hasImage", False),
        "comment_images": image_detection.get("images", []),
        "image_detection": image_detection,
    }


# ============== Chuẩn hóa URL ==============
def normalize_facebook_url(url):
    parsed = urlparse(url)
    query_dict = parse_qs(parsed.query)
    comment_id = query_dict.get("comment_id", [None])[0]
    if not comment_id:
        return url, None
    if "/story.php" in parsed.path:
        story_fbid = query_dict.get("story_fbid", [None])[0]
        user_id = query_dict.get("id", [None])[0]
        if story_fbid and user_id:
            new_url = f"https://www.facebook.com/permalink.php?story_fbid={story_fbid}&id={user_id}&comment_id={comment_id}"
            return new_url, comment_id
    return url, comment_id


def _is_empty_comment_data(data):
    if not isinstance(data, dict):
        return True
    return (
        not data.get("href")
        and not data.get("comment_content")
        and not data.get("creation_time")
        and not data.get("comment_created_time")
        and data.get("like_count", 0) == 0
        and data.get("share_count", 0) == 0
        and data.get("cmt_count", 0) == 0
    )


def _has_any_marker(text, markers):
    return bool(text) and any(marker in text for marker in markers)


def _detect_recheck_reason(primary_text, fallback_text=None, primary_url=None, fallback_url=None):
    candidates = ((primary_text, primary_url), (fallback_text, fallback_url))
    for text, _ in candidates:
        if _has_any_marker(text, _AGE_GATE_ROUTE_MARKERS):
            return RECHECK_REASON_AGE_GATED
    for text, url in candidates:
        if _is_login_required_response(text, response_url=url):
            return RECHECK_REASON_LOGIN_REQUIRED
    for text, _ in candidates:
        if _has_any_marker(text, _HARD_ERROR_ROUTE_MARKERS):
            return RECHECK_REASON_BROKEN_OR_UNAVAILABLE
    return RECHECK_REASON_EMPTY_RESPONSE


def _fetch_and_extract(session, target_url, cookie_str, comment_id):
    parsed = urlparse(target_url)
    headers = get_headers(parsed.path, parsed.query, cookie_str)
    response, text = _fetch_text(session, target_url, headers)
    text_unescaped = html.unescape(text)
    data = _extract_comment_data(text_unescaped, comment_id)
    return response, text_unescaped, data


# ============== Hàm chính ==============
def check_comment(url, proxies=None):
    ok, reason = validate_external_url(url, allowed_hosts=ALLOWED_FACEBOOK_HOSTS, allow_http=True)
    if not ok:
        return {"error": reason or "URL không hợp lệ hoặc không được phép"}

    ok_proxy, proxy_reason = _validate_proxies_arg(proxies)
    if not ok_proxy:
        return {"error": proxy_reason or "Proxy không hợp lệ"}

    url, comment_id = normalize_facebook_url(url)
    if not comment_id:
        return {"error": "Không tìm thấy comment_id trong URL"}

    ok, reason = validate_external_url(url, allowed_hosts=ALLOWED_FACEBOOK_HOSTS, allow_http=True)
    if not ok:
        return {"error": reason or "URL không hợp lệ hoặc không được phép"}

    session = create_session(proxies=proxies)
    response = None
    fb_resp = None
    fallback_text = None
    recheck_reason = None
    try:
        cookie_str = get_facebook_cookies(session, proxies=proxies)
        response, text_unescaped, data = _fetch_and_extract(session, url, cookie_str, comment_id)

        if _is_empty_comment_data(data):
            is_age_gated = _has_any_marker(text_unescaped, _AGE_GATE_ROUTE_MARKERS)
            is_hard_error = _has_any_marker(text_unescaped, _HARD_ERROR_ROUTE_MARKERS)

            # Transient empty/throttled response (not a hard error/age-gate): retry once with a fresh session+cookie.
            if not is_hard_error and not is_age_gated:
                retry_session = create_session(proxies=proxies)
                try:
                    retry_cookie = get_facebook_cookies(retry_session, proxies=proxies)
                    retry_resp, retry_text, retry_data = _fetch_and_extract(
                        retry_session, url, retry_cookie, comment_id
                    )
                    if not _is_empty_comment_data(retry_data):
                        response, text_unescaped, data = retry_resp, retry_text, retry_data
                        is_age_gated = _has_any_marker(text_unescaped, _AGE_GATE_ROUTE_MARKERS)
                except requests.exceptions.RequestException:
                    pass
                finally:
                    try:
                        retry_session.close()
                    except Exception:
                        pass

            # Broken/rewritten post path (e.g. invalid pfbid -> CometErrorRoute): resolve directly via /<comment_id>.
            if _is_empty_comment_data(data) and not is_age_gated and str(comment_id).isdigit():
                fallback_url = f"https://www.facebook.com/{comment_id}"
                if url.rstrip("/") != fallback_url:
                    try:
                        fb_resp, fb_text, fb_data = _fetch_and_extract(
                            session, fallback_url, cookie_str, comment_id
                        )
                        fallback_text = fb_text
                        if not _is_empty_comment_data(fb_data):
                            resolved_url = (getattr(fb_resp, "url", None) or "").split("#", 1)[0]
                            if (
                                not fb_data.get("href")
                                and resolved_url
                                and resolved_url.rstrip("/") != fallback_url
                                and str(comment_id) in resolved_url
                            ):
                                fb_data["href"] = resolved_url
                            data = fb_data
                    except requests.exceptions.RequestException:
                        pass

        if _is_empty_comment_data(data):
            primary_url = getattr(response, "url", None)
            fb_final_url = getattr(fb_resp, "url", None)
            recheck_reason = _detect_recheck_reason(
                text_unescaped,
                fallback_text,
                primary_url=primary_url,
                fallback_url=fb_final_url,
            )
            data["source_dialect"] = None
            if _is_non_content_response(text_unescaped, response_url=primary_url):
                data["count"] = 0
                img_det = data.get("image_detection")
                if isinstance(img_det, dict) and not img_det.get("images"):
                    img_det["foundComment"] = False
                    img_det["reason"] = "Target comment was not found in response"
                    img_det["comment"] = {
                        "text": "",
                        "author": "",
                        "commentId": str(comment_id),
                        "legacyFbid": "",
                    }
    finally:
        try:
            session.close()
        except Exception:
            pass

    return {
        "comment_id": comment_id,
        "count": data.get("count", 0),
        "href": data.get("href"),
        "creation_time": data.get("creation_time"),
        "comment_created_time": data.get("comment_created_time"),
        "comment_content": data.get("comment_content"),
        "like_count": data.get("like_count", 0),
        "share_count": data.get("share_count", 0),
        "cmt_count": data.get("cmt_count", 0),
        "total_score": data.get("total_score", 0),
        "source_dialect": data.get("source_dialect"),
        "has_image": data.get("has_image", False),
        "comment_images": data.get("comment_images", []),
        "image_detection": data.get("image_detection", {}),
        "recheck_reason": recheck_reason,
    }
