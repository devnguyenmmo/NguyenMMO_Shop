"""
Flask web interface for Facebook commenting tool.
Reuses core logic (FacebookAPI, start_commenting, etc.) from FbCmtAdr.py.
Run: python appcmt.py  (serves on http://0.0.0.0:8000)
"""
from concurrent.futures import ThreadPoolExecutor, as_completed
import base64
import hmac
import json
import mimetypes
import os
import random
import re
import struct
import threading
import time
import uuid
import zlib

import sys
import traceback

try:
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    if hasattr(sys.stderr, 'reconfigure'):
        sys.stderr.reconfigure(encoding='utf-8', errors='replace')
except Exception:
    pass
from urllib.parse import quote, urlparse

from flask import Flask, render_template, request, jsonify, Response, current_app, has_request_context, g, session
from werkzeug.exceptions import HTTPException
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from utils.url_safety import safe_request, validate_external_url, validate_proxy_url

try:
    from flask_wtf.csrf import CSRFProtect, CSRFError
except Exception:
    CSRFProtect = None
    CSRFError = None

try:
    from flask_login import current_user
except Exception:
    current_user = None

try:
    from models import (
        db,
        AccountItem,
        CommentConsoleRun,
        CommentConsoleRunItem,
        PrivateAccountDelivery,
        Setting,
        UserToolVip,
    )
except Exception:
    db = None
    AccountItem = None
    CommentConsoleRun = None
    CommentConsoleRunItem = None
    PrivateAccountDelivery = None
    Setting = None
    UserToolVip = None

try:
    from sqlalchemy import or_
except Exception:
    or_ = None

from datetime import datetime

app = Flask(__name__, template_folder="templates_cmt")
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["WTF_CSRF_CHECK_DEFAULT"] = False
_standalone_secret = (os.environ.get("COMMENT_CONSOLE_SECRET_KEY") or os.environ.get("SECRET_KEY") or "").strip()
if _standalone_secret:
    app.secret_key = _standalone_secret

_csrf = CSRFProtect(app) if CSRFProtect is not None else None


@app.before_request
def _standalone_auth_and_csrf_guard():
    g._standalone_bearer_auth = False
    auth_uid = None

    if current_user is not None and getattr(current_user, "is_authenticated", False):
        try:
            auth_uid = int(current_user.id)
        except (TypeError, ValueError):
            auth_uid = None

    if auth_uid is None:
        auth_header = (request.headers.get("Authorization") or "").strip()
        expected_token = (
            os.environ.get("COMMENT_CONSOLE_AUTH_TOKEN")
            or app.config.get("STANDALONE_AUTH_TOKEN")
            or ""
        ).strip()
        if expected_token and auth_header.lower().startswith("bearer "):
            provided = auth_header[7:].strip()
            if provided and hmac.compare_digest(provided, expected_token):
                auth_uid = 0
                g._standalone_bearer_auth = True

    if auth_uid is None and app.config.get("SECRET_KEY"):
        if session.get("standalone_authenticated") is True and session.get("standalone_user_id") is not None:
            try:
                auth_uid = int(session["standalone_user_id"])
            except (TypeError, ValueError):
                auth_uid = None

    if auth_uid is None:
        return jsonify({"ok": False, "msg": "Authentication required"}), 401

    g.comment_console_user_id = auth_uid
    if not g._standalone_bearer_auth and _csrf is not None:
        _csrf.protect()


@app.after_request
def _standalone_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; frame-ancestors 'self'; object-src 'none'; base-uri 'self'; form-action 'self'",
    )
    return response


if CSRFError is not None:
    @app.errorhandler(CSRFError)
    def handle_csrf_error(_e):
        return jsonify({"ok": False, "msg": "CSRF token không hợp lệ hoặc đã hết hạn."}), 400


@app.errorhandler(413)
def handle_request_too_large(_e):
    return jsonify({"ok": False, "msg": "Dữ liệu gửi lên vượt quá giới hạn cho phép."}), 413


@app.errorhandler(Exception)
def handle_exception(e):
    if isinstance(e, HTTPException):
        return e
    traceback.print_exc()
    return jsonify({"ok": False, "msg": "Lỗi hệ thống nội bộ."}), 500

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE = os.path.join(BASE_DIR, "config_cmt.json")
COMMENT_CONFIG_KEY_PREFIX = "comment_console_config_user_"
COMMENT_CONFIG_VOLATILE_KEYS = {
    "tokens",
    "post_id",
    "post_ids",
    "comment_links",
    "completed_post_ids",
}


def _check_comment_visibility_status(url, proxies=None):
    try:
        from services.facebook_comment_checker import check_comment
        result = check_comment(url, proxies=proxies)
        if result.get("error") or result.get("recheck_reason"):
            return "Lỗi check"
        if result.get("comment_created_time"):
            return "Hiện"
        image_detection = result.get("image_detection") or {}
        if image_detection.get("foundComment") is True:
            return "Hiện"
        if image_detection.get("foundComment") is False:
            return "Ẩn"
        if result.get("count", 0) > 0 or result.get("href"):
            return "Hiện"
    except Exception:
        return "Lỗi check"
    return "Lỗi check"


def _update_comment_link_status(job_state, url, status):
    with job_state._lock:
        for item in job_state.comment_links:
            if item.get("url") == url:
                item["status"] = status
                break

_DEFAULT_KIOT_KEY = os.environ.get("KIOTPROXY_DEFAULT_KEY", "").strip()
_KIOT_REGIONS = ["bac", "trung", "nam", "random"]
_DEFAULT_KIOT_REGION = "random"
_KIOT_API_BASE = "https://api.kiotproxy.com/api/v1"
MAX_KIOT_WAIT_SECONDS = 15
COMMENT_CONSOLE_REQUIRE_SOLD_UID_KEY = "comment_console_require_sold_uid"
COMMENT_ACTIVE_RUN_KEY_PREFIX = "comment_console_active_run_user_"
COMMENT_ACTIVE_RUN_STALE_SECONDS = 180
COMMENT_ACTIVE_RUN_HEARTBEAT_SECONDS = 30

def _mount_http_adapters(session):
    for proto in ("http://", "https://"):
        session.mount(proto, HTTPAdapter(
            max_retries=Retry(
                total=3,
                connect=3,
                read=0,
                backoff_factor=0.3,
                status_forcelist=[500, 502, 503, 504],
            ),
            pool_connections=10,
            pool_maxsize=200,
        ))
    return session


def build_proxy_session(proxy_url):
    """Tạo session chỉ dùng proxy được chọn, không bị proxy môi trường ghi đè."""
    session = requests.Session()
    session.trust_env = False
    _mount_http_adapters(session)
    session.proxies.update({"http": proxy_url, "https": proxy_url})
    return session


FB_SESSION = _mount_http_adapters(requests.Session())
KIOT_SESSION = _mount_http_adapters(requests.Session())
KIOT_SESSION.trust_env = False

PROXY_CONFIG: dict = {}


# =============================================================================
# Config
# =============================================================================

def _current_config_user_id(user_id=None):
    if user_id is not None:
        try:
            return int(user_id)
        except (TypeError, ValueError):
            return None
    if has_request_context() and current_user is not None and getattr(current_user, 'is_authenticated', False):
        try:
            return int(current_user.id)
        except (TypeError, ValueError):
            return None
    return None


def _strip_volatile_config(data):
    return {
        key: value
        for key, value in (data or {}).items()
        if key not in COMMENT_CONFIG_VOLATILE_KEYS
    }


def _load_file_config():
    try:
        if os.path.exists(CONFIG_FILE):
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
    except Exception:
        pass
    return {}


def load_config(user_id=None, include_volatile=False):
    owner_user_id = _current_config_user_id(user_id)
    if owner_user_id and Setting is not None:
        try:
            raw = Setting.get_value(f"{COMMENT_CONFIG_KEY_PREFIX}{owner_user_id}", "{}") or "{}"
            cfg = json.loads(raw)
            if not isinstance(cfg, dict):
                cfg = {}
            return cfg if include_volatile else _strip_volatile_config(cfg)
        except Exception:
            return {}

    cfg = _load_file_config()
    return cfg if include_volatile else _strip_volatile_config(cfg)


def parse_min_max(text, default_min, default_max):
    text = text.strip()
    if "-" in text:
        parts = text.split("-")
        if len(parts) == 2:
            try:
                lo, hi = int(parts[0].strip()), int(parts[1].strip())
                if lo <= 0 or hi < lo:
                    return default_min, default_max
                return lo, hi
            except ValueError:
                pass
    try:
        val = int(text)
        return val, val
    except ValueError:
        return default_min, default_max


def clamp_int(value, default, min_value, max_value):
    try:
        num = int(value)
    except (TypeError, ValueError):
        return default
    return max(min_value, min(max_value, num))


def positive_int(value, default=1):
    try:
        return max(1, int(value))
    except (TypeError, ValueError):
        return max(1, int(default))


def save_config(data: dict, user_id=None):
    try:
        owner_user_id = _current_config_user_id(user_id)
        clean_data = _strip_volatile_config(data)
        if owner_user_id and Setting is not None and db is not None:
            existing = load_config(owner_user_id, include_volatile=True)
            existing.update(clean_data)
            Setting.set_value(
                f"{COMMENT_CONFIG_KEY_PREFIX}{owner_user_id}",
                json.dumps(_strip_volatile_config(existing), ensure_ascii=False),
            )
            db.session.commit()
            return
        existing = load_config(include_volatile=True)
        existing.update(clean_data)
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(_strip_volatile_config(existing), f, ensure_ascii=False, indent=2)
    except Exception:
        try:
            if db is not None:
                db.session.rollback()
        except Exception:
            pass


def clear_config(user_id=None):
    try:
        owner_user_id = _current_config_user_id(user_id)
        if owner_user_id and Setting is not None and db is not None:
            Setting.set_value(f"{COMMENT_CONFIG_KEY_PREFIX}{owner_user_id}", "{}")
            db.session.commit()
            return
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump({}, f, ensure_ascii=False, indent=2)
    except Exception:
        try:
            if db is not None:
                db.session.rollback()
        except Exception:
            pass


# =============================================================================
# Proxy helpers
# =============================================================================

def kiot_api(path, key, region=None, timeout=30):
    url = f"{_KIOT_API_BASE}{path}"
    params = {"key": key}
    if region:
        params["region"] = region
    bounded_timeout = min(max(1, int(timeout or 15)), 30)
    try:
        resp = KIOT_SESSION.get(url, params=params, timeout=bounded_timeout, verify=True)
        try:
            data = resp.json()
        except ValueError:
            return {
                "success": False,
                "code": resp.status_code,
                "message": "Phản hồi KiotProxy không hợp lệ",
                "status": "FAIL",
            }
        if isinstance(data, dict) and resp.status_code != 200 and "success" not in data:
            data["success"] = False
            data.setdefault("code", resp.status_code)
        return data
    except Exception:
        return {
            "success": False,
            "message": "Không gọi được KiotProxy API",
            "status": "FAIL",
        }


def kiot_error_message(data, default="KiotProxy lỗi"):
    if not isinstance(data, dict):
        return default
    return str(
        data.get("message")
        or data.get("error")
        or data.get("status")
        or default
    )


def kiot_proxy_not_found(data, message=None):
    if not isinstance(data, dict):
        return False
    error_code = str(data.get("error") or "").upper()
    text = " ".join(str(x or "") for x in (
        message,
        data.get("message"),
        data.get("error"),
        data.get("status"),
    )).lower()
    return (
        error_code == "PROXY_NOT_FOUND_BY_KEY"
        or str(data.get("code") or "") == "40001050"
        or "could not find the proxy being used" in text
        or "không tìm thấy proxy đang được sử dụng" in text
    )


def normalize_proxy_url(proxy_url):
    proxy_url = str(proxy_url or "").strip()
    if not proxy_url:
        return None
    if "://" not in proxy_url:
        return f"http://{proxy_url}"
    return proxy_url


def parse_static_proxy_line(line):
    """Chấp nhận ip:port, ip:port:user:password, user:pass@host:port, hoặc HTTP URL."""
    raw = str(line or "").strip()
    if not raw:
        return None

    parts = raw.split(":")
    if "://" not in raw and len(parts) == 2 and parts[0] and parts[1].isdigit():
        candidate = f"http://{parts[0]}:{parts[1]}"
    elif "://" not in raw and len(parts) >= 4 and parts[0] and parts[1].isdigit():
        host, port, user = parts[0], parts[1], parts[2]
        password = ":".join(parts[3:])
        candidate = f"http://{quote(user, safe='')}:{quote(password, safe='')}@{host}:{port}"
    else:
        candidate = normalize_proxy_url(raw)

    if not candidate:
        return None
    try:
        parsed = urlparse(candidate)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            return None
        if parsed.port is None or not 1 <= parsed.port <= 65535:
            return None
    except (TypeError, ValueError):
        return None

    ok, _reason = validate_proxy_url(candidate)
    if not ok:
        return None
    return candidate


def _static_proxy_canonical_key(parsed_url):
    try:
        parsed = urlparse(parsed_url)
        return (
            (parsed.scheme or "").lower(),
            (parsed.hostname or "").lower(),
            parsed.port,
            parsed.username or "",
            parsed.password or "",
        )
    except Exception:
        return parsed_url


def dedupe_static_proxy_lines(lines):
    """Khử trùng proxy tĩnh theo URL chuẩn hóa, trả về (unique_valid_lines, invalid_lines)."""
    seen_keys = set()
    unique_lines = []
    invalid_lines = []
    for raw in lines or []:
        line = str(raw or "").strip()
        if not line:
            continue
        parsed_url = parse_static_proxy_line(line)
        if not parsed_url:
            invalid_lines.append(line)
            continue
        canon_key = _static_proxy_canonical_key(parsed_url)
        if canon_key in seen_keys:
            continue
        seen_keys.add(canon_key)
        unique_lines.append(line)
    return unique_lines, invalid_lines


def static_proxy_result(line):
    proxy_url = parse_static_proxy_line(line)
    if not proxy_url:
        return {
            "proxy_url": None,
            "ip": "",
            "error": "Proxy không hợp lệ (ip:port hoặc ip:port:user:password)",
        }
    return {"proxy_url": proxy_url, "ip": get_proxy_ip_from_url(proxy_url), "error": None}


def kiot_parse_proxy(proxy_dict):
    if not proxy_dict:
        return None
    candidate = None
    if proxy_dict.get("http"):
        candidate = normalize_proxy_url(proxy_dict["http"])
    else:
        host = proxy_dict.get("host")
        http_port = proxy_dict.get("httpPort")
        if host and http_port:
            candidate = f"http://{host}:{http_port}"
    if not candidate:
        return None
    ok, _reason = validate_proxy_url(candidate)
    return candidate if ok else None


def kiot_current_proxy_result(key, timeout=30, region=None, create_if_missing=False):
    current = kiot_api("/proxies/current", key, region=region, timeout=timeout)
    if not current or current.get("success") is False:
        error = kiot_error_message(current, "Không lấy được proxy hiện tại")
        if create_if_missing and kiot_proxy_not_found(current, error):
            return kiot_get_new_proxy(key, region, timeout=timeout)
        return {
            "proxy_url": None,
            "ip": "",
            "error": error,
        }
    data = current.get("data") or {}
    proxy_url = kiot_parse_proxy(data)
    if not proxy_url:
        return {
            "proxy_url": None,
            "ip": "",
            "error": "Proxy hiện tại không có HTTP proxy hợp lệ",
        }
    return {
        "proxy_url": proxy_url,
        "ip": data.get("host") or data.get("realIpAddress") or get_proxy_ip_from_url(proxy_url),
        "error": None,
    }


def kiot_new_response_is_accepted(data):
    return isinstance(data, dict) and data.get("success") is True


def kiot_time_to_change_invalid(data):
    return (
        isinstance(data, dict)
        and str(data.get("error") or "").upper() == "TIME_TO_CHANGE_INVALID"
    )


def kiot_next_request_wait_seconds(data):
    if not isinstance(data, dict):
        return 0
    proxy_data = data.get("data") or {}
    try:
        ttc = proxy_data.get("ttc")
        if ttc is not None:
            return max(0, int(float(ttc)))
    except (TypeError, ValueError):
        pass
    try:
        next_request_at = proxy_data.get("nextRequestAt")
        if next_request_at:
            return max(0, int((float(next_request_at) / 1000) - time.time()))
    except (TypeError, ValueError):
        pass
    return 0


def kiot_get_new_proxy(key, region, timeout=30, wait_until_ready=False):
    current_data = None
    if wait_until_ready:
        current_data = kiot_api("/proxies/current", key, region=region, timeout=timeout)
        if current_data and current_data.get("success") is not False:
            wait_seconds = kiot_next_request_wait_seconds(current_data)
            if wait_seconds > MAX_KIOT_WAIT_SECONDS:
                return {
                    "proxy_url": None,
                    "ip": "",
                    "error": f"Proxy đang cooldown ({wait_seconds}s > {MAX_KIOT_WAIT_SECONDS}s)",
                }
            if wait_seconds > 0:
                time.sleep(min(wait_seconds + 1, MAX_KIOT_WAIT_SECONDS))

    new_data = kiot_api("/proxies/new", key, region=region, timeout=timeout)
    if kiot_time_to_change_invalid(new_data) and wait_until_ready:
        wait_seconds = kiot_next_request_wait_seconds(new_data)
        if wait_seconds <= 0:
            current_data = kiot_api("/proxies/current", key, region=region, timeout=timeout)
            wait_seconds = kiot_next_request_wait_seconds(current_data)
        if wait_seconds > MAX_KIOT_WAIT_SECONDS:
            return {
                "proxy_url": None,
                "ip": "",
                "error": f"Proxy đang cooldown ({wait_seconds}s > {MAX_KIOT_WAIT_SECONDS}s)",
            }
        if wait_seconds > 0:
            time.sleep(min(wait_seconds + 1, MAX_KIOT_WAIT_SECONDS))
            new_data = kiot_api("/proxies/new", key, region=region, timeout=timeout)

    if not kiot_new_response_is_accepted(new_data):
        return {
            "proxy_url": None,
            "ip": "",
            "error": kiot_error_message(new_data, "Không đổi được proxy"),
        }

    time.sleep(2)
    return kiot_current_proxy_result(key, timeout=min(timeout + 5, 30), region=region)


def get_kiot_keys(cfg=None):
    if cfg is None:
        cfg = load_config()
    raw = cfg.get("kiotproxy_keys", cfg.get("kiotproxy_key", _DEFAULT_KIOT_KEY))
    if isinstance(raw, list):
        items = raw
    else:
        items = str(raw or "").splitlines()
    seen = set()
    keys = []
    for item in items:
        key = str(item).strip()
        if not key or key in seen:
            continue
        seen.add(key)
        keys.append(key)
    if keys:
        return keys
    return [_DEFAULT_KIOT_KEY] if _DEFAULT_KIOT_KEY else []


def get_kiot_region(cfg=None):
    if cfg is None:
        cfg = load_config()
    region = cfg.get("kiotproxy_region", _DEFAULT_KIOT_REGION)
    return region if region in _KIOT_REGIONS else _DEFAULT_KIOT_REGION


def change_proxy_ip(key=None, region=None, wait_until_ready=False):
    global PROXY_CONFIG
    cfg = load_config()
    region = region or get_kiot_region(cfg)
    keys = [key] if key else get_kiot_keys(cfg)
    last_result = None
    for proxy_key in keys:
        result = kiot_get_new_proxy(proxy_key, region, wait_until_ready=wait_until_ready)
        last_result = result
        proxy_url = result.get("proxy_url") if isinstance(result, dict) else result
        if proxy_url:
            PROXY_CONFIG["http"] = proxy_url
            PROXY_CONFIG["https"] = proxy_url
            return result
    return last_result or {"proxy_url": None, "ip": "", "error": "Không lấy được proxy"}


def get_proxy_ip_from_url(proxy_url):
    raw = str(proxy_url or "").strip()
    if not raw:
        return "?"
    try:
        parsed = urlparse(raw if "://" in raw else f"http://{raw}")
        if parsed.hostname:
            return f"{parsed.hostname}:{parsed.port}" if parsed.port else parsed.hostname
    except Exception:
        pass
    host = raw.split("://", 1)[-1]
    if "@" in host:
        host = host.rsplit("@", 1)[-1]
    return host.split("/", 1)[0] or "?"


def get_current_proxy_ip(key=None, proxy_url=None):
    if proxy_url:
        return get_proxy_ip_from_url(proxy_url)
    cfg = load_config()
    keys = [key] if key else get_kiot_keys(cfg)
    for key in keys:
        data = kiot_api("/proxies/current", key, timeout=15)
        if data and data.get("data"):
            d = data["data"]
            return d.get("host") or d.get("realIpAddress") or "?"
    proxy_url = PROXY_CONFIG.get("http") or PROXY_CONFIG.get("https")
    if proxy_url and "://" in proxy_url:
        return proxy_url.split("://", 1)[1].split(":")[0]
    return "?"


def get_token_uid_detail(access_token):
    """Check Page identity first, then use the legacy account UID check."""
    page_result = _get_token_identity(access_token, page=True)
    if page_result[0] or not str(access_token or "").strip():
        return page_result
    return _get_token_identity(access_token, page=False)


def _get_token_identity(access_token, *, page):
    token = str(access_token or "").strip()
    if not token:
        return None, None, "Token rỗng."

    endpoint = "Graph /me" if page else "auth.getSessionforApp"
    try:
        resp = FB_SESSION.get(
            "https://graph.facebook.com/me" if page else "https://api.facebook.com/method/auth.getSessionforApp",
            params={"access_token": token, "fields": "id,name,category"} if page else {
                "access_token": token,
                "format": "json",
                "new_app_id": "350685531728",
                "generate_session_cookies": "1",
            },
            timeout=(5, 15),
        )
    except requests.exceptions.Timeout:
        return None, None, f"Facebook {endpoint} timeout khi kiểm tra token."
    except requests.exceptions.ConnectionError:
        return None, None, f"Không kết nối được Facebook {endpoint}."
    except requests.exceptions.RequestException:
        return None, None, f"Lỗi khi gọi Facebook {endpoint}."

    try:
        data = resp.json()
    except ValueError:
        return None, None, f"Facebook trả về dữ liệu không phải JSON (HTTP {resp.status_code})."

    if not isinstance(data, dict):
        return None, None, "Facebook trả về dữ liệu kiểm tra token không hợp lệ."

    fb_error = data.get("error")
    # Legacy method errors can arrive with HTTP 200 and flat error fields.
    if data.get("error_code") is not None:
        fb_error = {
            "code": data.get("error_code"),
            "error_subcode": data.get("error_subcode"),
            "message": data.get("error_msg"),
        }
    if isinstance(fb_error, dict):
        code = fb_error.get("code")
        subcode = fb_error.get("error_subcode")
        message = str(fb_error.get("message") or "Facebook báo token không hợp lệ.").replace(token, "[redacted]")
        if code == 190:
            reason = "Token hết hạn, sai token, hoặc đã bị Facebook thu hồi quyền."
        elif resp.status_code in (400, 401):
            reason = "Token không được Facebook chấp nhận."
        elif resp.status_code == 403:
            reason = "Token không đủ quyền hoặc tài khoản bị hạn chế."
        elif resp.status_code == 200:
            reason = "Facebook không xác minh được token."
        else:
            reason = f"Facebook trả lỗi HTTP {resp.status_code}."
        detail = f"{reason} Facebook: {message}"
        if code is not None:
            detail += f" (code {code}"
            if subcode is not None:
                detail += f", subcode {subcode}"
            detail += ")"
        return None, None, detail

    if resp.status_code == 200:
        uid = data.get("id") if page else data.get("uid")
        if uid and (not page or data.get("category")):
            return str(uid), data.get("name", ""), ""
        return None, None, "Không xác minh được token: Facebook không trả UID hoặc thông tin Page hợp lệ."

    return None, None, f"Facebook trả lỗi HTTP {resp.status_code}."


def get_token_uid(access_token):
    uid, name, _reason = get_token_uid_detail(access_token)
    return uid, name


def comment_console_requires_sold_uid():
    """Whether tokens must belong to an account previously delivered by the shop."""
    if Setting is None:
        return False
    raw = str(Setting.get_value(COMMENT_CONSOLE_REQUIRE_SOLD_UID_KEY, "1") or "").strip().lower()
    if raw in {"0", "false", "off", "no", "disabled"}:
        return False
    if has_request_context() and getattr(current_user, 'is_authenticated', False):
        if current_user.is_admin():
            return False
        if UserToolVip is not None:
            vip = UserToolVip.query.filter_by(user_id=current_user.id, tool_key='binh_luan').first()
            if vip is not None and vip.is_active:
                return False
    return True


def _account_data_uid(account_data):
    return str(account_data or "").strip().split("|", 1)[0].strip()


def get_sold_catalog_uids(uids):
    """Return UIDs delivered through normal or private stock."""
    normalized = {str(uid).strip() for uid in uids if str(uid).strip().isdigit()}
    if not normalized or AccountItem is None or PrivateAccountDelivery is None or or_ is None:
        return set()

    matched = set()
    uid_list = sorted(normalized)
    # Keep SQLite expressions bounded when a user submits a large token list.
    for offset in range(0, len(uid_list), 200):
        chunk = uid_list[offset:offset + 200]
        account_matches = or_(*[
            condition
            for uid in chunk
            for condition in (
                AccountItem.account_data == uid,
                AccountItem.account_data.like(f"{uid}|%"),
            )
        ])
        sold_rows = db.session.query(AccountItem.account_data).filter(
            or_(AccountItem.is_sold.is_(True), AccountItem.order_item_id.isnot(None)),
            account_matches,
        ).all()

        private_matches = or_(*[
            condition
            for uid in chunk
            for condition in (
                PrivateAccountDelivery.account_data == uid,
                PrivateAccountDelivery.account_data.like(f"{uid}|%"),
            )
        ])
        private_rows = db.session.query(PrivateAccountDelivery.account_data).filter(private_matches).all()

        for (account_data,) in sold_rows + private_rows:
            uid = _account_data_uid(account_data)
            if uid in normalized:
                matched.add(uid)

    return matched


def _token_preview(token):
    """Rút gọn token để hiển thị mà không lộ toàn bộ chuỗi."""
    token = str(token or "").strip()
    if not token:
        return ""
    if len(token) <= 14:
        return token[:6] + "…"
    return f"{token[:8]}…{token[-4:]}"


def summarize_rejected_comment_tokens(rejected_tokens):
    invalid_count = sum(1 for item in rejected_tokens if not item.get("uid"))
    non_shop_count = sum(1 for item in rejected_tokens if item.get("uid"))
    parts = []
    if invalid_count:
        parts.append(f"{invalid_count} token không hợp lệ")
    if non_shop_count:
        parts.append(f"{non_shop_count} token không thuộc shop")
    return ", ".join(parts)


def validate_comment_tokens(tokens, require_sold_uid=None):
    """Resolve tokens to UIDs and reject invalid or non-catalog accounts."""
    tokens = dedupe_keep_order(tokens)
    if require_sold_uid is None:
        require_sold_uid = comment_console_requires_sold_uid()

    workers = min(10, len(tokens))
    if workers:
        with ThreadPoolExecutor(max_workers=workers) as executor:
            resolved = list(executor.map(get_token_uid_detail, tokens))
    else:
        resolved = []

    valid_info = []
    rejected = []
    for token, (uid, name, reason) in zip(tokens, resolved):
        if uid:
            valid_info.append({"token": token, "uid": str(uid), "name": name or ""})
        else:
            rejected.append({
                "uid": "",
                "token": token,
                "token_preview": _token_preview(token),
                "status": reason or "Token không hợp lệ",
            })

    if not require_sold_uid:
        return valid_info, rejected

    sold_uids = get_sold_catalog_uids(info["uid"] for info in valid_info)
    eligible = []
    for info in valid_info:
        if info["uid"] in sold_uids:
            eligible.append(info)
        else:
            rejected.append({
                "uid": info["uid"],
                "token": info["token"],
                "token_preview": _token_preview(info["token"]),
                "status": "Không phải tài khoản mua trong shop.",
            })
    return eligible, rejected


def dedupe_keep_order(items):
    seen = set()
    out = []
    for x in items:
        s = str(x).strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out


# =============================================================================
# Facebook API
# =============================================================================

class FacebookAPI:
    def __init__(self, access_token, proxy_url=None, user_id=None):
        self.access_token = access_token
        self.user_id = str(user_id or "").strip()
        self.last_error_code = None
        self.last_error_api_code = None
        self.last_error_subcode = None
        self.last_error_message = None
        self.last_error_kind = None
        self.proxy_url = proxy_url
        self.session = build_proxy_session(proxy_url) if proxy_url else FB_SESSION
        self.base_headers = {
            "User-Agent": "[FBAN/FB4A;FBAV/522.0.0.52.96;FBBV/763259015;FBDM/{density=1.5,width=540,height=960};FBLC/vi_VN;FBRV/0;FBCR/MobiFone;FBMF/Honor;FBBD/Honor;FBPN/com.facebook.katana;FBDV/BVL-AN00;FBSV/9;FBOP/1;FBCA/x86_64:arm64-v8a;]",
            "x-tigon-is-retry": "False",
            "x-fb-device-group": "3595",
            "x-fb-connection-type": "WIFI",
            "app-scope-id-header": "d0db7ed7-f05d-4ab4-a34b-27ea5eb599f1",
            "x-fb-sim-hni": "45201",
            "x-fb-net-hni": "45201",
            "x-zero-f-device-id": "d0db7ed7-f05d-4ab4-a34b-27ea5eb599f1",
            "priority": "u=3, i",
            "x-fb-connection-quality": "EXCELLENT",
            "authorization": f"OAuth {self.access_token}",
            "x-fb-http-engine": "Tigon/Liger",
            "x-fb-client-ip": "True",
            "x-fb-server-cluster": "True",
        }

    def _generate_uuid(self):
        return str(uuid.uuid4())

    def _is_proxy_network_error(self, exc):
        if self.proxy_url is None:
            # Không chạy qua proxy -> lỗi mạng này không phải lỗi proxy.
            return False
        message = str(exc or '').lower()
        if isinstance(exc, (requests.exceptions.ProxyError, requests.exceptions.SSLError)):
            return True
        if isinstance(exc, requests.exceptions.ConnectTimeout):
            return True
        if isinstance(exc, requests.exceptions.ConnectionError):
            return (
                'proxy' in message
                or 'tunnel' in message
                or 'winerror 10061' in message
                or 'winerror 10060' in message
                or 'connection refused' in message
                or 'actively refused' in message
                or 'timed out' in message
                or 'failed to establish' in message
                or 'new connection' in message
                or 'name or service not known' in message
                or 'socks' in message
            )
        if isinstance(exc, requests.exceptions.Timeout):
            return True
        return (
            'proxyerror' in message
            or 'proxy error' in message
            or 'proxy authentication required' in message
            or 'unable to connect to proxy' in message
            or 'failed to connect to proxy' in message
            or 'tunnel connection failed' in message
            or 'cannot connect to proxy' in message
            or 'socks' in message
        )

    def _is_proxy_http_response(self, response):
        """Proxy trả HTTP lỗi (407/502/503/504) thay vì kết nối tới Facebook."""
        if self.proxy_url is None or response is None:
            return False
        status = getattr(response, 'status_code', None)
        if status == 407:
            return True
        if status not in (400, 403, 502, 503, 504):
            return False
        try:
            headers = {str(k).lower(): str(v) for k, v in (response.headers or {}).items()}
        except Exception:
            headers = {}
        if 'proxy-authenticate' in headers or 'proxy-agent' in headers:
            return True
        server = headers.get('server', '').lower()
        via = headers.get('via', '').lower()
        if any(name in server for name in ('proxy', 'squid', 'tinyproxy')) or 'proxy' in via:
            return True
        body = ''
        try:
            body = str(response.text or '')[:400].lower()
        except Exception:
            body = ''
        return 'proxy' in body and 'facebook' not in body

    def _set_graphql_error(self, result):
        error_obj = {}
        errors = result.get("errors") if isinstance(result, dict) else None
        if isinstance(errors, list) and errors:
            error_obj = errors[0] or {}
        elif isinstance(result, dict):
            error_obj = result.get("error") or {}

        self.last_error_code = error_obj.get("code") or error_obj.get("api_error_code")
        self.last_error_api_code = error_obj.get("api_error_code")
        self.last_error_subcode = error_obj.get("error_subcode")
        summary = str(error_obj.get("summary") or "").strip()
        description = str(error_obj.get("description_raw") or error_obj.get("description") or "").strip()
        message = str(error_obj.get("message") or "").strip()
        raw_text = " ".join(part for part in (summary, description, message) if part)
        full_error_text = f"{summary} {description} {message} {error_obj}".lower()
        obj_match = re.search(r"cannot access object_id:\s*([^\s,)]+)", raw_text, re.IGNORECASE)
        if 'để bảo vệ cộng đồng khỏi spam' in full_error_text or 'giới hạn tần suất' in full_error_text:
            self.last_error_message = "Acc bị chặn spam"
        elif self.last_error_code == 1446013:
            self.last_error_message = "Bị chặn bình luận"
        elif obj_match or 'cannot access object_id' in full_error_text:
            obj_id = obj_match.group(1) if obj_match else ""
            target = f" {obj_id}" if obj_id else ""
            self.last_error_message = (
                f"Không truy cập được bài viết{target} "
                "(bài viết đã xóa, riêng tư, nhóm kín hoặc token không có quyền)"
            )
        elif summary and description:
            self.last_error_message = f"{summary}: {description}"
        else:
            self.last_error_message = summary or description or message or "Comment thất bại"
        if 'incorrect query' in full_error_text or 'the query provided was invalid' in full_error_text:
            self.last_error_kind = "invalid_query"

    def _upload_photo(self, image_path):
        self.last_error_code = None
        self.last_error_subcode = None
        self.last_error_message = None
        self.last_error_kind = None

        if not os.path.exists(image_path):
            self.last_error_message = "Không tìm thấy file ảnh"
            return None

        upload_url = "https://graph.facebook.com/me/photos"
        mime_type = {
            ".png": "image/png",
            ".jpg": "image/jpeg",
            ".jpeg": "image/jpeg",
            ".gif": "image/gif",
            ".webp": "image/webp",
        }.get(os.path.splitext(image_path)[1].lower(), mimetypes.guess_type(image_path)[0] or "application/octet-stream")
        max_attempts = 5
        attempts_made = 0
        last_error_message = None

        for attempt in range(1, max_attempts + 1):
            attempts_made = attempt
            try:
                with open(image_path, "rb") as image_file:
                    files = {"source": (os.path.basename(image_path), image_file, mime_type)}
                    data = {"published": "false", "access_token": self.access_token}
                    response = self.session.post(
                        upload_url,
                        data=data,
                        files=files,
                        timeout=(15, 90),
                        verify=True,
                    )

                if self._is_proxy_http_response(response):
                    self.last_error_kind = "proxy"
                    self.last_error_message = f"Lỗi proxy HTTP {response.status_code} khi upload ảnh"
                    return None

                if response.status_code == 200:
                    result = response.json()
                    photo_id = result.get("id")
                    if photo_id:
                        self.last_error_message = None
                        return photo_id
                    self.last_error_message = f"Facebook không trả về photo id: {str(result)[:200]}"
                    return None

                response_text = response.text[:200]
                error_obj = {}
                try:
                    error_payload = response.json()
                    if isinstance(error_payload, dict):
                        error_obj = error_payload.get("error") or {}
                except ValueError:
                    pass

                self.last_error_code = error_obj.get("code")
                self.last_error_subcode = error_obj.get("error_subcode")
                is_transient_upload_error = (
                    response.status_code in (408, 429, 500, 502, 503, 504)
                    or (
                        "OAuthException" in response.text
                        and "is_transient" in response.text
                    )
                )
                if self.last_error_code == 190:
                    last_error_message = "Token Facebook đã hết hạn, cần lấy lại token"
                    break
                last_error_message = f"Upload ảnh thất bại ({response.status_code}): {response_text}"
                if not is_transient_upload_error or attempt >= max_attempts:
                    break
                time.sleep(min(6, 1.2 * attempt))
            except requests.RequestException as exc:
                if self._is_proxy_network_error(exc):
                    self.last_error_kind = "proxy"
                    self.last_error_message = f"Lỗi proxy khi upload ảnh: {exc}"
                    return None
                last_error_message = f"Upload ảnh lỗi mạng: {exc}"
                if attempt >= max_attempts:
                    break
                time.sleep(min(6, 1.2 * attempt))
            except Exception as exc:
                self.last_error_message = f"Upload ảnh lỗi: {exc}"
                return None

        if last_error_message and attempts_made > 1:
            self.last_error_message = f"Upload ảnh thất bại sau {attempts_made} lần: {last_error_message}"
        elif last_error_message:
            self.last_error_message = last_error_message
        return None

    def comment_on_post(self, post_id, comment_text, image_path=None):
        """Comment vào post, có thể kèm ảnh. Trả (ok: bool, comment_id: str|None)."""
        self.last_error_code = None
        self.last_error_api_code = None
        self.last_error_subcode = None
        self.last_error_message = None
        self.last_error_kind = None
        try:
            url = "https://graph.facebook.com/graphql"
            client_trace_id = self._generate_uuid()
            idempotence_token = self._generate_uuid()
            action_timestamp = int(time.time())

            try:
                feedback_id = base64.b64encode(f"feedback:{post_id}".encode()).decode()
            except Exception:
                feedback_id = f"ZmVlZGJhY2s6{post_id}"

            message_data = {"text": comment_text, "ranges": []}
            tracking_data = {
                "qid": "-8635395548400995603",
                "mf_story_key": post_id,
                "top_level_post_id": post_id,
                "tl_objid": post_id,
                "content_owner_id_new": self.user_id,
                "throwback_story_fbid": post_id,
                "story_location": 4,
                "sty": 22,
                "profile_id": self.user_id,
                "profile_relationship_type": 6,
                "actrs": self.user_id,
                "tds_flgs": 3
            }

            variables_dict = {
                "group_member_action_source": "GROUP_COMMENT",
                "query_for_can_be_invited_by_viewer": True,
                "image_medium_height": 2048,
                "enable_comment_identity_badge": True,
                "image_high_height": 2048,
                "image_medium_width": 270,
                "profile_pic_media_type": "image/x-auto",
                "size_style": "contain-fit",
                "profile_image_size": 60,
                "input": {
                    "tracking": [
                        json.dumps(tracking_data),
                        '{"image_loading_state":3,"radio_type":"wifi-none","client_viewstate_position":-3,"feed_unit_trace_info":"{}"}',
                        '{"conversation_guide_shown":"none"}'
                    ],
                    "privacy_type": "DEFAULT_PRIVACY",
                    "entry_point": "TAP_FOOTER_COMMENT",
                    "idempotence_token": idempotence_token,
                    "downstream_share_session_start_time": None,
                    "nectar_module": "newsfeed_ufi",
                    "attribution_id_v2": f"FeedbackFragment,story_feedback_flyout,tap_footer_comment,{action_timestamp}.796,258324961,,,,{action_timestamp}.796",
                    "downstream_share_session_origin_uri": None,
                    "feedback_source": "feedback_comments",
                    "message": message_data,
                    "feedback_referrer": "profile_vnext_tab_posts",
                    "feedback_id": feedback_id,
                    "downstream_share_navigation_events_count": [
                        {"name": "APP_BACKGROUNDED", "count": 0},
                        {"name": "APP_FOREGROUNDED", "count": 0}
                    ],
                    "vod_video_timestamp": 0,
                    "downstream_share_session_id": None,
                    "action_timestamp": action_timestamp
                },
                "nt_context": {
                    "using_white_navbar": True,
                    "styles_id": "51609fb901550a6035225e028a3e4fc3",
                    "pixel_ratio": 1.5,
                    "is_push_on": True,
                    "debug_tooling_metadata_token": None,
                    "is_flipper_enabled": False,
                    "theme_params": [{
                        "value": ["BLUEPRINT_TEST_GUTTER", "BLUEPRINT_TEST_ROUNDED_CORNERS_NO_GUTTERS"],
                        "design_system_name": "FDS"
                    }],
                    "bloks_version": "782b2f0b7d1d2eb3b26b8789268654986f45ce0c1fe66806b0060eabab018545"
                },
                "enable_participation_questionnaire": True,
                "image_low_height": 2048,
                "enable_comment_shares": True,
                "enable_user_signals_in_comments": True,
                "enable_story_ring": True,
                "feedback_source": "NONE",
                "fetch_presence_eligible": True,
                "fetch_privacy_value_for_pending_approval_comment": True,
                "image_high_width": 540,
                "enable_reactions_dock_message": True,
                "fetch_privacy_value_for_declined_comment": True,
                "media_type": "image/x-auto",
                "should_fetch_pinned_comment": True,
                "image_low_width": 180,
                "enable_add_friend_in_comments": True
            }

            photo_id = None
            if image_path:
                photo_id = self._upload_photo(image_path)
                if not photo_id:
                    print(self.last_error_message or "Upload ảnh thất bại")
                    return False, None
                variables_dict["input"]["attachments"] = [{"media": {"id": str(photo_id)}}]

            payload = {
                "method": "post",
                "pretty": "false",
                "format": "json",
                "server_timestamps": "true",
                "locale": "vi_VN",
                "fb_api_req_friendly_name": "CommentCreateMutation",
                "fb_api_caller_class": "graphservice",
                "client_doc_id": "8474489813360648954339276202",
                "fb_api_client_context": '{"is_background":false}',
                "variables": json.dumps(variables_dict),
                "fb_api_analytics_tags": f'["nav_attribution_id_v2=FeedbackFragment,story_feedback_flyout,tap_footer_comment,{action_timestamp}.796,258324961,,,,{action_timestamp}.796","surface_hierarchy=FeedbackFragment,story_feedback_flyout,null","visitation_id=null","session_id=UFS-00ec5d91-4498-f429-2fd7-1853fe96bf54-fg-7","GraphServices"]',
                "client_trace_id": client_trace_id
            }

            headers = self.base_headers.copy()
            headers.update({
                "x-tigon-is-retry": "False",
                "x-fb-device-group": "3595",
                "x-fb-connection-type": "WIFI",
                "app-scope-id-header": "d0db7ed7-f05d-4ab4-a34b-27ea5eb599f1",
                "x-fb-sim-hni": "45201",
                "x-fb-net-hni": "45201",
                "x-graphql-client-library": "graphservice",
                "x-zero-f-device-id": "d0db7ed7-f05d-4ab4-a34b-27ea5eb599f1",
                "x-fb-friendly-name": "CommentCreateMutation",
                "priority": "u=3, i",
                "x-fb-rmd": "state=URL_ELIGIBLE",
                "x-fb-request-analytics-tags": '{"network_tags":{"product":"350685531728","purpose":"none","request_category":"graphql","retry_attempt":"0"},"application_tags":"graphservice"}',
                "x-fb-http-engine": "Tigon/Liger",
                "x-fb-client-ip": "True",
                "x-fb-server-cluster": "True"
            })

            response = self.session.post(url, data=payload, headers=headers, verify=True, timeout=(10, 45))

            if self._is_proxy_http_response(response):
                self.last_error_kind = "proxy"
                self.last_error_message = f"Lỗi proxy HTTP {response.status_code} khi gửi comment"
                print(self.last_error_message)
                return False, None

            if response.status_code == 200:
                try:
                    result = response.json()
                    if isinstance(result, dict) and "data" in result and result["data"]:
                        comment_data = result["data"].get("comment_create", {})
                        if isinstance(comment_data, dict) and comment_data.get("comment"):
                            comment_id = comment_data["comment"].get("id", "Unknown")
                            print(f"Comment thành công! ID: {comment_id}")
                            return True, comment_id
                        else:
                            self._set_graphql_error(result)
                            if self.last_error_kind == "invalid_query":
                                return self._comment_via_graph_edge(post_id, comment_text, photo_id)
                            print(f"Comment thất bại: {self.last_error_message} (code={self.last_error_code}, api_code={self.last_error_api_code}, subcode={self.last_error_subcode})")
                            return False, None
                    else:
                        self._set_graphql_error(result)
                        if self.last_error_kind == "invalid_query":
                            return self._comment_via_graph_edge(post_id, comment_text, photo_id)
                        print(f"Comment thất bại: {self.last_error_message} (code={self.last_error_code}, api_code={self.last_error_api_code}, subcode={self.last_error_subcode})")
                        return False, None
                except json.JSONDecodeError as e:
                    self.last_error_message = f"Lỗi giải mã JSON: {e}"
                    print(f"Lỗi giải mã JSON: {e} - Phản hồi: {response.text}")
                    return False, None
            else:
                try:
                    result = response.json()
                except ValueError:
                    result = None
                if isinstance(result, dict) and (result.get("errors") or result.get("error")):
                    self._set_graphql_error(result)
                    if self.last_error_kind == "invalid_query":
                        return self._comment_via_graph_edge(post_id, comment_text, photo_id)
                else:
                    self.last_error_message = f"Lỗi HTTP {response.status_code}"
                print(f"Lỗi HTTP {response.status_code}: {self.last_error_message} (code={self.last_error_code}, api_code={self.last_error_api_code}, subcode={self.last_error_subcode})")
                return False, None
        except requests.RequestException as e:
            if self._is_proxy_network_error(e):
                self.last_error_kind = "proxy"
                self.last_error_message = f"Lỗi proxy khi gửi comment: {e}"
            else:
                self.last_error_message = f"Lỗi mạng khi gửi comment: {e}"
            print(self.last_error_message)
            return False, None

    def _comment_via_graph_edge(self, post_id, comment_text, photo_id=None):
        """Fallback ổn định khi doc_id GraphQL nội bộ đã hết hiệu lực."""
        # The GraphQL failure prompted this fallback; report the fallback's own
        # outcome so proxy rotation and retry decisions are based on the right error.
        self.last_error_code = None
        self.last_error_api_code = None
        self.last_error_subcode = None
        self.last_error_message = None
        self.last_error_kind = None
        try:
            data = {"message": comment_text, "access_token": self.access_token}
            if photo_id:
                data["attachment_id"] = str(photo_id)
            response = self.session.post(
                f"https://graph.facebook.com/{post_id}/comments",
                data=data,
                verify=True,
                timeout=(10, 45),
            )
            if self._is_proxy_http_response(response):
                self.last_error_kind = "proxy"
                self.last_error_message = f"Lỗi proxy HTTP {response.status_code} khi gửi comment qua Graph API"
                return False, None
            if response.status_code == 200:
                result = response.json()
                comment_id = result.get("id") if isinstance(result, dict) else None
                if comment_id:
                    self.last_error_message = None
                    self.last_error_kind = None
                    print(f"Comment thành công! ID: {comment_id}")
                    return True, comment_id
            try:
                result = response.json()
            except ValueError:
                result = None
            if isinstance(result, dict) and (result.get("error") or result.get("errors")):
                self._set_graphql_error(result)
            else:
                self.last_error_message = f"Lỗi HTTP {response.status_code} khi gửi comment qua Graph API"
            return False, None
        except requests.RequestException as exc:
            if self._is_proxy_network_error(exc):
                self.last_error_message = f"Lỗi proxy khi gửi comment qua Graph API: {exc}"
                self.last_error_kind = "proxy"
            else:
                self.last_error_message = f"Lỗi mạng khi gửi comment qua Graph API: {exc}"
                self.last_error_kind = "network"
            return False, None
        except Exception as e:
            self.last_error_message = f"Lỗi gửi comment: {e}"
            print(f"Lỗi gửi comment: {e}")
            return False, None


def decode_facebook_id(raw_id):
    s = (raw_id or "").strip()
    if not s:
        return None, None, None
    decoded = None
    if s.startswith("comment:"):
        decoded = s[len("comment:"):]
    else:
        try:
            cand = s + "=" * (-len(s) % 4)
            tmp = base64.b64decode(cand, validate=False).decode("utf-8", errors="ignore")
        except Exception:
            tmp = ""
        if tmp.startswith("comment:") and len(tmp) > 8 and "_" in tmp:
            decoded = tmp[len("comment:"):]
    if decoded is None and "_" in s:
        parts = s.split("_", 1)
        if parts[0].isdigit() and parts[1].isdigit():
            return s, parts[0], parts[1]
    if decoded is None:
        return s, None, None
    if "_" in decoded:
        p, c = decoded.split("_", 1)
        return decoded, (p if p.isdigit() else None), (c if c.isdigit() else None)
    if decoded.isdigit():
        return decoded, None, decoded
    return decoded, None, None


def build_comment_url(post_id, comment_id):
    decoded, p_from_id, c_from_id = decode_facebook_id(comment_id)
    if not decoded:
        return ""
    pid = (post_id or "").strip()
    if p_from_id and c_from_id:
        return f"https://www.facebook.com/{p_from_id}/?comment_id={c_from_id}"
    if c_from_id and pid:
        return f"https://www.facebook.com/{pid}/?comment_id={c_from_id}"
    if pid:
        return f"https://www.facebook.com/permalink.php?story_fbid={pid}&comment_id={decoded}"
    return f"https://www.facebook.com/comment/{decoded}"


# =============================================================================
# Shared job state (thread-safe)
# =============================================================================

def _json_safe(value):
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    if isinstance(value, set):
        return sorted(_json_safe(v) for v in value)
    return value


class JobState:
    def __init__(self, owner_user_id=None):
        self._lock = threading.RLock()
        self.running = False
        self.stopping = False
        self.tokens: list[dict] = []       # [{"token", "uid", "name"}]
        self.rejected_tokens: list[dict] = []
        self.token_stats: dict = {}         # uid -> {"count", "target", "ip", "status"}
        self.comment_links: list[dict] = []  # [{"uid", "url", "text", "status", "ts"}]
        self.completed_post_ids: list[str] = []
        self.grand_total = 0
        self._stop_requested = False
        self.session_id = None
        self.run_id = None
        self.owner_user_id = owner_user_id

    def reset(self):
        with self._lock:
            self.running = False
            self.stopping = False
            self.tokens = []
            self.rejected_tokens = []
            self.token_stats = {}
            self.comment_links = []
            self.completed_post_ids = []
            self.grand_total = 0
            self._stop_requested = False
            self.session_id = None
            self.run_id = None
            self.owner_user_id = None

    def stop_requested(self):
        with self._lock:
            return self._stop_requested

    def mark_stop(self):
        with self._lock:
            self._stop_requested = True
            self.stopping = True
            self.running = False

    def set_run(self, session_id=None, run_id=None, owner_user_id=None):
        with self._lock:
            self.session_id = session_id
            self.run_id = run_id
            self.owner_user_id = owner_user_id

    def as_dict(self, viewer_user_id=None):
        with self._lock:
            allowed = viewer_user_id is not None and self.owner_user_id == viewer_user_id
            return _json_safe({
                "running": self.running if allowed else False,
                "stopping": self.stopping if allowed else False,
                "tokens": list(self.tokens) if allowed else [],
                "rejected_tokens": list(self.rejected_tokens) if allowed else [],
                "token_stats": dict(self.token_stats) if allowed else {},
                "comment_links": list(self.comment_links) if allowed else [],
                "completed_post_ids": list(self.completed_post_ids) if allowed else [],
                "grand_total": self.grand_total if allowed else 0,
                "session_id": self.session_id if allowed else None,
                "run_id": self.run_id if allowed else None,
            })


_jobs: dict[int, JobState] = {}
_jobs_last_access: dict[int, float] = {}
_jobs_lock = threading.RLock()
MAX_JOBS = 200
JOB_IDLE_TTL_SECONDS = 3600


def _evict_jobs_locked(now=None):
    now = time.time() if now is None else now
    # Sync _jobs_last_access with _jobs
    for uid in list(_jobs_last_access.keys()):
        if uid not in _jobs:
            _jobs_last_access.pop(uid, None)
    for uid in list(_jobs.keys()):
        _jobs_last_access.setdefault(uid, now)

    # 1. Evict non-running jobs past TTL
    for uid in list(_jobs.keys()):
        job = _jobs.get(uid)
        if job is not None and not job.running:
            last_ts = _jobs_last_access.get(uid, 0.0)
            if now - last_ts > JOB_IDLE_TTL_SECONDS:
                _jobs.pop(uid, None)
                _jobs_last_access.pop(uid, None)

    # 2. Enforce MAX_JOBS cap by evicting oldest non-running jobs first
    if len(_jobs) >= MAX_JOBS:
        idle_uids = sorted(
            (uid for uid, job in _jobs.items() if job is not None and not job.running),
            key=lambda uid: _jobs_last_access.get(uid, 0.0),
        )
        for uid in idle_uids:
            if len(_jobs) < MAX_JOBS:
                break
            _jobs.pop(uid, None)
            _jobs_last_access.pop(uid, None)


def _current_user_id():
    if has_request_context() and current_user is not None and getattr(current_user, 'is_authenticated', False):
        try:
            return int(current_user.id)
        except (TypeError, ValueError):
            return None
    if has_request_context():
        standalone_uid = getattr(g, 'comment_console_user_id', None)
        if standalone_uid is not None:
            try:
                return int(standalone_uid)
            except (TypeError, ValueError):
                return None
    return None


def _current_user_comment_token_concurrency_limit():
    if has_request_context() and current_user is not None and getattr(current_user, 'is_authenticated', False):
        return positive_int(getattr(current_user, 'comment_token_concurrency_limit', 3), 3)
    return 3


def _get_user_job(user_id, create=False):
    if user_id is None:
        return None
    uid = int(user_id)
    now = time.time()
    with _jobs_lock:
        _evict_jobs_locked(now)
        job_state = _jobs.get(uid)
        if job_state is not None:
            _jobs_last_access[uid] = now
            return job_state
        if create:
            if len(_jobs) >= MAX_JOBS:
                return None
            job_state = JobState(owner_user_id=uid)
            _jobs[uid] = job_state
            _jobs_last_access[uid] = now
        return job_state


def _empty_job_payload():
    return {
        "running": False,
        "stopping": False,
        "tokens": [],
        "token_stats": {},
        "comment_links": [],
        "completed_post_ids": [],
        "grand_total": 0,
        "session_id": None,
        "run_id": None,
    }


def _db_ready():
    return db is not None and CommentConsoleRun is not None and CommentConsoleRunItem is not None


def _log_persist_error(exc):
    try:
        current_app.logger.exception('comment console persistence failed: %s', exc)
    except Exception:
        print(f"[Persist ERROR] {exc}")


def _with_app_context(app_obj, callback):
    if not _db_ready():
        return None
    try:
        if app_obj is not None:
            with app_obj.app_context():
                try:
                    return callback()
                finally:
                    try:
                        db.session.remove()
                    except Exception:
                        pass
        return callback()
    except Exception as exc:
        try:
            db.session.rollback()
        except Exception:
            pass
        _log_persist_error(exc)
        return None


def _settings_ready():
    return db is not None and Setting is not None


def _with_settings_context(app_obj, callback):
    if not _settings_ready():
        return None
    try:
        if app_obj is not None:
            with app_obj.app_context():
                try:
                    return callback()
                finally:
                    try:
                        db.session.remove()
                    except Exception:
                        pass
        return callback()
    except Exception as exc:
        try:
            db.session.rollback()
        except Exception:
            pass
        _log_persist_error(exc)
        return None


def _active_run_key(user_id):
    return f"{COMMENT_ACTIVE_RUN_KEY_PREFIX}{int(user_id)}"


def _parse_active_run(raw):
    try:
        data = json.loads(raw or "{}")
    except Exception:
        return None
    if not isinstance(data, dict) or not data.get("session_id"):
        return None
    return data


def _active_run_is_fresh(data):
    try:
        heartbeat_at = float(data.get("heartbeat_at") or data.get("started_at") or 0)
    except (TypeError, ValueError):
        heartbeat_at = 0
    return heartbeat_at > 0 and time.time() - heartbeat_at <= COMMENT_ACTIVE_RUN_STALE_SECONDS


def _claim_active_run(app_obj, user_id, session_id):
    if not user_id or not _settings_ready():
        return True, None

    def callback():
        key = _active_run_key(user_id)
        setting = Setting.query.filter_by(key=key).first()
        active = _parse_active_run(setting.value if setting else None)
        if active and _active_run_is_fresh(active):
            return False, active
        now = time.time()
        payload = {
            "user_id": int(user_id),
            "session_id": session_id,
            "run_id": None,
            "started_at": now,
            "heartbeat_at": now,
        }
        if setting is None:
            setting = Setting(key=key)
            db.session.add(setting)
        setting.value = json.dumps(payload, ensure_ascii=False)
        db.session.commit()
        return True, payload

    result = _with_settings_context(app_obj, callback)
    if result is None:
        return False, None
    return result


def _touch_active_run(app_obj, user_id, session_id, run_id=None):
    if not user_id or not _settings_ready():
        return None

    def callback():
        setting = Setting.query.filter_by(key=_active_run_key(user_id)).first()
        active = _parse_active_run(setting.value if setting else None)
        if not setting or not active or active.get("session_id") != session_id:
            return None
        if run_id is not None:
            active["run_id"] = run_id
        active["heartbeat_at"] = time.time()
        setting.value = json.dumps(active, ensure_ascii=False)
        db.session.commit()
        return active

    return _with_settings_context(app_obj, callback)


def _release_active_run(app_obj, user_id, session_id):
    if not user_id or not _settings_ready():
        return None

    def callback():
        setting = Setting.query.filter_by(key=_active_run_key(user_id)).first()
        active = _parse_active_run(setting.value if setting else None)
        if not setting or not active or active.get("session_id") != session_id:
            return None
        db.session.delete(setting)
        db.session.commit()
        return session_id

    return _with_settings_context(app_obj, callback)


def _get_active_run(user_id):
    if not user_id or not _settings_ready():
        return None
    setting = Setting.query.filter_by(key=_active_run_key(user_id)).first()
    active = _parse_active_run(setting.value if setting else None)
    if active and _active_run_is_fresh(active):
        return active
    return None


def get_active_comment_run_ids():
    if not _settings_ready():
        return set()
    rows = Setting.query.filter(Setting.key.like(f"{COMMENT_ACTIVE_RUN_KEY_PREFIX}%")).all()
    run_ids = set()
    for row in rows:
        active = _parse_active_run(row.value)
        if not active or not _active_run_is_fresh(active):
            continue
        try:
            run_ids.add(int(active.get("run_id")))
        except (TypeError, ValueError):
            pass
    return run_ids


def _create_persisted_run(app_obj, user_id, session_id, payload):
    if not user_id:
        return None

    def callback():
        run = CommentConsoleRun(
            user_id=user_id,
            session_id=session_id,
            status='running',
            tokens_count=payload.get('tokens_count', 0),
            post_ids_count=payload.get('post_ids_count', 0),
            token_concurrency=payload.get('token_concurrency', 3),
            use_proxy=bool(payload.get('use_proxy', True)),
            use_image=bool(payload.get('use_image', False)),
            image_path=payload.get('image_path') or None,
            fixed_text=payload.get('fixed_text') or None,
            random_text=payload.get('random_text') or None,
            proxy_keys_count=payload.get('proxy_keys_count', 0),
            count_min=payload.get('count_min', 0),
            count_max=payload.get('count_max', 0),
            delay_min=payload.get('delay_min', 0),
            delay_max=payload.get('delay_max', 0),
            post_use_min=payload.get('post_use_min', 0),
            post_use_max=payload.get('post_use_max', 0),
        )
        db.session.add(run)
        db.session.commit()
        return run.id

    return _with_app_context(app_obj, callback)


def _append_persisted_item(app_obj, run_id, uid, url, text, status, token_comment=None):
    if not run_id:
        return None

    def callback():
        run = CommentConsoleRun.query.get(run_id)
        if run is None:
            return None
        item = CommentConsoleRunItem(
            run_id=run.id,
            uid=uid or None,
            url=url or None,
            text=text or None,
            token_comment=token_comment or None,
            status=status or None,
        )
        db.session.add(item)
        run.total_count = int(run.total_count or 0) + 1
        if (status or '').strip() in {'Thành công', 'Hiện'}:
            run.success_count = int(run.success_count or 0) + 1
        else:
            run.failed_count = int(run.failed_count or 0) + 1
        run.updated_at = datetime.utcnow()
        db.session.commit()
        return item.id

    return _with_app_context(app_obj, callback)


def _finalize_persisted_run(app_obj, run_id, status):
    if not run_id:
        return None

    def callback():
        run = CommentConsoleRun.query.get(run_id)
        if run is None:
            return None
        run.status = status
        run.finished_at = datetime.utcnow()
        run.updated_at = datetime.utcnow()
        db.session.commit()
        return run.id

    return _with_app_context(app_obj, callback)


# =============================================================================
# Commenting engine
# =============================================================================

_DEFAULT_UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
_MAIN_STATIC_IMAGES_DIR = os.path.join(BASE_DIR, "static", "images")
UPLOAD_DIR = _DEFAULT_UPLOAD_DIR
os.makedirs(UPLOAD_DIR, exist_ok=True)

MAX_UPLOAD_IMAGE_BYTES = 5 * 1024 * 1024
MAX_IMAGE_DIM = 10000
MAX_IMAGE_PIXELS = 25_000_000
MAX_UPLOAD_FILES = 500
UPLOAD_FILE_TTL_SECONDS = 86400
MAX_TOKENS_PER_REQUEST = 50
MAX_POST_IDS_PER_REQUEST = 1000
MAX_PROXY_KEYS_PER_REQUEST = 50
_SAFE_UPLOAD_FILENAME_RE = re.compile(r"^(?:u\d+_)?[0-9a-f]{32}\.(?:png|jpg|jpeg|gif|webp)$", re.IGNORECASE)
_OWNED_UPLOAD_FILENAME_RE = re.compile(r"^u(\d+)_[0-9a-f]{32}\.(?:png|jpg|jpeg|gif|webp)$", re.IGNORECASE)


def _get_upload_dir():
    if os.path.abspath(UPLOAD_DIR) != os.path.abspath(_DEFAULT_UPLOAD_DIR):
        target = UPLOAD_DIR
    elif has_request_context():
        cfg_dir = current_app.config.get("COMMENT_CONSOLE_UPLOAD_DIR")
        if not cfg_dir:
            up_folder = current_app.config.get("UPLOAD_FOLDER")
            if up_folder and os.path.abspath(up_folder) != os.path.abspath(_MAIN_STATIC_IMAGES_DIR):
                cfg_dir = up_folder
        target = cfg_dir or UPLOAD_DIR
    else:
        target = UPLOAD_DIR
    os.makedirs(target, exist_ok=True)
    return target


def _prune_old_uploads(upload_dir):
    try:
        now = time.time()
        entries = []
        for name in os.listdir(upload_dir):
            if not _SAFE_UPLOAD_FILENAME_RE.fullmatch(name):
                continue
            full_path = os.path.join(upload_dir, name)
            if not os.path.isfile(full_path):
                continue
            try:
                st = os.stat(full_path)
            except OSError:
                continue
            if now - st.st_mtime > UPLOAD_FILE_TTL_SECONDS:
                try:
                    os.remove(full_path)
                except OSError:
                    pass
            else:
                entries.append((st.st_mtime, full_path))
        if len(entries) > MAX_UPLOAD_FILES:
            entries.sort(key=lambda item: item[0])
            for _, old_path in entries[:len(entries) - MAX_UPLOAD_FILES]:
                try:
                    os.remove(old_path)
                except OSError:
                    pass
    except Exception:
        pass


def _validate_image_dimensions(width, height):
    return (
        0 < width <= MAX_IMAGE_DIM
        and 0 < height <= MAX_IMAGE_DIM
        and (width * height) <= MAX_IMAGE_PIXELS
    )


def _validate_and_strip_png(raw):
    if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return None
    pos = 8
    total = len(raw)
    out = bytearray(b"\x89PNG\r\n\x1a\n")
    saw_ihdr = False
    has_idat = False
    saw_iend = False
    keep_chunks = {b"IHDR", b"PLTE", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"IDAT", b"IEND"}

    while pos + 12 <= total:
        length = struct.unpack(">I", raw[pos:pos + 4])[0]
        ctype = raw[pos + 4:pos + 8]
        data_end = pos + 8 + length
        if length > total or data_end + 4 > total:
            return None
        chunk_data = raw[pos + 8:data_end]
        crc = struct.unpack(">I", raw[data_end:data_end + 4])[0]
        if (zlib.crc32(ctype + chunk_data) & 0xFFFFFFFF) != crc:
            return None

        if not saw_ihdr:
            if ctype != b"IHDR" or length != 13:
                return None
            width, height = struct.unpack(">II", chunk_data[:8])
            if not _validate_image_dimensions(width, height):
                return None
            saw_ihdr = True
        elif ctype == b"IDAT":
            has_idat = True
        elif ctype == b"IEND":
            if length != 0:
                return None
            saw_iend = True

        if ctype in keep_chunks:
            out.extend(raw[pos:data_end + 4])
        pos = data_end + 4
        if saw_iend:
            break

    if not (saw_ihdr and has_idat and saw_iend and pos == total):
        return None
    return bytes(out)


def _validate_and_strip_jpeg(raw):
    if len(raw) < 4 or raw[:2] != b"\xff\xd8":
        return None
    total = len(raw)
    pos = 2
    out = bytearray(b"\xff\xd8")
    sof_markers = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}
    saw_sof = False
    saw_sos = False
    saw_eoi = False

    while pos < total:
        if raw[pos] != 0xFF:
            return None
        while pos < total and raw[pos] == 0xFF:
            pos += 1
        if pos >= total:
            return None
        marker = raw[pos]
        pos += 1

        if marker == 0xD9:  # EOI
            out.extend(b"\xff\xd9")
            saw_eoi = True
            break
        if marker in (0x00, 0x01) or (0xD0 <= marker <= 0xD7):
            out.extend(bytes([0xFF, marker]))
            continue
        if pos + 2 > total:
            return None
        seg_len = struct.unpack(">H", raw[pos:pos + 2])[0]
        if seg_len < 2 or pos + seg_len > total:
            return None
        seg_body = raw[pos + 2:pos + seg_len]

        if marker in sof_markers:
            if len(seg_body) < 5:
                return None
            height, width = struct.unpack(">HH", seg_body[1:5])
            if not _validate_image_dimensions(width, height):
                return None
            saw_sof = True

        strip_marker = (0xE1 <= marker <= 0xEF) or (marker == 0xFE)
        if not strip_marker:
            out.extend(bytes([0xFF, marker]))
            out.extend(raw[pos:pos + seg_len])
        pos += seg_len

        if marker == 0xDA:  # SOS -> scan entropy bytes until EOI
            saw_sos = True
            scan_start = pos
            eoi_found = False
            while pos < total - 1:
                if raw[pos] == 0xFF:
                    nxt = raw[pos + 1]
                    if nxt == 0x00 or (0xD0 <= nxt <= 0xD7) or nxt == 0xFF:
                        pos += 2 if nxt != 0xFF else 1
                        continue
                    if nxt == 0xD9:
                        out.extend(raw[scan_start:pos + 2])
                        pos += 2
                        saw_eoi = True
                        eoi_found = True
                        break
                    # Another marker before EOI (rare progressive/multi-scan JPEG)
                    out.extend(raw[scan_start:pos])
                    break
                pos += 1
            if eoi_found:
                break
            if pos >= total - 1 and not saw_eoi:
                return None

    if not (saw_sof and saw_sos and saw_eoi and pos == total):
        return None
    return bytes(out)


def _validate_and_strip_gif(raw):
    if len(raw) < 14 or raw[:6] not in (b"GIF87a", b"GIF89a"):
        return None
    width, height = struct.unpack("<HH", raw[6:10])
    if not _validate_image_dimensions(width, height):
        return None
    packed = raw[10]
    pos = 13
    if packed & 0x80:
        gct_size = 3 * (1 << ((packed & 0x07) + 1))
        if pos + gct_size > len(raw):
            return None
        pos += gct_size

    out = bytearray(raw[:pos])
    has_image = False
    saw_trailer = False

    def _skip_sub_blocks(start_pos):
        p = start_pos
        while p < len(raw):
            block_len = raw[p]
            p += 1
            if block_len == 0:
                return p
            p += block_len
            if p > len(raw):
                return None
        return None

    while pos < len(raw):
        introducer = raw[pos]
        if introducer == 0x3B:  # Trailer
            out.append(0x3B)
            pos += 1
            saw_trailer = True
            break
        elif introducer == 0x21:  # Extension
            if pos + 2 > len(raw):
                return None
            label = raw[pos + 1]
            end_pos = _skip_sub_blocks(pos + 2)
            if end_pos is None:
                return None
            if label != 0xFE:  # Strip comment extension
                out.extend(raw[pos:end_pos])
            pos = end_pos
        elif introducer == 0x2C:  # Image descriptor
            if pos + 10 > len(raw):
                return None
            iw, ih = struct.unpack("<HH", raw[pos + 5:pos + 9])
            if not _validate_image_dimensions(iw, ih):
                return None
            lct_packed = raw[pos + 9]
            desc_end = pos + 10
            if lct_packed & 0x80:
                desc_end += 3 * (1 << ((lct_packed & 0x07) + 1))
            if desc_end + 1 > len(raw):
                return None
            end_pos = _skip_sub_blocks(desc_end + 1)
            if end_pos is None:
                return None
            out.extend(raw[pos:end_pos])
            pos = end_pos
            has_image = True
        else:
            return None

    if not (has_image and saw_trailer and pos == len(raw)):
        return None
    return bytes(out)


def _validate_and_strip_webp(raw):
    if len(raw) < 20 or raw[:4] != b"RIFF" or raw[8:12] != b"WEBP":
        return None
    riff_size = struct.unpack("<I", raw[4:8])[0]
    if 8 + riff_size != len(raw):
        return None
    pos = 12
    kept = bytearray()
    has_image = False
    while pos + 8 <= len(raw):
        fourcc = raw[pos:pos + 4]
        csize = struct.unpack("<I", raw[pos + 4:pos + 8])[0]
        padded = csize + (csize & 1)
        if pos + 8 + padded > len(raw):
            return None
        payload = raw[pos + 8:pos + 8 + csize]
        if fourcc == b"VP8X" and csize >= 10:
            w = 1 + struct.unpack("<I", payload[4:7] + b"\x00")[0]
            h = 1 + struct.unpack("<I", payload[7:10] + b"\x00")[0]
            if not _validate_image_dimensions(w, h):
                return None
            has_image = True
        elif fourcc == b"VP8 " and csize >= 10:
            if payload[3:6] == b"\x9d\x01\x2a":
                w = struct.unpack("<H", payload[6:8])[0] & 0x3FFF
                h = struct.unpack("<H", payload[8:10])[0] & 0x3FFF
                if not _validate_image_dimensions(w, h):
                    return None
            has_image = True
        elif fourcc == b"VP8L" and csize >= 5:
            if payload[0] != 0x2F:
                return None
            bits = struct.unpack("<I", payload[1:5])[0]
            w = (bits & 0x3FFF) + 1
            h = ((bits >> 14) & 0x3FFF) + 1
            if not _validate_image_dimensions(w, h):
                return None
            has_image = True

        if fourcc not in (b"EXIF", b"XMP "):
            kept.extend(raw[pos:pos + 8 + padded])
        pos += 8 + padded

    if not (has_image and pos == len(raw)):
        return None
    return b"RIFF" + struct.pack("<I", 4 + len(kept)) + b"WEBP" + bytes(kept)


def _validate_and_sanitize_image(raw_bytes, expected_ext=None):
    """Validate image magic bytes/structure/dimensions and strip metadata.

    Returns (detected_ext, sanitized_bytes) or (None, None).
    """
    if not raw_bytes or len(raw_bytes) > MAX_UPLOAD_IMAGE_BYTES:
        return None, None

    detected_fmt = None
    sanitized = None
    if raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        detected_fmt = "png"
        sanitized = _validate_and_strip_png(raw_bytes)
    elif raw_bytes.startswith(b"\xff\xd8"):
        detected_fmt = "jpg"
        sanitized = _validate_and_strip_jpeg(raw_bytes)
    elif raw_bytes[:6] in (b"GIF87a", b"GIF89a"):
        detected_fmt = "gif"
        sanitized = _validate_and_strip_gif(raw_bytes)
    elif raw_bytes[:4] == b"RIFF" and raw_bytes[8:12] == b"WEBP":
        detected_fmt = "webp"
        sanitized = _validate_and_strip_webp(raw_bytes)

    if not detected_fmt or sanitized is None:
        return None, None

    if expected_ext is not None:
        norm_expected = "jpg" if expected_ext.lower() in ("jpg", "jpeg") else expected_ext.lower()
        if norm_expected != detected_fmt:
            return None, None
        return expected_ext.lower(), sanitized
    return detected_fmt, sanitized


def _resolve_local_image_path(image_path, owner_user_id=None):
    """Resolve tên file upload thành đường dẫn an toàn trong upload dir."""
    from werkzeug.utils import safe_join
    if not image_path or not isinstance(image_path, str):
        return None
    p = image_path.strip()
    if not p or "\x00" in p or "/" in p or "\\" in p or ".." in p:
        return None
    if p.startswith(("http://", "https://")):
        return None
    if not _SAFE_UPLOAD_FILENAME_RE.fullmatch(p):
        return None

    uid = owner_user_id if owner_user_id is not None else _current_user_id()
    if uid is not None:
        is_admin = bool(
            has_request_context()
            and current_user is not None
            and getattr(current_user, "is_authenticated", False)
            and current_user.is_admin()
        )
        m_owned = _OWNED_UPLOAD_FILENAME_RE.fullmatch(p)
        if m_owned:
            if not is_admin and int(m_owned.group(1)) != int(uid):
                return None
        elif not is_admin:
            return None

    upload_dir = _get_upload_dir()
    candidate = safe_join(upload_dir, p)
    if not candidate:
        return None
    abs_dir = os.path.abspath(upload_dir)
    abs_candidate = os.path.abspath(candidate)
    if os.path.commonpath([abs_dir, abs_candidate]) != abs_dir:
        return None
    if os.path.isfile(abs_candidate):
        return abs_candidate
    return None


def download_image_url(url, owner_user_id=None):
    """Download ảnh từ URL hợp lệ (SSRF-safe, <=5MB, verify=True), trả về (path, error_message)."""
    ok, reason = validate_external_url(url, allow_http=True)
    if not ok:
        return None, reason or "URL ảnh không được phép"

    resp = None
    try:
        resp = safe_request(
            "GET",
            url,
            allow_http=True,
            max_redirects=5,
            timeout=(5, 20),
            stream=True,
            verify=True,
        )
        if resp.status_code != 200:
            return None, f"Tải ảnh thất bại ({resp.status_code})"

        cl_hdr = resp.headers.get("Content-Length") or resp.headers.get("content-length")
        if cl_hdr is not None:
            try:
                if int(cl_hdr) > MAX_UPLOAD_IMAGE_BYTES:
                    return None, "Ảnh vượt quá dung lượng tối đa 5MB"
            except (TypeError, ValueError):
                pass

        chunks = []
        total_bytes = 0
        for chunk in resp.iter_content(chunk_size=8192):
            if not chunk:
                continue
            total_bytes += len(chunk)
            if total_bytes > MAX_UPLOAD_IMAGE_BYTES:
                return None, "Ảnh vượt quá dung lượng tối đa 5MB"
            chunks.append(chunk)
        raw_bytes = b"".join(chunks)

        detected_ext, sanitized = _validate_and_sanitize_image(raw_bytes)
        if not detected_ext or sanitized is None:
            return None, "URL không trả về file ảnh hợp lệ"

        upload_dir = _get_upload_dir()
        _prune_old_uploads(upload_dir)
        uid = owner_user_id if owner_user_id is not None else (_current_user_id() or 0)
        filename = f"u{int(uid)}_{uuid.uuid4().hex}.{detected_ext}"
        path = os.path.join(upload_dir, filename)
        with open(path, "wb") as f:
            f.write(sanitized)
        return path, None
    except ValueError as exc:
        return None, str(exc) or "URL ảnh không hợp lệ"
    except Exception:
        return None, "Tải ảnh từ URL thất bại"
    finally:
        if resp is not None:
            try:
                resp.close()
            except Exception:
                pass


def _parse_random_pool(raw, mode):
    """Tách danh sách nội dung ngẫu nhiên theo chế độ.

    - "pipe": các option ngăn cách bằng dấu | (mỗi option có thể nhiều dòng).
    - "line" (mặc định): mỗi dòng là một option.
    """
    if mode == "pipe":
        return [p.strip() for p in (raw or "").split("|") if p.strip()]
    return [l.strip() for l in (raw or "").splitlines() if l.strip()]


def start_commenting_engine(tokens, post_ids, post_use_min, post_use_max, comment_fixed, image_path,
                            count_min, count_max, delay_min, delay_max, use_proxy=True, proxy_keys=None,
                            proxy_region=None,
                            token_concurrency=3, app_obj=None, run_id=None, random_first=False,
                            prevalidated_token_info=None, rejected_tokens=None, job_state=None,
                            auto_check_visibility=False, comment_random_pool=None,
                            proxy_strict=False, proxy_mode=None):
    job_state = job_state or JobState()
    proxy_strict = bool(proxy_strict)
    owner_user_id = job_state.owner_user_id

    image_prepare_error = None

    # Nếu image_path là URL, download về local (SSRF-safe, <= 5MB)
    if image_path and image_path.startswith(("http://", "https://")):
        local_img, download_error = download_image_url(image_path, owner_user_id=owner_user_id)
        if local_img:
            image_path = local_img
        else:
            image_prepare_error = download_error or "Không thể tải ảnh từ URL"
            image_path = None
    elif image_path:
        resolved = _resolve_local_image_path(image_path, owner_user_id=owner_user_id)
        if resolved:
            image_path = resolved
        else:
            image_prepare_error = "Không tìm thấy file ảnh hợp lệ"
            image_path = None

    tokens = dedupe_keep_order(tokens)
    if not tokens:
        job_state.running = False
        _finalize_persisted_run(app_obj, run_id, 'failed')
        return

    token_info = list(prevalidated_token_info or [])
    if prevalidated_token_info is None:
        for token in tokens:
            uid, name = get_token_uid(token)
            if uid:
                token_info.append({"token": token, "uid": uid, "name": name or ""})

    if not token_info:
        job_state.running = False
        _finalize_persisted_run(app_obj, run_id, 'failed')
        return

    normalized_post_ids = dedupe_keep_order(post_ids)
    if not normalized_post_ids:
        job_state.running = False
        _finalize_persisted_run(app_obj, run_id, 'failed')
        return

    comment_text = (comment_fixed or "").strip()
    comment_text_random_pool = list(comment_random_pool or [])

    post_use_limits = {pid: random.randint(post_use_min, post_use_max) for pid in normalized_post_ids}
    post_success_counts = {pid: 0 for pid in normalized_post_ids}
    post_inflight_counts = {pid: 0 for pid in normalized_post_ids}
    post_failed_accounts = {pid: set() for pid in normalized_post_ids}
    post_skipped = set()
    token_upload_error_counts = {}
    token_proxy_error_counts = {}
    next_post_index = 0
    token_concurrency = positive_int(token_concurrency, 3)

    if use_proxy:
        if proxy_keys is None:
            proxy_cfg = load_config(user_id=owner_user_id)
            proxy_keys = get_kiot_keys(proxy_cfg)
            proxy_region = proxy_region or get_kiot_region(proxy_cfg)
        else:
            proxy_keys = list(proxy_keys)
        proxy_region = proxy_region or _DEFAULT_KIOT_REGION
    else:
        proxy_keys = []
    token_workers = min(token_concurrency, len(token_info))
    if use_proxy and proxy_keys:
        raw_proxy_list = dedupe_keep_order(proxy_keys)
        resolved_static_mode = (
            str(proxy_mode or "").strip().lower() == "static"
            or (bool(raw_proxy_list) and all(parse_static_proxy_line(k) is not None for k in raw_proxy_list))
        )
        if resolved_static_mode:
            active_proxy_keys, _ = dedupe_static_proxy_lines(raw_proxy_list)
        else:
            active_proxy_keys = raw_proxy_list
    else:
        resolved_static_mode = False
        active_proxy_keys = []
    exclusive_static_mode = bool(
        resolved_static_mode and active_proxy_keys and len(active_proxy_keys) >= len(token_info)
    )
    proxy_key_locks = {}
    proxy_key_results = {}
    proxy_key_versions = {}
    proxy_key_states = {}
    proxy_key_locks_lock = threading.Lock()
    proxy_slot_lock = threading.Lock()
    proxy_order_index = {key: idx for idx, key in enumerate(active_proxy_keys)}
    proxy_active_counts = {key: 0 for key in active_proxy_keys}
    proxy_assigned_counts = {key: 0 for key in active_proxy_keys}
    proxy_failed_counts = {key: 0 for key in active_proxy_keys}
    rotate_proxy_between_tokens = use_proxy and not resolved_static_mode and len(active_proxy_keys) > token_workers
    proxy_key_completed_counts = {}

    def release_active_proxy(info):
        active_key = info.get("_active_proxy_key")
        if not active_key:
            return
        with proxy_slot_lock:
            if info.get("_active_proxy_key") == active_key:
                proxy_active_counts[active_key] = max(0, proxy_active_counts.get(active_key, 0) - 1)
                info["_active_proxy_key"] = None

    def acquire_proxy_key_for_token(info, failed_keys=None, exclude_key=None):
        """Chọn proxy tối ưu theo tải thực tế:
        - Static đủ >= số token (1:1): chỉ cấp proxy chưa từng gán cho token nào (không đụng/đè proxy token khác).
        - Static chia sẻ (< số token) hoặc KiotProxy: chọn proxy ít lỗi, ít luồng đang chạy đồng thời nhất, rồi ít tổng lượt gán nhất.
        """
        if not active_proxy_keys:
            return None
        blocked = set(failed_keys or ())
        if exclude_key:
            blocked.add(exclude_key)
        with proxy_slot_lock:
            old_active = info.get("_active_proxy_key")
            if old_active:
                proxy_active_counts[old_active] = max(0, proxy_active_counts.get(old_active, 0) - 1)
                info["_active_proxy_key"] = None

            reserved_key = info.get("_reserved_proxy_key")
            if exclusive_static_mode and reserved_key and reserved_key not in blocked:
                info["_reserved_proxy_key"] = None
                proxy_active_counts[reserved_key] = proxy_active_counts.get(reserved_key, 0) + 1
                info["_active_proxy_key"] = reserved_key
                return reserved_key

            candidates = [k for k in active_proxy_keys if k not in blocked]
            if exclusive_static_mode:
                candidates = [k for k in candidates if proxy_assigned_counts.get(k, 0) == 0]
            if not candidates:
                return None

            base_quota = 0
            extra_slots = 0
            proxies_over_base = 0
            if resolved_static_mode and not exclusive_static_mode and active_proxy_keys:
                base_quota = len(token_info) // len(active_proxy_keys)
                extra_slots = len(token_info) % len(active_proxy_keys)
                proxies_over_base = sum(
                    1 for key in active_proxy_keys if proxy_assigned_counts.get(key, 0) > base_quota
                )

            def _is_at_shared_quota(key):
                if not resolved_static_mode or exclusive_static_mode or not active_proxy_keys:
                    return 0
                assigned = proxy_assigned_counts.get(key, 0)
                if assigned >= base_quota + 1:
                    return 1
                if assigned >= base_quota and proxies_over_base >= extra_slots:
                    return 1
                return 0

            chosen = min(
                candidates,
                key=lambda k: (
                    proxy_failed_counts.get(k, 0),
                    _is_at_shared_quota(k),
                    proxy_active_counts.get(k, 0),
                    proxy_assigned_counts.get(k, 0),
                    proxy_order_index.get(k, 0),
                ),
            )
            proxy_active_counts[chosen] = proxy_active_counts.get(chosen, 0) + 1
            proxy_assigned_counts[chosen] = proxy_assigned_counts.get(chosen, 0) + 1
            info["_active_proxy_key"] = chosen
            return chosen

    def record_proxy_failure(proxy_key):
        if not proxy_key:
            return
        with proxy_slot_lock:
            proxy_failed_counts[proxy_key] = proxy_failed_counts.get(proxy_key, 0) + 1

    def get_proxy_key_completed_count(proxy_key):
        if not proxy_key:
            return 0
        with proxy_slot_lock:
            return proxy_key_completed_counts.get(proxy_key, 0)

    def mark_proxy_key_completed(proxy_key):
        if not rotate_proxy_between_tokens or not proxy_key:
            return
        with proxy_slot_lock:
            proxy_key_completed_counts[proxy_key] = proxy_key_completed_counts.get(proxy_key, 0) + 1

    def get_proxy_key_lock(proxy_key):
        with proxy_key_locks_lock:
            lock = proxy_key_locks.get(proxy_key)
            if lock is None:
                lock = threading.Lock()
                proxy_key_locks[proxy_key] = lock
            return lock

    def get_proxy_key_state(proxy_key):
        with proxy_key_locks_lock:
            state = proxy_key_states.get(proxy_key)
            if state is None:
                condition = threading.Condition(threading.Lock())
                state = {"condition": condition, "inflight": 0, "rotating": False}
                proxy_key_states[proxy_key] = state
            return state

    def begin_proxy_request(proxy_key):
        if not proxy_key:
            return None
        state = get_proxy_key_state(proxy_key)
        condition = state["condition"]
        with condition:
            while state["rotating"] and not job_state.stop_requested():
                condition.wait(0.5)
            state["inflight"] += 1
        return state

    def end_proxy_request(proxy_key):
        if not proxy_key:
            return
        state = get_proxy_key_state(proxy_key)
        condition = state["condition"]
        with condition:
            state["inflight"] = max(0, state["inflight"] - 1)
            if state["inflight"] == 0:
                condition.notify_all()

    def rotate_proxy_for_key(proxy_key, wait_until_ready=False):
        if not proxy_key:
            return {"proxy_url": None, "ip": "", "error": "Không có proxy key"}
        state = get_proxy_key_state(proxy_key)
        condition = state["condition"]
        with condition:
            if state["rotating"]:
                while state["rotating"] and not job_state.stop_requested():
                    condition.wait(0.5)
                return get_proxy_result_for_token(proxy_key, force_new=False)
            state["rotating"] = True
            while state["inflight"] > 0 and not job_state.stop_requested():
                condition.wait(0.5)
        try:
            result = get_proxy_result_for_token(proxy_key, force_new=True, wait_until_ready=wait_until_ready)
            if result.get("proxy_url"):
                result = get_proxy_result_for_token(proxy_key, force_new=False)
            return result
        finally:
            with condition:
                state["rotating"] = False
                condition.notify_all()

    def is_static_proxy_key(value):
        return parse_static_proxy_line(value) is not None

    def get_proxy_result_for_token(proxy_key, force_new=False, wait_until_ready=False):
        if not proxy_key:
            return {"proxy_url": None, "ip": "", "error": "Không có proxy key"}
        if is_static_proxy_key(proxy_key):
            return static_proxy_result(proxy_key)
        with get_proxy_key_lock(proxy_key):
            if not force_new and proxy_key in proxy_key_results:
                return dict(proxy_key_results[proxy_key])
            try:
                result = change_proxy_ip(proxy_key, region=proxy_region, wait_until_ready=wait_until_ready) if force_new else kiot_current_proxy_result(proxy_key, region=proxy_region, create_if_missing=True)
                if result.get("proxy_url"):
                    proxy_key_results[proxy_key] = dict(result)
                    if force_new:
                        proxy_key_versions[proxy_key] = proxy_key_versions.get(proxy_key, 0) + 1
                    else:
                        proxy_key_versions.setdefault(proxy_key, 0)
                return result
            except Exception as exc:
                return {"proxy_url": None, "ip": "", "error": str(exc) or "Lỗi lấy proxy"}

    def get_cached_proxy_result(proxy_key):
        if not proxy_key:
            return None
        with get_proxy_key_lock(proxy_key):
            result = proxy_key_results.get(proxy_key)
            if not result:
                return None
            data = dict(result)
            data["version"] = proxy_key_versions.get(proxy_key, 0)
            return data

    def apply_proxy_to_token(info, proxy_key, proxy_result):
        proxy_url = proxy_result.get("proxy_url") if proxy_result else None
        if not proxy_url:
            return False
        info["proxy_key"] = proxy_key
        info["proxy_url"] = proxy_url
        cached_proxy = get_cached_proxy_result(proxy_key)
        info["proxy_version"] = cached_proxy.get("version", 0) if cached_proxy else 0
        return True

    def try_next_proxy_for_token(info):
        failed_keys = info.setdefault("failed_proxy_keys", set())
        current_key = info.get("proxy_key")
        if current_key:
            failed_keys.add(current_key)
            record_proxy_failure(current_key)
        release_active_proxy(info)
        last_result = None
        while True:
            next_key = acquire_proxy_key_for_token(
                info,
                failed_keys=failed_keys,
                exclude_key=current_key,
            )
            if not next_key:
                return last_result or {
                    "proxy_url": None,
                    "ip": "",
                    "error": (
                        "Hết proxy dự phòng (không dùng chung proxy token khác)"
                        if exclusive_static_mode
                        else "Đã thử hết danh sách proxy"
                    ),
                }
            result = get_proxy_result_for_token(next_key)
            last_result = result
            if apply_proxy_to_token(info, next_key, result):
                return result
            failed_keys.add(next_key)
            record_proxy_failure(next_key)
            release_active_proxy(info)
            current_key = next_key

    def sync_proxy_after_key_change(info):
        proxy_key = info.get("proxy_key")
        if not proxy_key or info.get("no_proxy_fallback"):
            return None
        cached = get_cached_proxy_result(proxy_key)
        current_version = cached.get("version", 0) if cached else 0
        if current_version <= info.get("proxy_version", 0):
            return cached
        result = get_proxy_result_for_token(proxy_key, force_new=False)
        if result.get("proxy_url"):
            info["proxy_url"] = result.get("proxy_url")
            info["proxy_version"] = current_version
        return result

    for idx, info in enumerate(token_info):
        info["proxy_key"] = None
        info["proxy_url"] = None
        info["proxy_version"] = 0
        info["no_proxy_fallback"] = False
        info["_active_proxy_key"] = None
        if exclusive_static_mode:
            reserved_key = active_proxy_keys[idx]
            info["_reserved_proxy_key"] = reserved_key
            proxy_assigned_counts[reserved_key] = 1
        else:
            info["_reserved_proxy_key"] = None
    post_lock = threading.Lock()

    link_file = os.path.join(BASE_DIR, "link.txt")
    results_lock = job_state._lock
    token_stats = {}
    token_post_id_sets = {info["uid"]: set() for info in token_info}
    for info in token_info:
        token_stats[info["uid"]] = {"count": 0, "target": 0, "ip": "", "status": "Chờ", "countdown": 0, "post_id_count": 0}
    display_tokens = list(token_info)
    for rejected in rejected_tokens or []:
        uid = str(rejected.get("uid") or "").strip()
        if not uid:
            continue
        display_tokens.append({"uid": uid, "name": ""})
        token_stats[uid] = {
            "count": 0,
            "target": 0,
            "ip": "",
            "status": rejected.get("status") or "Không được phép chạy",
            "countdown": 0,
            "post_id_count": 0,
        }

    def build_comment_text(fixed_text, random_pool):
        fixed = (fixed_text or "").strip()
        pool = [line.strip() for line in (random_pool or []) if line and line.strip()]
        if not fixed:
            return ""
        if not pool:
            return fixed
        selected_random = random.choice(pool)
        return (
            f"{selected_random} {fixed}".strip()
            if random_first
            else f"{fixed} {selected_random}".strip()
        )

    def claim_next_post(uid):
        nonlocal next_post_index
        preferred_post = None
        fallback_post = None
        total_posts = len(normalized_post_ids)
        if total_posts <= 0:
            return None

        for offset in range(total_posts):
            index = (next_post_index + offset) % total_posts
            pid = normalized_post_ids[index]
            if pid in post_skipped:
                continue
            if post_success_counts.get(pid, 0) + post_inflight_counts.get(pid, 0) >= post_use_limits.get(pid, 0):
                continue
            if fallback_post is None:
                fallback_post = (pid, index)
            if pid not in token_post_id_sets.get(uid, set()):
                preferred_post = (pid, index)
                break

        selected = preferred_post or fallback_post
        if selected is None:
            return None
        pid, index = selected
        post_inflight_counts[pid] = post_inflight_counts.get(pid, 0) + 1
        next_post_index = (index + 1) % total_posts
        return pid

    def mark_post_completed_if_needed(post_id):
        if post_id in job_state.completed_post_ids:
            return
        if post_success_counts.get(post_id, 0) >= post_use_limits.get(post_id, 0):
            job_state.completed_post_ids.append(post_id)

    def release_claimed_post(post_id):
        post_inflight_counts[post_id] = max(0, post_inflight_counts.get(post_id, 0) - 1)

    def is_upload_image_error(error_message):
        normalized = str(error_message or '').lower()
        return 'upload ảnh' in normalized or 'photo id' in normalized or 'không tìm thấy file ảnh' in normalized

    def run_comment_once(info):
        uid = info["uid"]
        with post_lock:
            current_post_id = claim_next_post(uid)
        if not current_post_id:
            return None, None, None, None, None, None, None, None, None
        text = build_comment_text(comment_text, comment_text_random_pool)
        if image_prepare_error:
            return False, text, None, None, None, current_post_id, image_prepare_error, None, None
        proxy_key = info.get("proxy_key") if use_proxy else None
        begin_proxy_request(proxy_key)
        try:
            if proxy_key:
                proxy_result = sync_proxy_after_key_change(info)
                if proxy_result and proxy_result.get("proxy_url"):
                    token_stats[uid]["ip"] = proxy_result.get("ip") or get_current_proxy_ip(proxy_key, info.get("proxy_url"))
                    with results_lock:
                        job_state.token_stats = dict(token_stats)
            fb = FacebookAPI(
                access_token=info["token"],
                proxy_url=info.get("proxy_url"),
                user_id=info.get("uid"),
            )
            ok, comment_id = fb.comment_on_post(current_post_id, text, image_path)
            return ok, text, comment_id, fb.last_error_code, fb.last_error_subcode, current_post_id, fb.last_error_message, fb.last_error_kind, fb.last_error_api_code
        finally:
            end_proxy_request(proxy_key)

    with results_lock:
        job_state.tokens = display_tokens
        job_state.rejected_tokens = list(rejected_tokens or [])
        job_state.token_stats = dict(token_stats)

    def process_token(info):
        if job_state.stop_requested():
            return

        uid = info["uid"]
        target = random.randint(count_min, count_max)
        token_stats[uid]["target"] = target
        token_stats[uid]["status"] = "Đang đổi IP..." if use_proxy else "Đang chạy"

        with results_lock:
            job_state.token_stats = dict(token_stats)

        try:
            if use_proxy:
                proxy_key = acquire_proxy_key_for_token(info)
                info["proxy_key"] = proxy_key
                if proxy_key:
                    if (
                        rotate_proxy_between_tokens
                        and not is_static_proxy_key(proxy_key)
                        and get_proxy_key_completed_count(proxy_key) > 0
                    ):
                        token_stats[uid]["status"] = "Đang đổi IP trước token mới..."
                        with results_lock:
                            job_state.token_stats = dict(token_stats)
                        proxy_result = rotate_proxy_for_key(proxy_key, wait_until_ready=True)
                    else:
                        proxy_result = get_proxy_result_for_token(proxy_key)
                    if not apply_proxy_to_token(info, proxy_key, proxy_result):
                        proxy_result = try_next_proxy_for_token(info)
                    proxy_url = info.get("proxy_url")
                    if not proxy_url:
                        error_status = f"Lỗi proxy: {proxy_result.get('error') or 'Không lấy được proxy hiện tại'}"
                        token_stats[uid]["ip"] = "Lỗi proxy"
                        token_stats[uid]["status"] = error_status[:180]
                        with results_lock:
                            job_state.token_stats = dict(token_stats)
                            job_state.comment_links.insert(0, {
                                "uid": uid,
                                "url": "",
                                "text": "(proxy)",
                                "status": error_status[:180],
                                "ts": time.strftime("%H:%M:%S"),
                            })
                        _append_persisted_item(app_obj, run_id, uid, '', '(proxy)', error_status[:180], info["token"])
                        return
                    current_ip = proxy_result.get("ip") or get_current_proxy_ip(info.get("proxy_key"), proxy_url)
                else:
                    current_ip = "Không có proxy"
                token_stats[uid]["ip"] = current_ip
            else:
                token_stats[uid]["ip"] = "Không dùng"
            token_stats[uid]["status"] = f"Đang chạy (0/{target})"
            with results_lock:
                job_state.token_stats = dict(token_stats)

            done_count = 0
            consecutive_error_count = 0
            consecutive_proxy_error_count = 0
            stop_reason = None
            stop_due_to_block = False

            while done_count < target and not stop_due_to_block:
                if job_state.stop_requested():
                    stop_reason = "Người dùng dừng"
                    break

                ok, text, comment_id, error_code, error_subcode, current_post_id, error_message, error_kind, error_api_code = run_comment_once(info)
                if current_post_id is None:
                    stop_reason = "Hết post ID"
                    break

                claim_released = False
                if error_kind == "proxy":
                    with post_lock:
                        release_claimed_post(current_post_id)
                    claim_released = True
                    if use_proxy and info.get("proxy_key") and not info.get("no_proxy_fallback"):
                        failed_set = info.setdefault("failed_proxy_keys", set())
                        failed_set.add(info.get("proxy_key"))
                        if not is_static_proxy_key(info.get("proxy_key")):
                            token_proxy_error_counts[uid] = token_proxy_error_counts.get(uid, 0) + 1
                            if token_proxy_error_counts[uid] <= 1:
                                token_stats[uid]["status"] = "Lỗi proxy, đang đổi IP..."
                                with results_lock:
                                    job_state.token_stats = dict(token_stats)
                                consecutive_proxy_error_count += 1
                                if consecutive_proxy_error_count > 3:
                                    stop_due_to_block = True
                                    stop_reason = "Dừng do lỗi proxy liên tiếp"
                                    error_message = f"{stop_reason}: {error_message or 'Lỗi proxy'}"
                                    break
                                proxy_result = rotate_proxy_for_key(
                                    info.get("proxy_key"),
                                    wait_until_ready=True,
                                )
                                if proxy_result.get("proxy_url"):
                                    info["proxy_url"] = proxy_result.get("proxy_url")
                                    cached_proxy = get_cached_proxy_result(info.get("proxy_key"))
                                    info["proxy_version"] = cached_proxy.get("version", 0) if cached_proxy else info.get("proxy_version", 0)
                                    token_stats[uid]["ip"] = proxy_result.get("ip") or get_current_proxy_ip(info.get("proxy_key"), info.get("proxy_url"))
                                    token_stats[uid]["status"] = f"Đang chạy ({done_count}/{target})"
                                    with results_lock:
                                        job_state.token_stats = dict(token_stats)
                                    continue
                        token_stats[uid]["status"] = "Lỗi proxy, thử proxy tiếp theo..."
                        with results_lock:
                            job_state.token_stats = dict(token_stats)
                        consecutive_proxy_error_count += 1
                        if consecutive_proxy_error_count > 3:
                            stop_due_to_block = True
                            stop_reason = "Dừng do lỗi proxy liên tiếp"
                            error_message = f"{stop_reason}: {error_message or 'Lỗi proxy'}"
                            break
                        next_result = try_next_proxy_for_token(info)
                        if next_result.get("proxy_url"):
                            token_proxy_error_counts[uid] = 0
                            token_stats[uid]["ip"] = next_result.get("ip") or get_current_proxy_ip(info.get("proxy_key"), info.get("proxy_url"))
                            token_stats[uid]["status"] = f"Đang chạy ({done_count}/{target})"
                            with results_lock:
                                job_state.token_stats = dict(token_stats)
                            continue
                        if len(active_proxy_keys) <= 1 and not proxy_strict:
                            info["no_proxy_fallback"] = True
                            info["proxy_url"] = None
                            token_stats[uid]["ip"] = "Không dùng proxy"
                            token_stats[uid]["status"] = f"Proxy lỗi, chạy no proxy ({done_count}/{target})"
                            with results_lock:
                                job_state.token_stats = dict(token_stats)
                            continue
                        stop_due_to_block = True
                        stop_reason = (
                            "Hết proxy dự phòng (không dùng chung proxy token khác)"
                            if exclusive_static_mode
                            else "Dừng do đã thử hết proxy"
                        )
                        error_message = f"{stop_reason}: {next_result.get('error') or error_message or 'Lỗi proxy'}"
                    else:
                        error_message = error_message or "Lỗi proxy"

                with results_lock:
                    token_post_id_sets.setdefault(uid, set()).add(current_post_id)
                    token_stats[uid]["post_id_count"] = len(token_post_id_sets[uid])
                    job_state.token_stats = dict(token_stats)

                if ok:
                    consecutive_error_count = 0
                    consecutive_proxy_error_count = 0
                    url = build_comment_url(current_post_id, comment_id)
                    with open(link_file, "a", encoding="utf-8") as f:
                        f.write(f"{url}\n")
                    persisted_status = 'Thành công'
                    with results_lock:
                        token_stats[uid]["count"] += 1
                        done_count += 1
                        token_stats[uid]["countdown"] = 0
                        token_stats[uid]["status"] = f"Đang chạy ({done_count}/{target})"
                        with post_lock:
                            release_claimed_post(current_post_id)
                            post_success_counts[current_post_id] = post_success_counts.get(current_post_id, 0) + 1
                            mark_post_completed_if_needed(current_post_id)
                        job_state.token_stats = dict(token_stats)
                        job_state.comment_links.insert(0, {
                            "uid": uid,
                            "url": url,
                            "text": text[:80],
                            "status": "Đang check" if auto_check_visibility else "Thành công",
                            "ts": time.strftime("%H:%M:%S"),
                        })
                        if len(job_state.comment_links) > 5000:
                            job_state.comment_links = job_state.comment_links[:5000]
                    if auto_check_visibility:
                        persisted_status = _check_comment_visibility_status(url)
                        _update_comment_link_status(job_state, url, persisted_status)
                    _append_persisted_item(app_obj, run_id, uid, url, text[:80] if text else '', persisted_status, info["token"])
                    if done_count >= target:
                        break
                else:
                    consecutive_error_count += 1
                    error_status = f"Lỗi {error_code}" if error_code else "Lỗi"
                    if error_code == 190:
                        stop_due_to_block = True
                        stop_reason = "Token die (code 190)"
                        error_status = stop_reason
                    elif error_code == 368 or error_api_code == 368:
                        stop_due_to_block = True
                        stop_reason = "Bị chặn"
                        error_status = stop_reason
                    elif error_message:
                        error_status = error_message[:180]
                    if error_kind == "invalid_query":
                        stop_due_to_block = True
                        stop_reason = "Dừng do truy vấn Facebook không hợp lệ"
                    if (not stop_due_to_block
                            and error_code == 200
                            and 'không truy cập được bài viết' in str(error_status or '').lower()
                            and len(token_post_id_sets.get(uid, set())) >= len(normalized_post_ids)):
                        stop_due_to_block = True
                        stop_reason = "Không truy cập được bài viết"
                    if (not stop_due_to_block and consecutive_error_count >= 3
                            and not (image_path and is_upload_image_error(error_message))):
                        stop_due_to_block = True
                        stop_reason = "Dừng sau 3 lỗi bình luận liên tiếp"
                    error_details = []
                    for label, value in (("code", error_code), ("api_code", error_api_code), ("subcode", error_subcode)):
                        if value is not None:
                            error_details.append(f"{label} {value}")
                    if error_details:
                        error_status = f"{error_status} ({', '.join(error_details)})"

                    with post_lock:
                        if not claim_released:
                            release_claimed_post(current_post_id)
                        if image_path and is_upload_image_error(error_message):
                            token_upload_error_counts[uid] = token_upload_error_counts.get(uid, 0) + 1
                            if token_upload_error_counts[uid] > 3:
                                stop_due_to_block = True
                                stop_reason = "Dừng acc do lỗi upload ảnh quá 3 lần"
                                error_status = stop_reason
                            failed_accounts = post_failed_accounts.setdefault(current_post_id, set())
                            failed_accounts.add(uid)
                            if len(failed_accounts) > 2:
                                post_skipped.add(current_post_id)
                                error_status = f"Bỏ post sau {len(failed_accounts)} acc lỗi upload ảnh"

                    with results_lock:
                        job_state.comment_links.insert(0, {
                            "uid": uid,
                            "url": "",
                            "text": text[:80] if text else "(lỗi)",
                            "status": error_status,
                            "ts": time.strftime("%H:%M:%S"),
                        })
                        if len(job_state.comment_links) > 5000:
                            job_state.comment_links = job_state.comment_links[:5000]
                    _append_persisted_item(app_obj, run_id, uid, '', text[:80] if text else '(lỗi)', error_status, info["token"])

                if stop_due_to_block:
                    break
                delay_seconds = random.uniform(delay_min, delay_max)
                countdown_end = time.time() + delay_seconds
                while True:
                    if job_state.stop_requested():
                        stop_reason = "Người dùng dừng"
                        break
                    remaining_delay = max(0, int(countdown_end - time.time() + 0.999))
                    with results_lock:
                        token_stats[uid]["countdown"] = remaining_delay
                        if remaining_delay > 0:
                            token_stats[uid]["status"] = f"{remaining_delay}s"
                        else:
                            token_stats[uid]["status"] = "Đang chạy"
                        job_state.token_stats = dict(token_stats)
                    if remaining_delay <= 0:
                        break
                    time.sleep(min(1, max(0.1, countdown_end - time.time())))
                if stop_reason:
                    break

            token_stats[uid]["countdown"] = 0
            token_stats[uid]["status"] = f"Xong - {stop_reason}" if stop_reason else "Xong"
            with results_lock:
                job_state.token_stats = dict(token_stats)
        finally:
            release_active_proxy(info)
            mark_proxy_key_completed(info.get("proxy_key"))

    with ThreadPoolExecutor(max_workers=token_workers) as token_executor:
        futures = [token_executor.submit(process_token, info) for info in token_info]
        for future in as_completed(futures):
            future.result()

    total_created = sum(v["count"] for v in token_stats.values())
    final_status = 'completed'
    if job_state.stop_requested():
        final_status = 'stopped'
    elif any(
        'Token die' in str(v.get('status') or '')
        or 'FB chặn' in str(v.get('status') or '')
        or 'Bị chặn' in str(v.get('status') or '')
        or 'Lỗi proxy' in str(v.get('status') or '')
        or 'Dừng do đã thử hết proxy' in str(v.get('status') or '')
        or 'Hết proxy dự phòng' in str(v.get('status') or '')
        or 'Dừng do truy vấn Facebook' in str(v.get('status') or '')
        or 'Dừng sau 3 lỗi bình luận' in str(v.get('status') or '')
        or 'Dừng acc do lỗi upload ảnh' in str(v.get('status') or '')
        or 'lỗi proxy' in str(v.get('status') or '').lower()
        for v in token_stats.values()
    ) or (total_created == 0 and any(
        'Không truy cập được bài viết' in str(v.get('status') or '')
        for v in token_stats.values()
    )):
        final_status = 'failed'

    with results_lock:
        job_state.grand_total = sum(v["count"] for v in token_stats.values())
        job_state.running = False

    _finalize_persisted_run(app_obj, run_id, final_status)
    return token_stats


# =============================================================================
# Flask routes
# =============================================================================

@app.route("/")
def index():
    cfg = load_config()
    return render_template("appcmt.html", cfg=cfg)


def save_comment_config_from_payload(data):
    raw_tokens = data.get("tokens", "")
    tokens = dedupe_keep_order(raw_tokens.splitlines())
    post_ids = dedupe_keep_order((data.get("post_ids", "") or "").splitlines())
    fixed = data.get("fixed", "").strip()
    raw_random = data.get("random", "")
    random_mode = "pipe" if data.get("random_mode") == "pipe" else "line"
    random_lines = _parse_random_pool(raw_random, random_mode)
    random_first = bool(data.get("random_first", False))
    use_proxy = bool(data.get("use_proxy", True))
    # "Dùng proxy" bao gồm luôn chế độ không chạy trực tiếp (strict).
    proxy_strict = use_proxy
    auto_check_visibility = bool(data.get("auto_check_visibility", False))
    proxy_mode = "static" if str(data.get("proxy_mode") or "").strip().lower() == "static" else "kiot"
    proxy_keys = dedupe_keep_order((data.get("proxy_keys", "") or "").splitlines())
    image_path = data.get("image_path", "").strip() if data.get("use_image") else ""
    use_image = bool(data.get("use_image"))
    is_admin = bool(
        has_request_context()
        and getattr(current_user, 'is_authenticated', False)
        and current_user.is_admin()
    )
    token_concurrency_default = _current_user_comment_token_concurrency_limit()
    token_concurrency = positive_int(
        data.get("token_concurrency", token_concurrency_default),
        token_concurrency_default,
    )
    token_concurrency = min(token_concurrency_default, token_concurrency)

    count_min_text = str(data.get("count_min", "10")).strip()
    count_max_text = str(data.get("count_max", "12")).strip()
    delay_min_text = str(data.get("delay_min", "15")).strip()
    delay_max_text = str(data.get("delay_max", "20")).strip()
    post_use_limit_text = data.get("post_use_limit", "2")
    count_min, count_max = parse_min_max(f"{count_min_text}-{count_max_text}", 10, 12)
    delay_min, delay_max = parse_min_max(f"{delay_min_text}-{delay_max_text}", 15, 20)
    delay_min = max(15, delay_min)
    delay_max = max(15, delay_max)
    if delay_max < delay_min:
        delay_max = delay_min
    post_use_min, post_use_max = parse_min_max(post_use_limit_text, 1, 2)

    save_config({
        "post_use_limit": f"{post_use_min}-{post_use_max}",
        "token_concurrency": token_concurrency,
        "use_proxy": use_proxy,
        "proxy_strict": proxy_strict,
        "auto_check_visibility": auto_check_visibility,
        "proxy_mode": proxy_mode,
        "kiotproxy_keys": "\n".join(proxy_keys),
        "kiotproxy_key": proxy_keys[0] if proxy_keys else "",
        "kiotproxy_region": _DEFAULT_KIOT_REGION,
        "comment_fixed": fixed,
        "comment_random": raw_random,
        "random_mode": random_mode,
        "random_first": random_first,
        "image_path": image_path,
        "use_image": use_image,
        "count_per_token": f"{count_min}-{count_max}",
        "delay_between_cmt": f"{delay_min}-{delay_max}",
    })

    return {
        "tokens": tokens,
        "post_ids": post_ids,
        "fixed": fixed,
        "random_lines": random_lines,
        "random_mode": random_mode,
        "random_first": random_first,
        "use_proxy": use_proxy,
        "proxy_strict": proxy_strict,
        "auto_check_visibility": auto_check_visibility,
        "proxy_mode": proxy_mode,
        "proxy_keys": proxy_keys,
        "image_path": image_path,
        "use_image": use_image,
        "count_min": count_min,
        "count_max": count_max,
        "delay_min": delay_min,
        "delay_max": delay_max,
        "post_use_min": post_use_min,
        "post_use_max": post_use_max,
        "token_concurrency": token_concurrency,
    }


def _parse_json_dict_request():
    if not request.data and not request.is_json:
        return {}, None
    parsed = request.get_json(silent=True)
    if not isinstance(parsed, dict):
        return None, (jsonify({"ok": False, "msg": "Dữ liệu JSON phải là một object hợp lệ."}), 400)
    return parsed, None


@app.route("/save_config", methods=["POST"])
def save_config_route():
    if _current_user_id() is None:
        return jsonify({"ok": False, "msg": "Authentication required"}), 401
    data, err_resp = _parse_json_dict_request()
    if err_resp is not None:
        return err_resp
    if data.get("use_proxy") is True:
        raw_keys = data.get("proxy_keys", "") or ""
        if not isinstance(raw_keys, str) or not any(line.strip() for line in raw_keys.splitlines()):
            is_static = str(data.get("proxy_mode") or "").strip().lower() == "static"
            msg = ("Đã bật Dùng proxy: hãy nhập proxy ip:port:user:password." if is_static
                   else "Đã bật Dùng proxy: hãy nhập key KiotProxy.")
            return jsonify({"ok": False, "msg": msg}), 400
    save_comment_config_from_payload(data)
    return jsonify({"ok": True, "msg": "Đã lưu cấu hình. Token và post ID không được lưu."})


@app.route("/check_tokens", methods=["POST"])
def check_tokens():
    if _current_user_id() is None:
        return jsonify({"ok": False, "msg": "Authentication required"}), 401
    data, err_resp = _parse_json_dict_request()
    if err_resp is not None:
        return err_resp

    raw_tokens = data.get("tokens", "")
    if raw_tokens is None:
        raw_tokens = ""
    if not isinstance(raw_tokens, str):
        return jsonify({"ok": False, "msg": "Danh sách token không hợp lệ."}), 400
    if len(raw_tokens) > 200_000 or len(raw_tokens.splitlines()) > MAX_TOKENS_PER_REQUEST * 4:
        return jsonify({"ok": False, "msg": f"Tối đa {MAX_TOKENS_PER_REQUEST} token mỗi lần kiểm tra."}), 400

    tokens = dedupe_keep_order(raw_tokens.splitlines())
    if not tokens:
        return jsonify({"ok": False, "msg": "Chưa nhập ACCESS_TOKEN."})
    if len(tokens) > MAX_TOKENS_PER_REQUEST:
        return jsonify({"ok": False, "msg": f"Tối đa {MAX_TOKENS_PER_REQUEST} token mỗi lần kiểm tra."}), 400

    try:
        token_info, rejected_tokens = validate_comment_tokens(
            tokens,
            require_sold_uid=comment_console_requires_sold_uid(),
        )
    except Exception as exc:
        _log_persist_error(exc)
        return jsonify({"ok": False, "msg": "Không thể kiểm tra UID token với kho tài khoản."}), 500

    response = {
        "ok": True,
        "tokens": token_info,
        "rejected_tokens": rejected_tokens,
        "valid_count": len(token_info),
        "rejected_count": len(rejected_tokens),
        "total_count": len(tokens),
    }
    if rejected_tokens:
        rejected_summary = summarize_rejected_comment_tokens(rejected_tokens)
        response["msg"] = (
            f"Đã loại bỏ {rejected_summary}. Xem bảng Token lỗi để biết chi tiết."
            if rejected_summary
            else f"Đã loại bỏ {len(rejected_tokens)} token. Xem bảng Token lỗi để biết chi tiết."
        )
    return jsonify(response)


@app.route("/start", methods=["POST"])
def start():
    user_id = _current_user_id()
    if user_id is None:
        return jsonify({"ok": False, "msg": "Authentication required"}), 401
    data, err_resp = _parse_json_dict_request()
    if err_resp is not None:
        return err_resp

    raw_tokens = data.get("tokens", "")
    raw_post_ids = data.get("post_ids", "")
    raw_fixed = data.get("fixed", "")
    raw_proxy_keys = data.get("proxy_keys", "")
    raw_image_path = data.get("image_path", "")
    for field_val in (raw_tokens, raw_post_ids, raw_fixed, raw_proxy_keys, raw_image_path):
        if field_val is not None and not isinstance(field_val, str):
            return jsonify({"ok": False, "msg": "Trường dữ liệu đầu vào không hợp lệ."}), 400

    raw_tokens = raw_tokens or ""
    raw_post_ids = raw_post_ids or ""
    raw_proxy_keys = raw_proxy_keys or ""
    fixed = (raw_fixed or "").strip()

    if len(raw_tokens) > 200_000 or len(raw_tokens.splitlines()) > MAX_TOKENS_PER_REQUEST * 4:
        return jsonify({"ok": False, "msg": f"Tối đa {MAX_TOKENS_PER_REQUEST} token mỗi phiên."}), 400
    if len(raw_post_ids) > 200_000 or len(raw_post_ids.splitlines()) > MAX_POST_IDS_PER_REQUEST * 4:
        return jsonify({"ok": False, "msg": f"Tối đa {MAX_POST_IDS_PER_REQUEST} post_id mỗi phiên."}), 400
    if len(raw_proxy_keys) > 50_000 or len(raw_proxy_keys.splitlines()) > MAX_PROXY_KEYS_PER_REQUEST * 4:
        return jsonify({"ok": False, "msg": f"Tối đa {MAX_PROXY_KEYS_PER_REQUEST} proxy mỗi phiên."}), 400
    if len(fixed) > 10_000:
        return jsonify({"ok": False, "msg": "Nội dung bình luận cố định quá dài."}), 400

    tokens = dedupe_keep_order(raw_tokens.splitlines())
    post_ids = dedupe_keep_order(raw_post_ids.splitlines())
    random_mode = "pipe" if data.get("random_mode") == "pipe" else "line"
    raw_random = data.get("random", "")
    if raw_random is not None and not isinstance(raw_random, str):
        return jsonify({"ok": False, "msg": "Trường random không hợp lệ."}), 400
    if len(raw_random or "") > 50_000:
        return jsonify({"ok": False, "msg": "Danh sách nội dung random quá dài."}), 400
    random_lines = _parse_random_pool(raw_random or "", random_mode)
    random_first = bool(data.get("random_first", False))
    use_proxy = bool(data.get("use_proxy", True))
    proxy_mode = "static" if str(data.get("proxy_mode") or "").strip().lower() == "static" else "kiot"
    proxy_keys = dedupe_keep_order(raw_proxy_keys.splitlines())
    if use_proxy and proxy_keys and proxy_mode != "static":
        if all(parse_static_proxy_line(line) is not None for line in proxy_keys):
            proxy_mode = "static"
    if use_proxy and proxy_mode == "static":
        proxy_keys, bad = dedupe_static_proxy_lines(raw_proxy_keys.splitlines())
        if bad:
            return jsonify({"ok": False, "msg": f"Proxy không hợp lệ: {bad[0]}. Dùng ip:port hoặc ip:port:user:password."}), 400
    use_image = bool(data.get("use_image"))
    image_path = (raw_image_path or "").strip() if use_image else ""

    if len(tokens) > MAX_TOKENS_PER_REQUEST:
        return jsonify({"ok": False, "msg": f"Tối đa {MAX_TOKENS_PER_REQUEST} token mỗi phiên."}), 400
    if len(post_ids) > MAX_POST_IDS_PER_REQUEST:
        return jsonify({"ok": False, "msg": f"Tối đa {MAX_POST_IDS_PER_REQUEST} post_id mỗi phiên."}), 400
    if len(proxy_keys) > MAX_PROXY_KEYS_PER_REQUEST:
        return jsonify({"ok": False, "msg": f"Tối đa {MAX_PROXY_KEYS_PER_REQUEST} proxy mỗi phiên."}), 400

    token_concurrency_default = _current_user_comment_token_concurrency_limit()
    token_concurrency = positive_int(
        data.get("token_concurrency", token_concurrency_default),
        token_concurrency_default,
    )
    token_concurrency = min(token_concurrency_default, token_concurrency)

    if not tokens:
        return jsonify({"ok": False, "msg": "Chưa nhập ACCESS_TOKEN."})
    if not post_ids:
        return jsonify({"ok": False, "msg": "Chưa nhập POST_ID."})
    if not fixed:
        return jsonify({"ok": False, "msg": "Nội dung CỐ ĐỊNH không được trống."})
    if use_proxy and not proxy_keys:
        msg = "Hãy nhập proxy ip:port:user:password hoặc tắt Dùng proxy." if proxy_mode == "static" else "Hãy nhập key proxy hoặc tắt Dùng proxy."
        return jsonify({"ok": False, "msg": msg})
    if use_image and not image_path:
        return jsonify({"ok": False, "msg": "Đã tick dùng ảnh nhưng chưa chọn file."}), 400
    if use_image and image_path:
        if image_path.startswith(("http://", "https://")):
            ok_img_url, img_reason = validate_external_url(image_path, allow_http=True)
            if not ok_img_url:
                return jsonify({"ok": False, "msg": img_reason or "URL ảnh không hợp lệ hoặc không được phép."}), 400
        elif not _resolve_local_image_path(image_path, owner_user_id=user_id):
            return jsonify({"ok": False, "msg": "Không tìm thấy file ảnh hợp lệ."}), 400

    saved_config = save_comment_config_from_payload(data)
    count_min = saved_config["count_min"]
    count_max = saved_config["count_max"]
    delay_min = saved_config["delay_min"]
    delay_max = saved_config["delay_max"]
    post_use_min = saved_config["post_use_min"]
    post_use_max = saved_config["post_use_max"]
    token_concurrency = saved_config["token_concurrency"]

    session_id = uuid.uuid4().hex[:12]
    app_obj = current_app._get_current_object() if has_request_context() else None
    now = time.time()
    with _jobs_lock:
        _evict_jobs_locked(now)
        current_job = _jobs.get(user_id)
        if current_job is not None and current_job.running:
            return jsonify({"ok": False, "msg": "Bạn đang có một phiên bình luận chạy."}), 409
        if user_id not in _jobs and len(_jobs) >= MAX_JOBS:
            return jsonify({"ok": False, "msg": "Hệ thống đang bận, vui lòng thử lại sau."}), 503
        claimed, active_run = _claim_active_run(app_obj, user_id, session_id)
        if not claimed:
            return jsonify({"ok": False, "msg": "Bạn đang có một phiên bình luận chạy ở tab khác."}), 409
        job_state = JobState(owner_user_id=user_id)
        job_state.running = True
        _jobs[user_id] = job_state
        _jobs_last_access[user_id] = now

    require_sold_uid = comment_console_requires_sold_uid()
    try:
        token_info, rejected_tokens = validate_comment_tokens(
            tokens,
            require_sold_uid=require_sold_uid,
        )
    except Exception as exc:
        job_state.running = False
        _release_active_run(app_obj, user_id, session_id)
        _log_persist_error(exc)
        return jsonify({"ok": False, "msg": "Không thể kiểm tra UID token với kho tài khoản."}), 500

    if not token_info:
        job_state.running = False
        _release_active_run(app_obj, user_id, session_id)
        rejected_summary = summarize_rejected_comment_tokens(rejected_tokens)
        message = f"Không có token nào chạy được: {rejected_summary}." if rejected_summary else "Không có token Facebook hợp lệ."
        return jsonify({
            "ok": False,
            "msg": message,
            "rejected_tokens": rejected_tokens,
        })

    tokens = [info["token"] for info in token_info]

    if (
        use_proxy
        and proxy_mode == "static"
        and len(proxy_keys) < len(tokens)
        and not bool(data.get("confirm_shared_proxy", False))
    ):
        job_state.running = False
        _release_active_run(app_obj, user_id, session_id)
        return jsonify({
            "ok": False,
            "needs_confirm": True,
            "code": "STATIC_PROXY_FEWER_THAN_TOKENS",
            "proxy_count": len(proxy_keys),
            "token_count": len(tokens),
            "msg": (
                f"Số proxy ({len(proxy_keys)}) đang ít hơn số token hợp lệ ({len(tokens)}). "
                f"Nên nhập ít nhất {len(tokens)} proxy để chia mỗi token 1 proxy, hoặc chấp nhận chia đều proxy để chạy."
            ),
        })

    run_id = _create_persisted_run(app_obj, user_id, session_id, {
        "tokens_count": len(tokens),
        "post_ids_count": len(post_ids),
        "token_concurrency": token_concurrency,
        "use_proxy": use_proxy,
        "auto_check_visibility": bool(saved_config.get("auto_check_visibility", False)),
        "use_image": use_image,
        "image_path": image_path,
        "fixed_text": fixed,
        "random_text": "\n".join(random_lines),
        "proxy_keys_count": len(proxy_keys),
        "count_min": count_min,
        "count_max": count_max,
        "delay_min": delay_min,
        "delay_max": delay_max,
        "post_use_min": post_use_min,
        "post_use_max": post_use_max,
    })

    job_state.set_run(session_id=session_id, run_id=run_id, owner_user_id=user_id)
    _touch_active_run(app_obj, user_id, session_id, run_id=run_id)

    def worker():
        heartbeat_stop = threading.Event()

        def heartbeat():
            while not heartbeat_stop.wait(COMMENT_ACTIVE_RUN_HEARTBEAT_SECONDS):
                if not job_state.running:
                    break
                _touch_active_run(app_obj, user_id, session_id, run_id=run_id)

        threading.Thread(target=heartbeat, daemon=True).start()
        try:
            start_commenting_engine(
                tokens, post_ids, post_use_min, post_use_max, fixed,
                image_path or None,
                count_min, count_max,
                delay_min, delay_max,
                use_proxy=use_proxy,
                proxy_keys=proxy_keys,
                proxy_mode=proxy_mode,
                proxy_region=get_kiot_region(saved_config),
                proxy_strict=bool(saved_config.get("proxy_strict", False)),
                token_concurrency=token_concurrency,
                app_obj=app_obj,
                run_id=run_id,
                random_first=random_first,
                prevalidated_token_info=token_info,
                rejected_tokens=rejected_tokens,
                job_state=job_state,
                auto_check_visibility=bool(saved_config.get("auto_check_visibility", False)),
                comment_random_pool=random_lines,
            )
        except Exception as e:
            print(f"[Worker ERROR] {e}")
            _finalize_persisted_run(app_obj, run_id, 'failed')
        finally:
            heartbeat_stop.set()
            job_state.running = False
            with _jobs_lock:
                _jobs_last_access[user_id] = time.time()
            _release_active_run(app_obj, user_id, session_id)

    threading.Thread(target=worker, daemon=True).start()
    response = {
        "ok": True,
        "session_id": session_id,
        "run_id": run_id,
        "rejected_tokens": rejected_tokens,
    }
    if rejected_tokens:
        rejected_summary = summarize_rejected_comment_tokens(rejected_tokens)
        response["msg"] = f"Đã bỏ qua {rejected_summary}." if rejected_summary else f"Đã bỏ qua {len(rejected_tokens)} token."
    return jsonify(response)


def _finalize_orphaned_running_session(app_obj, user_id, session_id):
    """Mark an orphaned DB 'running' session stopped when no live worker owns it."""
    if not user_id or not session_id:
        return None
    target_app = app_obj if app_obj is not None else (current_app._get_current_object() if has_request_context() else None)
    if target_app is not None and not (hasattr(target_app, 'extensions') and 'sqlalchemy' in target_app.extensions):
        return None

    def callback():
        run = CommentConsoleRun.query.filter_by(user_id=int(user_id), session_id=session_id).first()
        if run is not None and str(run.status or '').strip().lower() == 'running':
            now_dt = datetime.utcnow()
            run.status = 'stopped'
            if run.finished_at is None:
                run.finished_at = now_dt
            run.updated_at = now_dt
            db.session.commit()
            return run.id
        return None

    run_id = _with_app_context(target_app, callback)
    _release_active_run(target_app, user_id, session_id)
    return run_id


@app.route("/stop", methods=["POST"])
def stop():
    uid = _current_user_id()
    if uid is None:
        return jsonify({"ok": False, "msg": "Authentication required"}), 401
    data, err_resp = _parse_json_dict_request()
    if err_resp is not None:
        data = {}
    requested_session_id = None
    if isinstance(data, dict):
        requested_session_id = (data.get("session_id") or "").strip() or None
    job_state = _get_user_job(uid)
    if job_state is not None:
        if requested_session_id and job_state.session_id and job_state.session_id != requested_session_id:
            if job_state.running:
                return jsonify({"ok": False, "msg": "Phiên đã kết thúc hoặc không khớp session."}), 409
        else:
            was_running = job_state.running
            job_state.mark_stop()
            if was_running:
                return jsonify({"ok": True})
    if requested_session_id:
        app_obj = current_app._get_current_object() if has_request_context() else None
        _finalize_orphaned_running_session(app_obj, uid, requested_session_id)
    return jsonify({"ok": True})


@app.route("/status")
def status():
    viewer_user_id = _current_user_id()
    if viewer_user_id is None:
        return jsonify({"ok": False, "msg": "Authentication required"}), 401
    job_state = _get_user_job(viewer_user_id)
    if job_state is not None:
        if job_state.running or job_state.stop_requested():
            return jsonify(job_state.as_dict(viewer_user_id=viewer_user_id))

    active_run = _get_active_run(viewer_user_id)
    if job_state is None or active_run:
        payload = _empty_job_payload()
        if active_run:
            payload.update({
                "running": True,
                "session_id": active_run.get("session_id"),
                "run_id": active_run.get("run_id"),
                "active_elsewhere": True,
            })
        return jsonify(payload)
    return jsonify(job_state.as_dict(viewer_user_id=viewer_user_id))


@app.route("/reset", methods=["POST"])
def reset_job():
    user_id = _current_user_id()
    if user_id is None:
        return jsonify({"ok": False, "msg": "Authentication required"}), 401
    now = time.time()
    with _jobs_lock:
        _evict_jobs_locked(now)
        old_job = _jobs.get(user_id)
        if old_job is not None and old_job.running:
            old_job.mark_stop()
        _jobs[user_id] = JobState(owner_user_id=user_id)
        _jobs_last_access[user_id] = now
    clear_config(user_id)
    return jsonify({"ok": True, "msg": "Đã reset cấu hình."})


@app.route("/clear_links", methods=["POST"])
def clear_links():
    uid = _current_user_id()
    if uid is None:
        return jsonify({"ok": False, "msg": "Authentication required"}), 401
    job_state = _get_user_job(uid)
    if job_state is not None:
        with job_state._lock:
            job_state.comment_links = []
    return jsonify({"ok": True})


@app.route("/upload_image", methods=["POST"])
def upload_image():
    from werkzeug.utils import secure_filename
    uid = _current_user_id()
    if uid is None:
        return jsonify({"ok": False, "msg": "Authentication required"}), 401

    if request.content_length and request.content_length > MAX_UPLOAD_IMAGE_BYTES + 65536:
        return jsonify({"ok": False, "msg": "Ảnh vượt quá dung lượng tối đa 5MB"}), 413

    f = request.files.get("file")
    if not f or not f.filename:
        return jsonify({"ok": False, "msg": "No file"}), 400
    if "\x00" in f.filename:
        return jsonify({"ok": False, "msg": "Invalid filename"}), 400

    allowed_exts = {'png', 'jpg', 'jpeg', 'gif', 'webp'}
    safe_name = secure_filename(f.filename or '')
    ext = (safe_name.rsplit('.', 1)[-1] if '.' in safe_name else '').lower()
    if ext not in allowed_exts:
        return jsonify({"ok": False, "msg": "Only image files allowed"}), 400

    raw_bytes = f.stream.read(MAX_UPLOAD_IMAGE_BYTES + 1)
    if not raw_bytes:
        return jsonify({"ok": False, "msg": "Empty image file"}), 400
    if len(raw_bytes) > MAX_UPLOAD_IMAGE_BYTES:
        return jsonify({"ok": False, "msg": "Ảnh vượt quá dung lượng tối đa 5MB"}), 413

    detected_ext, sanitized = _validate_and_sanitize_image(raw_bytes, expected_ext=ext)
    if not detected_ext or sanitized is None:
        return jsonify({"ok": False, "msg": "Nội dung file ảnh không hợp lệ hoặc không khớp định dạng."}), 400

    upload_dir = _get_upload_dir()
    _prune_old_uploads(upload_dir)
    filename = f"u{int(uid)}_{uuid.uuid4().hex}.{detected_ext}"
    save_path = os.path.join(upload_dir, filename)
    with open(save_path, "wb") as out_file:
        out_file.write(sanitized)
    return jsonify({"ok": True, "filename": filename, "path": filename})


@app.route("/preview_image")
def preview_image():
    from flask import send_file
    uid = _current_user_id()
    if uid is None:
        return "", 401
    name = (request.args.get("path", "") or request.args.get("file", "")).strip()
    if not name:
        return "", 404
    safe_path = _resolve_local_image_path(name, owner_user_id=uid)
    if not safe_path:
        if _SAFE_UPLOAD_FILENAME_RE.fullmatch(name):
            # Exists for another user -> 403, or doesn't exist -> 404
            from werkzeug.utils import safe_join
            upload_dir = _get_upload_dir()
            raw_cand = safe_join(upload_dir, name)
            if raw_cand and os.path.isfile(raw_cand):
                return "", 403
        return "", 404
    mime_type = {
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".gif": "image/gif",
        ".webp": "image/webp",
    }.get(os.path.splitext(safe_path)[1].lower(), "application/octet-stream")
    resp = send_file(safe_path, mimetype=mime_type)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


if __name__ == "__main__":
    allow_dev = os.environ.get("COMMENT_CONSOLE_ALLOW_DEV", "").strip() == "1"
    if not app.secret_key:
        if allow_dev:
            app.secret_key = os.urandom(32)
        else:
            raise RuntimeError("COMMENT_CONSOLE_SECRET_KEY or SECRET_KEY must be set in standalone mode.")
    if not (os.environ.get("COMMENT_CONSOLE_AUTH_TOKEN") or app.config.get("STANDALONE_AUTH_TOKEN") or "").strip():
        if not allow_dev:
            raise RuntimeError("COMMENT_CONSOLE_AUTH_TOKEN must be set in standalone mode.")

    print("=" * 60)
    print(" Facebook Comment Tool - Web Edition")
    print(" Mở trình duyệt: http://127.0.0.1:8000")
    print("=" * 60)

    try:
        from waitress import serve
        print("Using waitress WSGI server...")
        host = os.environ.get("COMMENT_CONSOLE_HOST", "127.0.0.1")
        port = int(os.environ.get("COMMENT_CONSOLE_PORT", "8000"))
        serve(app, host=host, port=port)
    except KeyboardInterrupt:
        print("\nShutting down...")
    except Exception:
        traceback.print_exc()
        sys.exit(1)
