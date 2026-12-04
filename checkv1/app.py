import requests
import zstandard as zstd
import io
import re
import os
import sys
import html
import zlib
from datetime import datetime, timedelta
from flask import Flask, render_template, request, jsonify, redirect, url_for, g
from urllib.parse import urlparse, parse_qs
from concurrent.futures import ThreadPoolExecutor, as_completed
import threading
import time
import random
import queue
import sqlite3
from functools import wraps

from werkzeug.security import generate_password_hash, check_password_hash
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from flask_wtf.csrf import CSRFProtect, CSRFError

_ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT_DIR not in sys.path:
    sys.path.insert(0, _ROOT_DIR)

from utils.url_safety import safe_request, validate_external_url

app = Flask(__name__)
app.buffered = False

# ── Security config ──────────────────────────────────────────────────────────
_env_secret = (os.getenv("CHECKV1_SECRET_KEY") or os.getenv("SECRET_KEY") or "").strip()
if _env_secret:
    app.secret_key = _env_secret
app.config["MAX_CONTENT_LENGTH"] = 4 * 1024 * 1024
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=24)
app.config["REMEMBER_COOKIE_DURATION"] = timedelta(days=14)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["REMEMBER_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["REMEMBER_COOKIE_SAMESITE"] = "Lax"
if os.getenv("FLASK_ENV") == "production" or os.getenv("PREFERRED_URL_SCHEME") == "https":
    app.config["SESSION_COOKIE_SECURE"] = True
    app.config["REMEMBER_COOKIE_SECURE"] = True

csrf = CSRFProtect(app)


@app.errorhandler(CSRFError)
def handle_csrf_error(_err):
    if request.path.startswith(("/api", "/check", "/sentlink", "/check-batch", "/admin")) or request.is_json:
        return jsonify({"success": False, "error": "CSRF token không hợp lệ hoặc đã hết hạn"}), 400
    return "CSRF token không hợp lệ hoặc đã hết hạn", 400


@app.errorhandler(413)
def handle_payload_too_large(_err):
    if request.path.startswith(("/api", "/check", "/sentlink", "/check-batch", "/admin")) or request.is_json:
        return jsonify({"success": False, "error": "Dữ liệu gửi lên quá lớn"}), 413
    return "Dữ liệu gửi lên quá lớn", 413

# ── Flask-Login ──────────────────────────────────────────────────────────────
login_manager = LoginManager(app)
login_manager.login_view = "login"


# ── Database helpers ────────────────────────────────────────────────────────
def get_db_path():
    return app.config.get("CHECKV1_DB_PATH") or os.getenv("CHECKV1_DB_PATH") or os.path.join(os.path.dirname(__file__), "users.db")


def get_db_connection():
    conn = sqlite3.connect(get_db_path())
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    # Ensure table exists (works if DB was fresh)
    conn3 = get_db_connection()
    conn3.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT,
            created_by TEXT
        )
    """)
    conn3.commit()
    conn3.close()

    # Create check_history table
    conn4 = get_db_connection()
    conn4.execute("""
        CREATE TABLE IF NOT EXISTS check_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            session_id TEXT NOT NULL DEFAULT '',
            url TEXT NOT NULL,
            result TEXT,
            status TEXT,
            checked_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)
    conn4.commit()

    # Add session_id column if not exists (migration)
    existing_cols = [col[1] for col in conn4.execute("PRAGMA table_info(check_history)")]
    if "session_id" not in existing_cols:
        conn4.execute("ALTER TABLE check_history ADD COLUMN session_id TEXT DEFAULT ''")
        conn4.commit()
    # Add comment_time column if not exists (migration)
    if "comment_time" not in existing_cols:
        conn4.execute("ALTER TABLE check_history ADD COLUMN comment_time TEXT DEFAULT ''")
        conn4.commit()
    conn4.close()

    # Create settings table
    conn5 = get_db_connection()
    conn5.execute("""
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
    """)
    # Insert default price if not exists
    conn5.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('price_per_hien', '0.04')")
    conn5.commit()
    conn5.close()


def get_price_per_hien():
    conn = get_db_connection()
    row = conn.execute("SELECT value FROM settings WHERE key = 'price_per_hien'").fetchone()
    conn.close()
    return float(row["value"]) if row else 0.04


def get_bot_token():
    conn = get_db_connection()
    row = conn.execute("SELECT value FROM settings WHERE key = 'bot_token'").fetchone()
    conn.close()
    return row["value"] if row else os.getenv("CHECKV1_BOT_TOKEN", "")


def create_default_admin():
    admin_user = (os.getenv("CHECKV1_ADMIN_USERNAME") or "").strip()
    admin_pass = os.getenv("CHECKV1_ADMIN_PASSWORD") or ""
    if not admin_user or len(admin_pass) < 8:
        return
    conn = get_db_connection()
    row = conn.execute("SELECT id, password FROM users WHERE username = ?", (admin_user,)).fetchone()
    if not row:
        conn.execute(
            "INSERT INTO users (username, password, role, created_at, created_by) VALUES (?, ?, ?, ?, ?)",
            (admin_user, generate_password_hash(admin_pass), "admin",
             datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "system")
        )
        conn.commit()
    conn.close()


# ── User model for Flask-Login ──────────────────────────────────────────────
class User(UserMixin):
    def __init__(self, row):
        self.id = row["id"]
        self.username = row["username"]
        self.password = row["password"]
        self.role = row["role"]
        self._is_active = bool(row["is_active"])

    @property
    def is_active(self):
        return self._is_active

    def get_id(self):
        return str(self.id)


@login_manager.user_loader
def load_user(user_id):
    conn = get_db_connection()
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    if row:
        return User(row)
    return None


# ── Custom unauthorized handler ──────────────────────────────────────────────
@login_manager.unauthorized_handler
def unauthorized_handler():
    if request.blueprint in ("check",) or request.path.startswith(("/check", "/sentlink", "/admin", "/api")):
        return jsonify({"error": "Bạn cần đăng nhập để sử dụng chức năng này"}), 401
    return redirect(url_for("login"))


# ── Admin decorator ──────────────────────────────────────────────────────────
def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role != "admin":
            if request.path.startswith("/api") or request.is_json:
                return jsonify({"error": "Bạn không có quyền thực hiện chức năng này"}), 403
            return redirect(url_for("index"))
        return f(*args, **kwargs)
    return decorated_function


# ── Security & Cache headers ────────────────────────────────────────────────
@app.after_request
def add_no_cache_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; frame-ancestors 'self'; object-src 'none'; base-uri 'self'; form-action 'self'",
    )
    if response.content_type and "text/html" in response.content_type:
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
        response.headers["CDN-Cache-Control"] = "no-store"
    return response


# ── Existing config (preserved) ─────────────────────────────────────────────
COOKIE_TARGET = int(os.getenv("COOKIE_TARGET", "300"))
COOKIE_BOOTSTRAP_TARGET = int(os.getenv("COOKIE_BOOTSTRAP_TARGET", "50"))
COOKIE_FETCH_WORKERS = int(os.getenv("COOKIE_FETCH_WORKERS", "60"))
COOKIE_MIN_THRESHOLD = int(os.getenv("COOKIE_MIN_THRESHOLD", "20"))
MAX_THREADS = 20
FETCH_TIMEOUT = 5
FETCH_RETRIES = 1
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 10 * 1024 * 1024
MAX_BATCH_URLS = 50
ALLOWED_FACEBOOK_HOSTS = ("facebook.com", "*.facebook.com", "fb.com", "*.fb.com")

# Proxy configuration (from env only)
PROXY_HOST = (os.getenv("CHECKV1_PROXY_HOST") or "").strip()
PROXY_PORT = (os.getenv("CHECKV1_PROXY_PORT") or "").strip()
PROXY_USER = (os.getenv("CHECKV1_PROXY_USER") or "").strip()
PROXY_PASS = (os.getenv("CHECKV1_PROXY_PASS") or "").strip()
if PROXY_HOST and PROXY_PORT:
    if PROXY_USER and PROXY_PASS:
        PROXY_URL = f"http://{PROXY_USER}:{PROXY_PASS}@{PROXY_HOST}:{PROXY_PORT}"
    else:
        PROXY_URL = f"http://{PROXY_HOST}:{PROXY_PORT}"
    PROXIES = {"http": PROXY_URL, "https": PROXY_URL}
else:
    PROXY_URL = ""
    PROXIES = {}

THREAD_LOCAL = threading.local()
BEST_COOKIE = {"value": ""}
BEST_COOKIE_LOCK = threading.Lock()

# Background cookie manager
COOKIE_MANAGER_RUNNING = False
COOKIE_MANAGER_THREAD = None
COOKIE_REFILL_EVENT = threading.Event()

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
]

ACCEPT_LANGS = [
    "en-US,en;q=0.9",
    "en-US,en;q=0.8",
    "vi-VN,vi;q=0.9,en;q=0.8",
    "en-GB,en;q=0.9",
    "fr-FR,fr;q=0.9,en;q=0.8",
]

PLATFORMS = ['"Windows"', '"macOS"', '"Linux"']

COOKIE_POOL = []
COOKIE_POOL_LOCK = threading.Lock()


def get_best_cookie():
    with BEST_COOKIE_LOCK:
        return BEST_COOKIE.get("value", "")


def set_best_cookie(cookie_str):
    if not cookie_str:
        return
    with BEST_COOKIE_LOCK:
        BEST_COOKIE["value"] = cookie_str


def _random_cookie_headers():
    ua = random.choice(USER_AGENTS)
    lang = random.choice(ACCEPT_LANGS)
    platform = random.choice(PLATFORMS)
    sec_ch_ua = f'"Chromium";v="{random.randint(110,125)}", "Google Chrome";v="{random.randint(110,125)}"'
    return {
        "Host": "www.facebook.com",
        "User-Agent": ua,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
        "Accept-Language": lang,
        "Accept-Encoding": "gzip, deflate, br",
        "DNT": str(random.randint(0, 1)),
        "Connection": "keep-alive",
        "Upgrade-Insecure-Requests": "1",
        "Sec-Fetch-Dest": "document",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "none",
        "Sec-Fetch-User": "?1",
        "sec-ch-ua": sec_ch_ua,
        "sec-ch-ua-mobile": random.choice(["?0", "?1"]),
        "sec-ch-ua-platform": platform,
    }


def create_session():
    s = requests.Session()
    s.trust_env = False
    return s


def get_facebook_cookies(session=None):
    s = session or create_session()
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
    resp = safe_request(
        "GET",
        "https://www.facebook.com/",
        session=s,
        allowed_hosts=ALLOWED_FACEBOOK_HOSTS,
        allow_http=False,
        headers=headers,
        timeout=20,
        verify=True,
    )
    try:
        return "; ".join([f"{c.name}={c.value}" for c in s.cookies])
    finally:
        try:
            resp.close()
        except Exception:
            pass


def _set_cookie_pool(cookies):
    clean = [c for c in cookies if c]
    with COOKIE_POOL_LOCK:
        COOKIE_POOL.clear()
        now = time.time()
        for ck in clean[:COOKIE_TARGET]:
            COOKIE_POOL.append({"cookie": ck, "created_at": now})


def _get_cookie_pool_snapshot():
    with COOKIE_POOL_LOCK:
        return [item.get("cookie") for item in COOKIE_POOL if item.get("cookie")]


def _cookie_fetch_worker(worker_id, result_queue):
    try:
        session = create_session()
        cookie_str = get_facebook_cookies(session)
        result_queue.put((worker_id, cookie_str))
    except Exception:
        result_queue.put((worker_id, ""))


def refresh_cookie_pool_direct(target=COOKIE_TARGET):
    target = max(1, int(target or 1))
    result_queue = queue.Queue()
    threads = []
    workers = max(1, min(COOKIE_FETCH_WORKERS, target))

    for i in range(workers):
        t = threading.Thread(target=_cookie_fetch_worker, args=(i, result_queue), daemon=True)
        threads.append(t)
        t.start()

    for t in threads:
        t.join(timeout=25)

    raw_cookies = []
    seen = set()
    while not result_queue.empty():
        _, raw = result_queue.get()
        if raw and raw not in seen:
            seen.add(raw)
            raw_cookies.append(raw)

    if not raw_cookies:
        return False

    while len(raw_cookies) < target:
        raw_cookies.append(raw_cookies[len(raw_cookies) % len(seen)])

    _set_cookie_pool(raw_cookies[:target])
    set_best_cookie(raw_cookies[0])
    return True


def get_cookie_for_worker(worker_index=0):
    snapshot = _get_cookie_pool_snapshot()
    if not snapshot:
        return ""
    idx = max(0, worker_index) % len(snapshot)
    return snapshot[idx]


def bootstrap_cookie_pool():
    if not _get_cookie_pool_snapshot():
        refresh_cookie_pool_direct(COOKIE_BOOTSTRAP_TARGET)


def _add_cookies_to_pool(new_cookies):
    if not new_cookies:
        return
    with COOKIE_POOL_LOCK:
        now = time.time()
        existing = set(item.get("cookie") for item in COOKIE_POOL)
        for ck in new_cookies:
            if ck and ck not in existing:
                COOKIE_POOL.append({"cookie": ck, "created_at": now})
                existing.add(ck)


def _fetch_cookies_batch(count):
    result_queue = queue.Queue()
    threads = []
    workers = min(COOKIE_FETCH_WORKERS, count)

    for i in range(workers):
        t = threading.Thread(target=_cookie_fetch_worker, args=(i, result_queue), daemon=True)
        threads.append(t)
        t.start()

    for t in threads:
        t.join(timeout=25)

    cookies = []
    seen = set()
    while not result_queue.empty():
        _, raw = result_queue.get()
        if raw and raw not in seen:
            seen.add(raw)
            cookies.append(raw)

    return cookies


def _cookie_manager_loop():
    global COOKIE_MANAGER_RUNNING
    while COOKIE_MANAGER_RUNNING:
        try:
            current_count = len(_get_cookie_pool_snapshot())

            if current_count < COOKIE_MIN_THRESHOLD:
                needed = COOKIE_TARGET - current_count
                new_cookies = _fetch_cookies_batch(min(needed, COOKIE_FETCH_WORKERS))
                if new_cookies:
                    _add_cookies_to_pool(new_cookies)
                    if not get_best_cookie():
                        set_best_cookie(new_cookies[0])

            COOKIE_REFILL_EVENT.wait(timeout=5)
            COOKIE_REFILL_EVENT.clear()

        except Exception:
            time.sleep(5)


def start_cookie_manager():
    global COOKIE_MANAGER_RUNNING, COOKIE_MANAGER_THREAD
    if COOKIE_MANAGER_RUNNING:
        return

    COOKIE_MANAGER_RUNNING = True
    COOKIE_MANAGER_THREAD = threading.Thread(target=_cookie_manager_loop, daemon=True)
    COOKIE_MANAGER_THREAD.start()


def request_cookie_refill():
    COOKIE_REFILL_EVENT.set()


def get_thread_session(force_new=False, worker_index=0):
    THREAD_LOCAL.session = create_session()
    THREAD_LOCAL.cookie = get_cookie_for_worker(worker_index)
    if not THREAD_LOCAL.cookie:
        THREAD_LOCAL.cookie = get_best_cookie()
    return THREAD_LOCAL.session, THREAD_LOCAL.cookie


def get_headers(path, query, cookie_str):
    return {
        "authority": "www.facebook.com",
        "method": "GET",
        "path": f"{path}?{query}",
        "scheme": "https",
        "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
        "accept-encoding": "gzip, deflate, br",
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


def _decode_response_bytes(raw_bytes, content_encoding, response):
    raw_bytes = raw_bytes or b""
    enc = (content_encoding or "").lower()
    if "zstd" in enc:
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
                timeout=FETCH_TIMEOUT,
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
    block_pattern = rf'creation_time["\']?\s*:\s*(\d{{10}}).*?{re.escape(comment_id)}|{re.escape(comment_id)}.*?creation_time["\']?\s*:\s*(\d{{10}})'
    block_match = re.search(block_pattern, text_unescaped, re.DOTALL)
    creation_ts = None
    if block_match:
        creation_ts = block_match.group(1) or block_match.group(2)
    if not creation_ts:
        all_times = re.findall(r'creation_time["\']?\s*:\s*(\d{10})', text_unescaped)
        if all_times:
            creation_ts = all_times[0]
    if creation_ts:
        creation_time = datetime.fromtimestamp(int(creation_ts)).strftime("%d/%m/%Y %H:%M:%S")

    comment_created_time = None
    comment_match = re.search(
        rf'{re.escape(comment_id)}[\s\S]{{0,2200}}?"created_time"\s*:\s*(\d{{10}})|"created_time"\s*:\s*(\d{{10}})[\s\S]{{0,2200}}?{re.escape(comment_id)}',
        text_unescaped
    )
    if comment_match:
        comment_ts = comment_match.group(1) or comment_match.group(2)
        if comment_ts:
            comment_created_time = datetime.fromtimestamp(int(comment_ts)).strftime("%d/%m/%Y %H:%M:%S")

    def _clean_text_fragment(raw_line):
        if not raw_line:
            return ""
        line = re.sub(r"<br\s*/?>", "\n", raw_line, flags=re.IGNORECASE)
        line = re.sub(r"</p\s*>", "\n", line, flags=re.IGNORECASE)
        line = re.sub(r"<[^>]+>", "", line)
        line = html.unescape(line)

        # Decode Unicode escape sequences (\uXXXX)
        if '\\u' in line:
            try:
                # Surrogate pairs for emoji (e.g., \ud83d\udd25 -> 🔥)
                def decode_surrogate(m):
                    try:
                        high = int(m.group(1), 16)
                        low = int(m.group(2), 16)
                        return chr(0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00))
                    except:
                        return m.group(0)
                line = re.sub(r'\\u([Dd][89AaBb][0-9A-Fa-f]{2})\\u([Dd][CcDdEeFf][0-9A-Fa-f]{2})', decode_surrogate, line)

                # Regular Unicode (e.g., \u1ec7 -> ệ)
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

    # Strategy: Find the JSON object that contains our comment_id, then extract body from it
    # This ensures we get the body from the SAME object, not a nearby different comment

    def find_object_boundaries(text, id_pos):
        """Find the { } boundaries of the JSON object containing position id_pos"""
        # Walk backwards to find opening {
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

        # Walk forwards to find matching }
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

    # Find comment by "id":"<comment_id>" and extract body from same object
    for id_match in re.finditer(rf'"id"\s*:\s*"{re.escape(comment_id)}"', text_unescaped):
        obj_start, obj_end = find_object_boundaries(text_unescaped, id_match.start())
        obj_text = text_unescaped[obj_start:obj_end]

        # Extract body from this specific object
        body_match = re.search(r'"body"\s*:\s*\{\s*"text"\s*:\s*"([^"]*(?:\\.[^"]*)*)"', obj_text)
        if body_match:
            line = _clean_text_fragment(body_match.group(1))
            if line and line.lower() not in ("không có", "none", "null"):
                comment_content = line
                break

    # Also try legacy_fbid
    if not comment_content:
        for id_match in re.finditer(rf'"legacy_fbid"\s*:\s*"{re.escape(comment_id)}"', text_unescaped):
            obj_start, obj_end = find_object_boundaries(text_unescaped, id_match.start())
            obj_text = text_unescaped[obj_start:obj_end]

            body_match = re.search(r'"body"\s*:\s*\{\s*"text"\s*:\s*"([^"]*(?:\\.[^"]*)*)"', obj_text)
            if body_match:
                line = _clean_text_fragment(body_match.group(1))
                if line and line.lower() not in ("không có", "none", "null"):
                    comment_content = line
                    break

    # Final fallback: search entire response for comment body near comment_id
    if not comment_content:
        # Try to find comment body in different JSON structures
        extended_patterns = [
            rf'"id"\s*:\s*"{re.escape(comment_id)}"[\s\S]{{0,3000}}?"body"\s*:\s*\{{\s*"text"\s*:\s*"([^"\\]*(?:\\.[^"\\]*)*)"',
            rf'"body"\s*:\s*\{{\s*"text"\s*:\s*"([^"\\]*(?:\\.[^"\\]*)*)"\s*\}}[\s\S]{{0,3000}}?"{re.escape(comment_id)}"',
            rf'{re.escape(comment_id)}[\s\S]{{0,2000}}?"translatable_body"\s*:\s*\{{\s*"text"\s*:\s*"([^"\\]*(?:\\.[^"\\]*)*)"',
            rf'"translatable_body"\s*:\s*\{{\s*"text"\s*:\s*"([^"\\]*(?:\\.[^"\\]*)*)"\s*\}}[\s\S]{{0,2000}}?{re.escape(comment_id)}',
        ]
        for p in extended_patterns:
            m = re.search(p, text_unescaped)
            if m:
                line = _clean_text_fragment(m.group(1))
                if line and len(line) > 3 and line.lower() not in ("không có", "none", "null", "comment"):
                    comment_content = line
                    break

    # Ultra fallback: search for any text content near comment_id in HTML
    if not comment_content:
        # Look for text in span/div elements near the comment
        html_patterns = [
            rf'{re.escape(comment_id)}[\s\S]{{0,5000}}?<span[^>]*>([^<]{{10,500}})</span>',
            rf'<span[^>]*>([^<]{{10,500}})</span>[\s\S]{{0,5000}}?{re.escape(comment_id)}',
            rf'{re.escape(comment_id)}[\s\S]{{0,3000}}?"text"\s*:\s*"([^"\\]{{5,}}(?:\\.[^"\\]*)*)"',
            rf'"text"\s*:\s*"([^"\\]{{5,}}(?:\\.[^"\\]*)*)"\s*[\s\S]{{0,3000}}?{re.escape(comment_id)}',
        ]
        for p in html_patterns:
            m = re.search(p, text_unescaped)
            if m:
                line = _clean_text_fragment(m.group(1))
                # Filter out common non-content strings
                skip_words = ["không có", "none", "null", "comment", "reply", "like", "share", "facebook", "www.", "http"]
                if line and len(line) > 5 and not any(sw in line.lower() for sw in skip_words):
                    comment_content = line
                    break

    # Check if comment might be an attachment (sticker, image, video) without text
    if not comment_content:
        attachment_patterns = [
            rf'{re.escape(comment_id)}[\s\S]{{0,2000}}?"sticker"',
            rf'{re.escape(comment_id)}[\s\S]{{0,2000}}?"attachment_type"\s*:\s*"(photo|video|sticker|animated_image)"',
            rf'"attachment_type"\s*:\s*"(photo|video|sticker|animated_image)"[\s\S]{{0,2000}}?{re.escape(comment_id)}',
            rf'{re.escape(comment_id)}[\s\S]{{0,2000}}?"media"',
        ]
        for p in attachment_patterns:
            if re.search(p, text_unescaped):
                comment_content = "[Sticker/Hình ảnh/Video]"
                break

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

    cmt_count = _first_int([
        r'"comment_rendering_instance"\s*:\s*\{[\s\S]*?"comments"\s*:\s*\{[\s\S]*?"total_count"\s*:\s*(\d+)',
        r'"comments_count_summary_renderer"\s*:\s*\{[\s\S]*?"total_count"\s*:\s*(\d+)',
        r'"total_count"\s*:\s*(\d+)'
    ], text_unescaped)

    total_score = like_count + (cmt_count * 2) + (share_count * 3)

    source_dialect = "foreign"

    title_match = re.search(r"<title>([^<]+)</title>", text_unescaped)
    if title_match:
        title_text = title_match.group(1)
        vi_chars = r"[àáảãạăằắẳẵặâầấẩẫậèéẻẽẹêềếểễệìíỉĩịòóỏõọôồốổỗộơờớởỡợùúủũụưừứửữựỳýỷỹỵđÀÁẢÃẠĂẰẮẲẴẶÂẦẤẨẪẬÈÉẺẼẸÊỀẾỂỄỆÌÍỈĨỊÒÓỎÕỌÔỒỐỔỖỘƠỜỚỞỠỢÙÚỦŨỤƯỪỨỬỮỰỲÝỶỸỴĐ]"
        if re.search(vi_chars, title_text):
            source_dialect = "vi_VN"

    if source_dialect == "foreign":
        if re.search(r'"source_dialect_name"\s*:\s*"[^"]*Ti\\u1ebfng Anh[^"]*"', text_unescaped) or \
           re.search(r'"source_dialect_name"\s*:\s*"[^"]*Tiếng Anh[^"]*"', text_unescaped):
            source_dialect = "foreign"
        else:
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
    }


def _normalize_facebook_url(url):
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


MAX_RETRY_ATTEMPTS = 1


def _is_empty_result(d):
    return (
        not d.get("href")
        and not d.get("comment_content")
        and not d.get("creation_time")
        and not d.get("comment_created_time")
        and d.get("like_count", 0) == 0
        and d.get("share_count", 0) == 0
        and d.get("cmt_count", 0) == 0
    )


def check_comment(url, fixed_cookie=None, worker_index=0):
    ok, reason = validate_external_url(url, allowed_hosts=ALLOWED_FACEBOOK_HOSTS, allow_http=True)
    if not ok:
        return {"error": reason or "URL không hợp lệ"}

    url, comment_id = _normalize_facebook_url(url)

    if not comment_id:
        return {"error": "Không tìm thấy comment_id trong URL"}

    ok, reason = validate_external_url(url, allowed_hosts=ALLOWED_FACEBOOK_HOSTS, allow_http=True)
    if not ok:
        return {"error": reason or "URL không hợp lệ"}

    parsed = urlparse(url)
    path = parsed.path
    query = parsed.query

    if fixed_cookie:
        session = create_session()
        cookie_str = fixed_cookie
    else:
        session, cookie_str = get_thread_session(worker_index=worker_index)
    headers = get_headers(path, query, cookie_str)
    response, text = _fetch_text(session, url, headers)

    text_unescaped = html.unescape(text)
    data = _extract_comment_data(text_unescaped, comment_id)

    if not _is_empty_result(data):
        set_best_cookie(cookie_str)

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
    }


def _get_json_dict():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return None
    return data


# ── Auth routes ─────────────────────────────────────────────────────────────

@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("index"))

    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            error = "Vui lòng nhập đầy đủ tài khoản và mật khẩu"
        else:
            conn = get_db_connection()
            row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            conn.close()
            stored_hash = row["password"] if row else ""
            is_hashed = isinstance(stored_hash, str) and (
                stored_hash.startswith("scrypt:") or stored_hash.startswith("pbkdf2:")
            )
            if row and is_hashed and check_password_hash(stored_hash, password) and bool(row["is_active"]):
                user = User(row)
                login_user(user, remember=True)
                return redirect(url_for("index"))
            else:
                error = "Tài khoản hoặc mật khẩu không đúng"

    return render_template("login.html", error=error)


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))


# ── Admin routes ─────────────────────────────────────────────────────────────

@app.route("/admin/users")
@login_required
@admin_required
def admin_users():
    return redirect("/")


@app.route("/api/admin/users/create", methods=["POST"])
@login_required
@admin_required
def api_create_user():
    data = _get_json_dict()
    if data is None:
        return jsonify({"success": False, "error": "Payload JSON không hợp lệ"}), 400
    username = (data.get("username") or "").strip() if isinstance(data.get("username"), str) else ""
    password = data.get("password") if isinstance(data.get("password"), str) else ""
    role = data.get("role", "user")

    if not username or not password:
        return jsonify({"success": False, "error": "Username và password không được để trống"}), 400

    if not re.match(r"^[a-zA-Z0-9._-]{3,32}$", username):
        return jsonify({"success": False, "error": "Username chỉ gồm chữ, số, ., _, -, độ dài 3-32 ký tự"}), 400

    if len(password) < 8 or len(password) > 128:
        return jsonify({"success": False, "error": "Password phải từ 8-128 ký tự"}), 400

    if role not in ("user", "admin"):
        return jsonify({"success": False, "error": "Role không hợp lệ"}), 400

    pw_hash = generate_password_hash(password)
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_db_connection()
    try:
        conn.execute(
            "INSERT INTO users (username, password, role, created_at, created_by) VALUES (?, ?, ?, ?, ?)",
            (username, pw_hash, role, now_str, current_user.username)
        )
        conn.commit()
        user_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        conn.close()
        return jsonify({"success": True, "user": {
            "id": user_id,
            "username": username,
            "role": role,
            "is_active": 1,
            "created_at": now_str,
            "created_by": current_user.username,
        }})
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({"success": False, "error": "Tên tài khoản đã tồn tại"}), 409


@app.route("/api/admin/users/reset-password/<int:user_id>", methods=["POST"])
@login_required
@admin_required
def api_reset_password(user_id):
    data = _get_json_dict()
    if data is None:
        return jsonify({"success": False, "error": "Payload JSON không hợp lệ"}), 400
    raw_password = data.get("password")
    new_password = raw_password.strip() if isinstance(raw_password, str) else ""
    if len(new_password) < 8 or len(new_password) > 128:
        return jsonify({"success": False, "error": "Mật khẩu phải từ 8-128 ký tự"}), 400

    conn = get_db_connection()
    row = conn.execute("SELECT id, username FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"success": False, "error": "Không tìm thấy tài khoản"}), 404

    conn.execute("UPDATE users SET password = ? WHERE id = ?", (generate_password_hash(new_password), user_id))
    conn.commit()
    conn.close()
    return jsonify({"success": True, "message": "Đã cập nhật mật khẩu thành công"})


@app.route("/api/admin/users/toggle/<int:user_id>", methods=["POST"])
@login_required
@admin_required
def api_toggle_user(user_id):
    if user_id == current_user.id:
        return jsonify({"success": False, "error": "Không thể tự vô hiệu hóa tài khoản của chính mình"}), 403

    conn = get_db_connection()
    row = conn.execute("SELECT id, role, is_active FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"success": False, "error": "Không tìm thấy tài khoản"}), 404

    if row["role"] == "admin" and row["is_active"]:
        active_admins = conn.execute(
            "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1"
        ).fetchone()[0]
        if active_admins <= 1:
            conn.close()
            return jsonify({"success": False, "error": "Không thể vô hiệu hóa admin cuối cùng"}), 403

    new_state = 0 if row["is_active"] else 1
    conn.execute("UPDATE users SET is_active = ? WHERE id = ?", (new_state, user_id))
    conn.commit()
    conn.close()
    return jsonify({"success": True, "is_active": new_state})


@app.route("/admin/delete_user", methods=["POST"])
@login_required
@admin_required
def admin_delete_user():
    data = _get_json_dict()
    if data is None:
        return jsonify({"success": False, "error": "Payload JSON không hợp lệ"}), 400
    raw_user_id = data.get("user_id")
    try:
        user_id = int(raw_user_id)
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "user_id không hợp lệ"}), 400

    if user_id == current_user.id:
        return jsonify({"success": False, "error": "Không thể tự xóa tài khoản của chính mình"}), 403

    conn = get_db_connection()
    row = conn.execute("SELECT id, role, is_active FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"success": False, "error": "Không tìm thấy tài khoản"}), 404

    if row["role"] == "admin" and row["is_active"]:
        active_admins = conn.execute(
            "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1"
        ).fetchone()[0]
        if active_admins <= 1:
            conn.close()
            return jsonify({"success": False, "error": "Không thể xóa admin cuối cùng"}), 403

    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()
    return jsonify({"success": True})


# ── Existing routes (preserved, now @login_required) ─────────────────────────

@app.route("/")
def index():
    if not current_user.is_authenticated:
        return redirect(url_for("login"))

    if current_user.role == "admin":
        conn = get_db_connection()
        users = conn.execute(
            "SELECT id, username, role, is_active, created_at, created_by FROM users ORDER BY id ASC"
        ).fetchall()
        conn.close()
        return render_template("checkcmt.html", users=users)
    return render_template("index.html", users=[])


@app.route("/check", methods=["POST"])
@login_required
def check():
    data = _get_json_dict()
    if data is None:
        return jsonify({"error": "Payload JSON không hợp lệ"}), 400
    urls_raw = data.get("url", "")
    if not isinstance(urls_raw, str):
        return jsonify({"error": "Trường url không hợp lệ"}), 400
    urls_raw = urls_raw.strip()
    batch_mode = bool(data.get("batch", False))

    if not urls_raw:
        return jsonify({"error": "Vui lòng nhập link"}), 400

    url_list = [u.strip() for u in urls_raw.splitlines() if u.strip()]
    if not url_list:
        return jsonify({"error": "Vui lòng nhập link"}), 400
    if len(url_list) > MAX_BATCH_URLS:
        return jsonify({"error": f"Tối đa {MAX_BATCH_URLS} link mỗi lần kiểm tra"}), 400

    def _check_one(url, worker_index=0):
        for attempt in range(MAX_RETRY_ATTEMPTS):
            try:
                cookie = get_cookie_for_worker(worker_index + attempt) or get_best_cookie()
                if attempt > 0:
                    request_cookie_refill()
                result = check_comment(url, fixed_cookie=cookie, worker_index=worker_index)
                result["url"] = url
                if not _is_empty_result(result):
                    return result
                if attempt == MAX_RETRY_ATTEMPTS - 1:
                    return result
            except Exception:
                if attempt == MAX_RETRY_ATTEMPTS - 1:
                    return _fallback_result(url)
        return _fallback_result(url)

    if not batch_mode and len(url_list) == 1:
        try:
            result = _check_one(url_list[0], 0)
        except Exception:
            result = _fallback_result(url_list[0])
        result = _set_status(result)
        # Save to history
        conn = get_db_connection()
        conn.execute(
            "INSERT INTO check_history (user_id, url, result, status, checked_at) VALUES (?, ?, ?, ?, ?)",
            (current_user.id, url_list[0], result.get("noi_dung", ""), result.get("trang_thai", ""), datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        )
        conn.commit()
        conn.close()
        return jsonify(result)

    results = []
    so_hien = 0
    so_an = 0
    with ThreadPoolExecutor(max_workers=MAX_THREADS) as executor:
        future_to_meta = {
            executor.submit(_check_one, url, idx): (url, idx)
            for idx, url in enumerate(url_list)
        }
        for future in as_completed(future_to_meta):
            source_url, _ = future_to_meta[future]
            try:
                r = future.result()
            except Exception:
                r = _fallback_result(source_url)
            r = _set_status(r)
            if r["trang_thai"] == "Hiện":
                so_hien += 1
            else:
                so_an += 1
            results.append(r)

    # Save batch to history
    conn = get_db_connection()
    for r in results:
        conn.execute(
            "INSERT INTO check_history (user_id, url, result, status, checked_at) VALUES (?, ?, ?, ?, ?)",
            (current_user.id, r.get("url", ""), r.get("noi_dung", ""), r.get("trang_thai", ""), datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        )
    conn.commit()
    conn.close()

    return jsonify({
        "results": results,
        "stats": {
            "hien": so_hien,
            "an": so_an,
            "tong": len(results),
        },
    })


@app.route("/api/history", methods=["GET"])
@login_required
def api_history():
    """Get check history grouped by session for current user"""
    from_date = request.args.get("from_date", "")
    to_date = request.args.get("to_date", "")

    conn = get_db_connection()
    query = """
        SELECT session_id,
               COUNT(*) as total,
               SUM(CASE WHEN status = 'Hiện' THEN 1 ELSE 0 END) as hien_count,
               SUM(CASE WHEN status = 'Ẩn' THEN 1 ELSE 0 END) as an_count,
               MIN(checked_at) as checked_at
        FROM check_history
        WHERE user_id = ?
    """
    params = [current_user.id]

    if from_date:
        query += " AND checked_at >= ?"
        params.append(from_date + " 00:00:00")
    if to_date:
        query += " AND checked_at <= ?"
        params.append(to_date + " 23:59:59")

    query += " GROUP BY session_id ORDER BY checked_at DESC LIMIT 100"
    rows = conn.execute(query, params).fetchall()
    conn.close()

    # Filter out empty session_ids
    sessions = [dict(row) for row in rows if row["session_id"]]
    return jsonify({"sessions": sessions})


@app.route("/api/history/details/<session_id>", methods=["GET"])
@login_required
def api_history_details(session_id):
    """Get details of a specific check session"""
    conn = get_db_connection()
    rows = conn.execute(
        "SELECT * FROM check_history WHERE session_id = ? AND user_id = ? ORDER BY id",
        (session_id, current_user.id)
    ).fetchall()
    conn.close()
    return jsonify({"details": [dict(row) for row in rows]})


@app.route("/api/admin/stats", methods=["GET"])
@login_required
@admin_required
def api_admin_stats():
    """Get check sessions for admin with optional user filter"""
    from_date = request.args.get("from_date", "")
    to_date = request.args.get("to_date", "")
    user_id = request.args.get("user_id", "")

    conn = get_db_connection()
    query = """
        SELECT h.session_id, u.username, u.id as user_id,
               COUNT(*) as total,
               SUM(CASE WHEN h.status = 'Hiện' THEN 1 ELSE 0 END) as hien_count,
               SUM(CASE WHEN h.status = 'Ẩn' THEN 1 ELSE 0 END) as an_count,
               MIN(h.checked_at) as checked_at
        FROM check_history h
        JOIN users u ON h.user_id = u.id
        WHERE 1=1
    """
    params = []

    if user_id:
        query += " AND h.user_id = ?"
        params.append(int(user_id))
    if from_date:
        query += " AND h.checked_at >= ?"
        params.append(from_date + " 00:00:00")
    if to_date:
        query += " AND h.checked_at <= ?"
        params.append(to_date + " 23:59:59")

    query += " GROUP BY h.session_id ORDER BY checked_at DESC LIMIT 200"
    rows = conn.execute(query, params).fetchall()

    sessions = []
    for row in rows:
        if not row["session_id"]:
            continue
        session = dict(row)
        sessions.append(session)

    conn.close()
    return jsonify({"sessions": sessions})


@app.route("/api/admin/stats/summary", methods=["GET"])
@login_required
@admin_required
def api_admin_stats_summary():
    """Get total money summary per user"""
    from_date = request.args.get("from_date", "")
    to_date = request.args.get("to_date", "")
    user_id = request.args.get("user_id", "")
    price = get_price_per_hien()

    conn = get_db_connection()
    query = """
        SELECT u.id, u.username,
               SUM(CASE WHEN h.status = 'Hiện' THEN 1 ELSE 0 END) as total_hien
        FROM users u
        LEFT JOIN check_history h ON u.id = h.user_id AND h.session_id != '' AND h.session_id IS NOT NULL
        WHERE 1=1
    """
    params = []

    if user_id:
        query += " AND u.id = ?"
        params.append(int(user_id))
    if from_date:
        query += " AND h.checked_at >= ?"
        params.append(from_date + " 00:00:00")
    if to_date:
        query += " AND h.checked_at <= ?"
        params.append(to_date + " 23:59:59")

    query += " GROUP BY u.id ORDER BY total_hien DESC"
    rows = conn.execute(query, params).fetchall()
    conn.close()

    users_summary = []
    grand_total = 0
    for row in rows:
        total_hien = row["total_hien"] or 0
        money = total_hien * price
        grand_total += money

        display_name = row["username"]

        users_summary.append({
            "id": row["id"],
            "username": display_name,
            "total_hien": total_hien,
            "money": int(money)
        })

    return jsonify({
        "users": users_summary,
        "grand_total": int(grand_total),
        "price": price
    })


@app.route("/api/admin/history/details/<session_id>", methods=["GET"])
@login_required
@admin_required
def api_admin_history_details(session_id):
    """Get details of a specific check session for admin"""
    conn = get_db_connection()
    rows = conn.execute(
        "SELECT * FROM check_history WHERE session_id = ? ORDER BY id",
        (session_id,)
    ).fetchall()
    conn.close()
    return jsonify({"details": [dict(row) for row in rows]})


@app.route("/api/admin/history/delete/<session_id>", methods=["DELETE"])
@login_required
@admin_required
def api_admin_delete_session(session_id):
    """Delete a specific check session"""
    conn = get_db_connection()
    conn.execute("DELETE FROM check_history WHERE session_id = ?", (session_id,))
    conn.commit()
    conn.close()
    return jsonify({"success": True})


@app.route("/api/admin/history/delete-bulk", methods=["DELETE"])
@login_required
@admin_required
def api_admin_delete_bulk():
    """Delete multiple check sessions"""
    data = _get_json_dict()
    if data is None:
        return jsonify({"success": False, "error": "Payload JSON không hợp lệ"}), 400
    session_ids = data.get("session_ids", [])
    if not isinstance(session_ids, list) or not session_ids or len(session_ids) > 500 or not all(isinstance(s, str) and s for s in session_ids):
        return jsonify({"success": False, "error": "Danh sách session_id không hợp lệ"}), 400

    conn = get_db_connection()
    placeholders = ",".join("?" * len(session_ids))
    conn.execute(f"DELETE FROM check_history WHERE session_id IN ({placeholders})", session_ids)
    conn.commit()
    conn.close()
    return jsonify({"success": True})


@app.route("/api/admin/settings/price", methods=["GET"])
@login_required
@admin_required
def api_get_price():
    """Get current price per hien"""
    return jsonify({"price": get_price_per_hien()})


@app.route("/api/admin/settings/price", methods=["POST"])
@login_required
@admin_required
def api_set_price():
    """Set price per hien"""
    data = request.get_json() or {}
    price = data.get("price")
    try:
        price = float(price)
        if price < 0:
            return jsonify({"success": False, "error": "Giá không được âm"}), 400
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "Giá không hợp lệ"}), 400

    conn = get_db_connection()
    conn.execute("UPDATE settings SET value = ? WHERE key = 'price_per_hien'", (str(price),))
    conn.commit()
    conn.close()
    return jsonify({"success": True, "price": price})


@app.route("/api/admin/settings/bot-token", methods=["GET"])
@login_required
@admin_required
def api_get_bot_token():
    """Get current bot token"""
    return jsonify({"bot_token": get_bot_token()})


@app.route("/api/admin/settings/bot-token", methods=["POST"])
@login_required
@admin_required
def api_set_bot_token():
    """Set bot token"""
    data = request.get_json() or {}
    bot_token = data.get("bot_token", "").strip()
    if not bot_token:
        return jsonify({"success": False, "error": "Token không được để trống"}), 400

    conn = get_db_connection()
    # Check if key exists
    existing = conn.execute("SELECT key FROM settings WHERE key = 'bot_token'").fetchone()
    if existing:
        conn.execute("UPDATE settings SET value = ? WHERE key = 'bot_token'", (bot_token,))
    else:
        conn.execute("INSERT INTO settings (key, value) VALUES ('bot_token', ?)", (bot_token,))
    conn.commit()
    conn.close()
    return jsonify({"success": True})


@app.route("/sentlink", methods=["POST"])
@login_required
def sentlink():
    data = _get_json_dict()
    if data is None:
        return jsonify({"error": "Payload JSON không hợp lệ"}), 400
    urls_raw = data.get("url", "")
    if not isinstance(urls_raw, str):
        return jsonify({"error": "Trường url không hợp lệ"}), 400
    urls_raw = urls_raw.strip()
    if not urls_raw:
        return jsonify({"error": "Vui lòng nhập link"}), 400

    url_list = [u.strip() for u in urls_raw.splitlines() if u.strip()]
    if not url_list:
        return jsonify({"error": "Vui lòng nhập link"}), 400
    if len(url_list) > MAX_BATCH_URLS:
        return jsonify({"error": f"Tối đa {MAX_BATCH_URLS} link mỗi lần kiểm tra"}), 400

    def _check_one(url, worker_index=0):
        for attempt in range(5):
            try:
                cookie = get_cookie_for_worker(worker_index + attempt) or get_best_cookie()
                result = check_comment(url, fixed_cookie=cookie, worker_index=worker_index)
                result["url"] = url
                if not _is_empty_result(result):
                    return result
            except Exception:
                pass
        return _fallback_result(url)

    results = []
    so_hien = 0
    so_an = 0
    with ThreadPoolExecutor(max_workers=MAX_THREADS) as executor:
        future_to_meta = {
            executor.submit(_check_one, url, idx): (url, idx)
            for idx, url in enumerate(url_list)
        }
        for future in as_completed(future_to_meta):
            source_url, _ = future_to_meta[future]
            try:
                r = future.result()
            except Exception:
                r = _fallback_result(source_url)
            r = _set_status(r)
            if r["trang_thai"] == "Hiện":
                so_hien += 1
            else:
                so_an += 1
            results.append(r)

    # Save batch to history with session_id
    import uuid
    session_id = data.get("session_id") or str(uuid.uuid4())[:8]
    conn = get_db_connection()
    for r in results:
        conn.execute(
            "INSERT INTO check_history (user_id, session_id, url, result, status, checked_at, comment_time) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (current_user.id, session_id, r.get("url", ""), r.get("noi_dung", r.get("comment_content", "")), r.get("trang_thai", ""), datetime.now().strftime("%Y-%m-%d %H:%M:%S"), r.get("comment_created_time", ""))
        )
    conn.commit()
    conn.close()

    return jsonify({
        "results": results,
        "stats": {
            "hien": so_hien,
            "an": so_an,
            "tong": len(results),
        },
    })


@app.route("/check-batch", methods=["POST"])
@login_required
def check_batch():
    data = _get_json_dict()
    if data is None:
        return jsonify({"error": "Payload JSON không hợp lệ"}), 400
    urls_raw = data.get("url", "")
    if not isinstance(urls_raw, str):
        return jsonify({"error": "Trường url không hợp lệ"}), 400
    urls_raw = urls_raw.strip()
    if not urls_raw:
        return jsonify({"error": "Vui lòng nhập link"}), 400

    url_list = [u.strip() for u in urls_raw.splitlines() if u.strip()]
    if not url_list:
        return jsonify({"error": "Vui lòng nhập link"}), 400
    if len(url_list) > MAX_BATCH_URLS:
        return jsonify({"error": f"Tối đa {MAX_BATCH_URLS} link mỗi lần kiểm tra"}), 400

    def _check_one(url, worker_index=0):
        for attempt in range(MAX_RETRY_ATTEMPTS):
            try:
                cookie = get_cookie_for_worker(worker_index + attempt) or get_best_cookie()
                if attempt > 0:
                    request_cookie_refill()
                result = check_comment(url, fixed_cookie=cookie, worker_index=worker_index)
                result["url"] = url
                if not _is_empty_result(result):
                    return result
                if attempt == MAX_RETRY_ATTEMPTS - 1:
                    return result
            except Exception:
                if attempt == MAX_RETRY_ATTEMPTS - 1:
                    return _fallback_result(url)
        return _fallback_result(url)

    if len(url_list) == 1:
        try:
            result = _check_one(url_list[0], 0)
        except Exception:
            result = _fallback_result(url_list[0])
        result = _set_status(result)
        return jsonify({"results": [result], "stats": {"hien": 1 if result["trang_thai"] == "Hiện" else 0, "an": 1 if result["trang_thai"] == "Ẩn" else 0, "tong": 1}})

    total = len(url_list)

    def sse_stream():
        so_hien = 0
        so_an = 0
        results = []
        import json as _json

        yield f"data: PROGRESS:0/{total}\n\n".encode()

        for idx, single_url in enumerate(url_list):
            try:
                r = _check_one(single_url, idx)
            except Exception:
                r = _fallback_result(single_url)

            r = _set_status(r)
            if r["trang_thai"] == "Hiện":
                so_hien += 1
            else:
                so_an += 1

            results.append(r)
            row_json = _json.dumps(r, ensure_ascii=False)
            yield f"data: ROW:{row_json}\n\n".encode()
            yield f"data: PROGRESS:{len(results)}/{total}\n\n".encode()

        yield f"data: DONE\n\n".encode()
        yield f"data: RESULT:{_json.dumps({'results': results, 'stats': {'hien': so_hien, 'an': so_an, 'tong': total}}, ensure_ascii=False)}\n\n".encode()

    from flask import Response
    resp = Response(sse_stream(), mimetype="text/event-stream")
    resp.headers["X-Accel-Buffering"] = "no"
    resp.headers["Cache-Control"] = "no-cache"
    resp.headers["Connection"] = "keep-alive"
    resp.headers["Transfer-Encoding"] = "chunked"
    return resp


# ── Existing helpers (preserved) ─────────────────────────────────────────────

def _set_status(result):
    cmt_time = str(result.get("comment_created_time") or "").strip().lower()
    result["trang_thai"] = "Hiện" if cmt_time and cmt_time not in ("không có", "none", "null") else "Ẩn"
    return result


def _fallback_result(url, message="Lỗi kết nối"):
    return {
        "url": url,
        "href": None,
        "comment_created_time": None,
        "count": 0,
        "error": message,
        "creation_time": None,
        "comment_content": None,
        "like_count": 0,
        "share_count": 0,
        "cmt_count": 0,
        "total_score": 0,
        "source_dialect": None,
    }


# ── Startup ──────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    if not app.secret_key:
        if os.getenv("CHECKV1_ALLOW_DEV") == "1":
            app.secret_key = os.urandom(32)
        else:
            raise RuntimeError("CHECKV1_SECRET_KEY or SECRET_KEY must be set.")
    init_db()
    create_default_admin()
    bootstrap_cookie_pool()
    start_cookie_manager()
    app.run(host=os.getenv("CHECKV1_HOST", "127.0.0.1"), port=int(os.getenv("CHECKV1_PORT", "5005")), threaded=True)
