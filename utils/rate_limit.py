"""Giới hạn tần suất request theo IP (chống DoS tầng ứng dụng), không cần dependency.

Dùng bộ đếm cửa sổ cố định: mỗi (nhóm, IP) chỉ giữ [window_start, count, expires_at]
trong OrderedDict có giới hạn MAX_KEYS. Khi đầy sẽ dọn các cửa sổ đã hết hạn
(theo đúng expires_at của từng bucket) và nếu vẫn đầy sẽ loại bỏ các key cũ nhất
(LRU) để key hợp lệ mới không bao giờ bị từ chối oan (tránh self-DoS).

Lưu ý: bộ đếm nằm trong bộ nhớ của từng tiến trình (Render đang chạy 1 worker).
DDoS tầng mạng/băng thông phải chặn ở edge (Cloudflare WAF / Rate limiting rules).
"""
from collections import OrderedDict
import heapq
import math
import os
import threading
import time

from flask import current_app, has_app_context

MAX_KEYS = 100_000
_FALSY = {'0', 'false', 'no', 'off'}


def is_rate_limit_enabled():
    """Kiểm tra rate limiter có đang bật hay không (app.config ưu tiên hơn env)."""
    if has_app_context() and 'RATE_LIMIT_ENABLED' in current_app.config:
        val = current_app.config['RATE_LIMIT_ENABLED']
        if val is not None:
            if isinstance(val, str):
                return val.strip().lower() not in _FALSY
            return bool(val)
    env_val = os.environ.get('RATE_LIMIT_ENABLED', '1')
    return env_val.strip().lower() not in _FALSY


def rate_limit_headers(limit, remaining, retry_after=0, reset_after=0):
    """Tạo header chuẩn cho response rate limit (bao gồm Retry-After khi bị chặn)."""
    headers = {
        'X-RateLimit-Limit': str(max(0, int(limit))),
        'X-RateLimit-Remaining': str(max(0, int(remaining))),
    }
    if reset_after and reset_after > 0:
        headers['X-RateLimit-Reset'] = str(int(math.ceil(reset_after)))
    if retry_after and retry_after > 0:
        headers['Retry-After'] = str(int(math.ceil(retry_after)))
    return headers


class FixedWindowLimiter:
    def __init__(self, max_keys=MAX_KEYS):
        self._buckets = OrderedDict()
        self._expiry_heap = []
        self._seq = 0
        self._lock = threading.Lock()
        self._max_keys = max(1, int(max_keys))
        self._last_sweep = 0.0

    def _compact_heap_locked(self):
        self._expiry_heap = [(b[2], b[3], k) for k, b in self._buckets.items()]
        heapq.heapify(self._expiry_heap)

    def _evict_expired_from_heap_locked(self, now):
        while self._expiry_heap and self._expiry_heap[0][0] <= now:
            _, seq, h_key = heapq.heappop(self._expiry_heap)
            bucket = self._buckets.get(h_key)
            if bucket is not None and bucket[3] == seq and bucket[2] <= now:
                del self._buckets[h_key]
        if len(self._expiry_heap) > max(1024, 4 * len(self._buckets)):
            self._compact_heap_locked()

    def _hit_locked(self, key, limit, window, now):
        """Thực thi logic fixed-window dưới lock. Trả về (allowed, retry_after, remaining, reset_after)."""
        if limit <= 0:
            retry = max(1, int(math.ceil(window))) if window > 0 else 1
            return False, retry, 0, retry
        if window <= 0:
            return True, 0, int(limit), 0

        max_retry = max(1, int(math.ceil(window)))
        bucket = self._buckets.get(key)
        if bucket is not None:
            if 0 <= now - bucket[0] < window:
                self._buckets.move_to_end(key)
                new_exp = max(bucket[2], bucket[0] + window)
                if new_exp != bucket[2]:
                    self._seq += 1
                    bucket[2] = new_exp
                    bucket[3] = self._seq
                    heapq.heappush(self._expiry_heap, (new_exp, self._seq, key))
                raw_reset = int(math.ceil(bucket[0] + window - now))
                reset_after = max(1, min(max_retry, raw_reset))
                if bucket[1] >= limit:
                    return False, reset_after, 0, reset_after
                bucket[1] += 1
                return True, 0, max(0, int(limit) - bucket[1]), reset_after
            # Cửa sổ cũ đã hết hạn hoặc đồng hồ now lùi về trước bucket[0]: reset in-place và cập nhật LRU + heap.
            self._seq += 1
            exp = now + window
            bucket[0] = now
            bucket[1] = 1
            bucket[2] = exp
            bucket[3] = self._seq
            self._buckets.move_to_end(key)
            heapq.heappush(self._expiry_heap, (exp, self._seq, key))
            if len(self._expiry_heap) > max(1024, 4 * len(self._buckets)):
                self._compact_heap_locked()
            return True, 0, max(0, int(limit) - 1), max_retry

        # Key mới: luôn evict hết các bucket đã hết hạn (bất kỳ vị trí nào) trước khi loại LRU.
        if len(self._buckets) >= self._max_keys:
            if now - self._last_sweep >= 1.0 or now < self._last_sweep:
                self._last_sweep = now
            self._evict_expired_from_heap_locked(now)
            while self._buckets and len(self._buckets) >= self._max_keys:
                self._buckets.popitem(last=False)

        self._seq += 1
        exp = now + window
        self._buckets[key] = [now, 1, exp, self._seq]
        heapq.heappush(self._expiry_heap, (exp, self._seq, key))
        if len(self._expiry_heap) > max(1024, 4 * len(self._buckets)):
            self._compact_heap_locked()
        return True, 0, max(0, int(limit) - 1), max_retry

    def hit(self, key, limit, window, now=None):
        """Ghi nhận 1 request. Trả về (được_phép, số_giây_chờ)."""
        now_val = time.monotonic() if now is None else float(now)
        with self._lock:
            allowed, retry_after, _, _ = self._hit_locked(key, limit, window, now_val)
            return allowed, retry_after

    def hit_with_headers(self, key, limit, window, now=None):
        """Ghi nhận 1 request và trả về (được_phép, số_giây_chờ, headers)."""
        now_val = time.monotonic() if now is None else float(now)
        with self._lock:
            allowed, retry_after, rem, reset_after = self._hit_locked(key, limit, window, now_val)
        return allowed, retry_after, rate_limit_headers(limit, rem, retry_after=retry_after, reset_after=reset_after)

    def remaining(self, key, limit, window, now=None):
        """Trả về số lượt còn lại trong cửa sổ hiện tại mà không tăng bộ đếm."""
        if limit <= 0:
            return 0
        if window <= 0:
            return int(limit)
        now_val = time.monotonic() if now is None else float(now)
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None or now_val < bucket[0] or now_val - bucket[0] >= window:
                return int(limit)
            return max(0, int(limit) - bucket[1])

    def _sweep_locked(self, now):
        self._last_sweep = now
        self._evict_expired_from_heap_locked(now)

    def _sweep(self, now, expire_after=None):
        """Xoá các cửa sổ đã hết hạn."""
        with self._lock:
            if now - self._last_sweep < 1.0 and now >= self._last_sweep:
                return
            if expire_after is None:
                self._sweep_locked(now)
            else:
                self._last_sweep = now
                stale = [k for k, b in self._buckets.items() if now - b[0] >= expire_after]
                for k in stale:
                    del self._buckets[k]
                if stale:
                    self._compact_heap_locked()

    def reset(self):
        with self._lock:
            self._buckets.clear()
            self._expiry_heap.clear()
            self._seq = 0
            self._last_sweep = 0.0


# Preset cho các nhóm endpoint (dùng chung cho RULES và hit(..., bucket=...)).
BUCKETS = {
    'money': (30, 60),
    'register': (10, 3600),
    'auth': (30, 60),
    'uploads': (15, 60),
    'weather': (30, 60),
    'account_time_count': (30, 60),
    'telegram_login': (20, 60),
    'telegram_webhook': (240, 60),
    'telegram': (60, 60),
    'payment_poll': (240, 60),
    # Bulk tool APIs (vd /tools/api/get-cookie-token chạy 1 acc/request với concurrency=3) cần 240 req/phút/IP.
    'tools_api': (240, 60),
    'tools': (60, 60),
    # API đọc thư công khai không cần login: tối đa 100 lượt (1 email/lượt) mỗi phút cho mỗi IP.
    'public_read_mail': (100, 60),
}

_COMMENT_CONSOLE_PATHS = {
    '/start', '/check_tokens', '/save_config', '/stop',
    '/status', '/reset', '/clear_links', '/preview_image',
}

# (tên nhóm, điều kiện theo method/path, số request tối đa, cửa sổ giây).
# Nhóm đầu tiên khớp sẽ được áp dụng (sắp xếp từ cụ thể đến tổng quát), ngoài ra luôn tính thêm giới hạn chung.
RULES = (
    ('money', lambda m, p: m == 'POST' and (
        p.startswith('/api/orders') or p.startswith('/wallet/api/create-qr') or p.startswith('/api/wallet/create-qr')
        or p.startswith('/wallet/deposit')
        or (p.startswith('/products/') and (p.endswith('/buy') or p.endswith('/preorder')))
    ), *BUCKETS['money']),
    ('register', lambda m, p: (
        m == 'POST' and p in ('/auth/register', '/auth/verify-register', '/api/auth/register')
    ) or (m == 'GET' and p == '/auth/resend-otp/register'), *BUCKETS['register']),
    ('auth', lambda m, p: m == 'POST' and (p.startswith('/auth/') or p.startswith('/api/auth/')), *BUCKETS['auth']),
    ('uploads', lambda m, p: m == 'POST' and (p.startswith('/tools/upload-image') or p.startswith('/upload_image')), *BUCKETS['uploads']),
    ('weather', lambda m, p: p.startswith('/api/weather/') or (
        m == 'POST' and (p.startswith('/tools/weather') or p.startswith('/tools/weather-hourly'))
    ), *BUCKETS['weather']),
    ('account_time_count', lambda m, p: p.startswith('/api/products/') and p.endswith('/account-time-count'), *BUCKETS['account_time_count']),
    ('public_read_mail', lambda m, p: m == 'POST' and p == '/api/read-mail', *BUCKETS['public_read_mail']),
    ('telegram_login', lambda m, p: p.startswith('/telegram/login'), *BUCKETS['telegram_login']),
    ('telegram_webhook', lambda m, p: p.startswith('/telegram/webhook/'), *BUCKETS['telegram_webhook']),
    ('telegram', lambda m, p: p.startswith('/telegram/'), *BUCKETS['telegram']),
    # ~26 request/phút mỗi khách đang chờ thanh toán; nới rộng cho nhiều khách chung IP (CGNAT di động).
    ('payment_poll', lambda m, p: p.startswith('/wallet/api/check-') or p.startswith('/api/wallet/confirm-deposit/'), *BUCKETS['payment_poll']),
    ('tools_api', lambda m, p: p.startswith('/tools/api/') or p.startswith('/api/tools/'), *BUCKETS['tools_api']),
    ('tools', lambda m, p: p.startswith('/tools/') or p in _COMMENT_CONSOLE_PATHS, *BUCKETS['tools']),
)
GENERAL_LIMIT = (300, 60)

limiter = FixedWindowLimiter()


def hit(key, limit=None, window=None, *, bucket=None, now=None):
    """Helper dùng chung cho route/blueprint: hỗ trợ truyền trực tiếp (limit, window) hoặc bucket preset."""
    if bucket is not None:
        if bucket not in BUCKETS:
            raise KeyError(f'Unknown rate limit bucket: {bucket}')
        b_limit, b_window = BUCKETS[bucket]
        limit = b_limit if limit is None else limit
        window = b_window if window is None else window
    elif limit is None or window is None:
        raise ValueError('limit and window (or bucket) must be provided')
    if not is_rate_limit_enabled():
        return True, 0
    return limiter.hit(key, limit, window, now=now)


def check_request(ip, method, path):
    """Trả về (được_phép, số_giây_chờ, tên_nhóm_bị_chặn)."""
    if not is_rate_limit_enabled():
        return True, 0, None
    for name, match, limit, window in RULES:
        if match(method, path):
            ok, retry = limiter.hit(f'{name}:{ip}', limit, window)
            if not ok:
                return False, retry, name
            break
    ok, retry = limiter.hit(f'all:{ip}', *GENERAL_LIMIT)
    return ok, retry, None if ok else 'all'
