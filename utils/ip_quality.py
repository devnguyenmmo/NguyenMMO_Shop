# -*- coding: utf-8 -*-
"""
Helper đọc/ghi checkip.txt và phân loại IP GOOD/BAD/TRIAL.
Dùng chung cho admin route và API.

Tối ưu I/O & an toàn đồng thời:
- Cache snapshot theo (st_mtime_ns, st_size, st_ino) dưới _file_lock (RLock).
- remove_uid_from_file bỏ qua O(1) khi uid không tồn tại; khi cần xóa sẽ ghi file tạm và os.replace nguyên tử.
- append_record kiểm tra chống line injection (|, \\r, \\n), giới hạn kích thước file và cập nhật cache tăng dần.
- append_to_checkip nén file lười (lazy compaction) khi số bản ghi trùng cũ đạt ngưỡng.
"""
import os
import tempfile
import threading
from collections import defaultdict

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
CHECKIP_FILE = os.path.join(BASE_DIR, 'checkip.txt')
CHECKIP_MAX_BYTES = 20 * 1024 * 1024
COMPACT_STALE_THRESHOLD = 500

_file_lock = threading.RLock()
_CACHE = {}


class _Snapshot:
    __slots__ = ('sig', 'dedup', 'no_uid', 'stats', 'data_lines', 'stale_dups')

    def __init__(self, sig=None, dedup=None, no_uid=None, stats=None, data_lines=0, stale_dups=0):
        self.sig = sig
        self.dedup = {} if dedup is None else dedup
        self.no_uid = [] if no_uid is None else no_uid
        self.stats = {} if stats is None else stats
        self.data_lines = data_lines
        self.stale_dups = stale_dups


def _resolve_path(file_path=None):
    return os.path.abspath(os.fspath(file_path or CHECKIP_FILE))


def _stat_sig(st):
    return (st.st_mtime_ns, st.st_size, st.st_ino)


def _adjust_stat(stats, ip, status, delta):
    bucket = stats.get(ip)
    if bucket is None:
        if delta <= 0:
            return
        bucket = {'live': 0, 'die': 0}
        stats[ip] = bucket
    key = 'live' if status == 'LIVE' else 'die'
    bucket[key] = max(0, bucket[key] + delta)
    if bucket['live'] == 0 and bucket['die'] == 0:
        stats.pop(ip, None)


def _parse_lines_into_snapshot(lines_iter, sig=None):
    dedup = {}
    no_uid = []
    stats = {}
    data_lines = 0
    stale_dups = 0

    for raw in lines_iter:
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        data_lines += 1
        parts = [p.strip() for p in line.split('|')]
        if len(parts) != 3:
            continue
        ip, uid, status = parts
        status = status.upper()
        if not ip or len(ip) > 45 or status not in {'LIVE', 'DIE'}:
            continue
        uid_val = uid or None
        rec = {'ip': ip, 'uid': uid_val, 'status': status}
        if uid_val:
            prev = dedup.get(uid_val)
            if prev is not None:
                stale_dups += 1
                _adjust_stat(stats, prev['ip'], prev['status'], -1)
            dedup[uid_val] = rec
        else:
            no_uid.append(rec)
        _adjust_stat(stats, ip, status, 1)

    return _Snapshot(
        sig=sig,
        dedup=dedup,
        no_uid=no_uid,
        stats=stats,
        data_lines=data_lines,
        stale_dups=stale_dups,
    )


def _get_snapshot_locked(abspath):
    try:
        st = os.stat(abspath)
    except FileNotFoundError:
        _CACHE.pop(abspath, None)
        return _Snapshot()

    sig = _stat_sig(st)
    cached = _CACHE.get(abspath)
    if cached is not None and cached.sig == sig:
        return cached

    with open(abspath, 'r', encoding='utf-8-sig', errors='ignore') as f:
        snap = _parse_lines_into_snapshot(f, sig=sig)
    _CACHE[abspath] = snap
    return snap


def _atomic_write_lines_locked(abspath, lines_iter):
    parent = os.path.dirname(abspath) or '.'
    os.makedirs(parent, exist_ok=True)
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode='w',
            encoding='utf-8',
            dir=parent,
            prefix='.checkip_',
            suffix='.tmp',
            delete=False,
        ) as tmp:
            tmp_path = tmp.name
            tmp.writelines(lines_iter)
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp_path, abspath)
        tmp_path = None
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _compact_locked(abspath, snap):
    lines = [
        f"{rec['ip']}|{rec['uid']}|{rec['status']}\n"
        for rec in snap.dedup.values()
    ] + [
        f"{rec['ip']}||{rec['status']}\n"
        for rec in snap.no_uid
    ]
    _atomic_write_lines_locked(abspath, lines)
    snap.data_lines = len(lines)
    snap.stale_dups = 0
    snap.sig = _stat_sig(os.stat(abspath))
    _CACHE[abspath] = snap


def parse_checkip(file_path=None):
    """Đọc checkip.txt -> list of dict đã khử trùng uid (giữ dòng cuối)."""
    abspath = _resolve_path(file_path)
    with _file_lock:
        snap = _get_snapshot_locked(abspath)
        return [dict(r) for r in snap.dedup.values()] + [dict(r) for r in snap.no_uid]


def get_ip_stats_from_file(file_path=None):
    """Gom theo IP -> {ip: {'live': int, 'die': int}}."""
    abspath = _resolve_path(file_path)
    with _file_lock:
        snap = _get_snapshot_locked(abspath)
        stats = defaultdict(lambda: {'live': 0, 'die': 0})
        for ip, counts in snap.stats.items():
            stats[ip] = {'live': counts['live'], 'die': counts['die']}
        return stats


def count_data_lines(file_path=None):
    """Đếm số dòng dữ liệu hợp lệ trong checkip.txt (bỏ dòng trống/comment)."""
    abspath = _resolve_path(file_path)
    with _file_lock:
        return _get_snapshot_locked(abspath).data_lines


def classify_ip(live, die, trial_samples, good_rate_percent):
    """Phân loại 1 IP: GOOD/BAD/TRIAL."""
    total = int(live or 0) + int(die or 0)
    good_rate = good_rate_percent / 100.0
    if total < trial_samples:
        return 'TRIAL'
    live_rate = (int(live or 0) / total) if total > 0 else 0.0
    return 'GOOD' if live_rate > good_rate else 'BAD'


def compute_ip_quality_stats(trial_samples, good_rate_percent, file_path=None):
    """Tính thống kê tổng: bao nhiêu IP GOOD/BAD/TRIAL."""
    abspath = _resolve_path(file_path)
    with _file_lock:
        snap = _get_snapshot_locked(abspath)
        good = bad = trial = 0
        for counts in snap.stats.values():
            result = classify_ip(counts['live'], counts['die'], trial_samples, good_rate_percent)
            if result == 'GOOD':
                good += 1
            elif result == 'BAD':
                bad += 1
            else:
                trial += 1
        return {
            'data_lines': snap.data_lines,
            'total_ips': len(snap.stats),
            'good': good,
            'bad': bad,
            'trial': trial,
        }


def check_ip_from_file(ip, trial_samples, good_rate_percent, enabled=True, file_path=None):
    """Check 1 IP cụ thể -> dict kết quả (dùng cho API /api/ip-quality/check)."""
    abspath = _resolve_path(file_path)
    with _file_lock:
        snap = _get_snapshot_locked(abspath)
        counts = snap.stats.get(ip)
        live = counts['live'] if counts else 0
        die = counts['die'] if counts else 0
    total = live + die

    if enabled:
        result = classify_ip(live, die, trial_samples, good_rate_percent)
    else:
        result = 'TRIAL'

    live_rate = (live / total) if total > 0 else 0.0
    return {
        'ip': ip,
        'enabled': enabled,
        'result': result,
        'live': live,
        'die': die,
        'total': total,
        'live_rate': live_rate,
        'trial_samples': trial_samples,
        'good_rate_percent': good_rate_percent,
    }


def remove_uid_from_file(uid, file_path=None):
    """Xóa tất cả dòng có uid khỏi checkip.txt (thread-safe, O(1) bỏ qua nếu uid không tồn tại)."""
    if not uid:
        return
    uid_clean = str(uid).strip()
    if not uid_clean:
        return
    abspath = _resolve_path(file_path)
    with _file_lock:
        if not os.path.exists(abspath):
            _CACHE.pop(abspath, None)
            return
        snap = _get_snapshot_locked(abspath)
        if uid_clean not in snap.dedup:
            return
        with open(abspath, 'r', encoding='utf-8-sig', errors='ignore') as f:
            lines = f.readlines()
        filtered = []
        for line in lines:
            parts = [p.strip() for p in line.strip().split('|')]
            if len(parts) == 3 and parts[1] == uid_clean:
                continue
            filtered.append(line)
        _atomic_write_lines_locked(abspath, filtered)
        sig = _stat_sig(os.stat(abspath))
        _CACHE[abspath] = _parse_lines_into_snapshot(filtered, sig=sig)


def _max_file_bytes():
    raw = os.environ.get('CHECKIP_MAX_BYTES')
    if raw:
        try:
            val = int(raw)
            if val > 0:
                return val
        except ValueError:
            pass
    return CHECKIP_MAX_BYTES


def append_record(ip, uid, status, file_path=None):
    """Ghi 1 dòng ip|uid|status vào checkip.txt (chỉ append, cập nhật cache tăng dần)."""
    ip_str = '' if ip is None else str(ip).strip()
    if (
        not ip_str
        or len(ip_str) > 45
        or ip_str.startswith('#')
        or any(ch in ip_str for ch in ('|', '\r', '\n'))
    ):
        raise ValueError('Invalid IP record value')

    uid_str = '' if uid is None else str(uid).strip()
    if any(ch in uid_str for ch in ('|', '\r', '\n')):
        raise ValueError('Invalid UID record value')

    status_str = ('' if status is None else str(status)).strip().upper()
    if status_str not in {'LIVE', 'DIE'}:
        raise ValueError('Status must be LIVE or DIE')

    abspath = _resolve_path(file_path)
    new_line = f'{ip_str}|{uid_str}|{status_str}\n'
    max_bytes = _max_file_bytes()

    with _file_lock:
        parent = os.path.dirname(abspath)
        if parent:
            os.makedirs(parent, exist_ok=True)
        snap = _get_snapshot_locked(abspath)

        needs_leading_newline = False
        if os.path.exists(abspath):
            size = os.path.getsize(abspath)
            if size + len(new_line.encode('utf-8')) > max_bytes:
                if snap.stale_dups > 0:
                    _compact_locked(abspath, snap)
                    size = os.path.getsize(abspath)
                if size + len(new_line.encode('utf-8')) > max_bytes:
                    raise ValueError('checkip.txt maximum file size exceeded')
            if size > 0:
                with open(abspath, 'rb') as bf:
                    bf.seek(-1, os.SEEK_END)
                    needs_leading_newline = bf.read(1) != b'\n'

        with open(abspath, 'a', encoding='utf-8') as f:
            if needs_leading_newline:
                f.write('\n')
            f.write(new_line)
            f.flush()

        uid_val = uid_str or None
        rec = {'ip': ip_str, 'uid': uid_val, 'status': status_str}
        if uid_val:
            prev = snap.dedup.get(uid_val)
            if prev is not None:
                snap.stale_dups += 1
                _adjust_stat(snap.stats, prev['ip'], prev['status'], -1)
            snap.dedup[uid_val] = rec
        else:
            snap.no_uid.append(rec)
        _adjust_stat(snap.stats, ip_str, status_str, 1)
        snap.data_lines += 1
        snap.sig = _stat_sig(os.stat(abspath))
        _CACHE[abspath] = snap


def append_to_checkip(ip, uid, status, file_path=None):
    """Ghi 1 dòng vào checkip.txt và nén file lười khi tích lũy đủ bản ghi trùng cũ."""
    abspath = _resolve_path(file_path)
    with _file_lock:
        append_record(ip, uid, status, file_path=abspath)
        snap = _get_snapshot_locked(abspath)
        if snap.stale_dups >= COMPACT_STALE_THRESHOLD:
            _compact_locked(abspath, snap)


# Alias cho API import
load_ip_stats = get_ip_stats_from_file
