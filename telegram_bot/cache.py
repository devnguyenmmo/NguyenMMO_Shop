"""Cache trong bộ nhớ cho dữ liệu đọc nhiều (danh mục/sản phẩm).

Xóa ngay khi bất kỳ commit nào (web hoặc bot) đụng tới dữ liệu catalog; TTL ngắn
là lớp an toàn khi một tiến trình khác (vd. chạy local cùng DB) ghi dữ liệu.
"""

import threading
import time

from sqlalchemy import event
from sqlalchemy.orm import Session

_lock = threading.Lock()
_store = {}


def get(key, ttl, builder):
    now = time.monotonic()
    hit = _store.get(key)
    if hit and hit[0] > now:
        return hit[1]
    value = builder()
    with _lock:
        _store[key] = (now + ttl, value)
    return value


def drop(key):
    _store.pop(key, None)


def clear():
    with _lock:
        _store.clear()


def install_invalidation(rules):
    """rules: [(classes, keys, predicate|None)]. Sau commit chỉ xóa các khóa cache liên quan.

    Mua hàng thường (đụng Product/AccountItem/Order) không xóa cache giảm giá, v.v.
    """
    rules = [(tuple(classes), tuple(keys), pred) for classes, keys, pred in rules]

    @event.listens_for(Session, 'after_flush')
    def _mark(session, _ctx):
        dirty = session.info.setdefault('tg_dirty', set())
        for obj in (*session.new, *session.dirty, *session.deleted):
            for classes, keys, pred in rules:
                if isinstance(obj, classes) and (pred is None or pred(obj)):
                    dirty.update(keys)

    @event.listens_for(Session, 'after_commit')
    def _commit(session):
        dirty = session.info.pop('tg_dirty', None)
        if dirty:
            with _lock:
                for key in dirty:
                    _store.pop(key, None)

    @event.listens_for(Session, 'after_rollback')
    def _rollback(session):
        session.info.pop('tg_dirty', None)
