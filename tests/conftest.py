"""Cô lập trạng thái toàn cục giữa các file test khi chạy full suite.

- Rate-limit login (routes.auth._RATE_BUCKETS) và limiter chống DoS
  (utils.rate_limit.limiter) dùng key theo IP 127.0.0.1 nên cộng dồn qua
  mọi file test trong cùng tiến trình -> login bị chặn (302 về /auth/login).
  Reset trước mỗi test để mỗi test chạy như độc lập.
"""
import pytest


@pytest.fixture(autouse=True)
def _reset_global_rate_limits():
    try:
        from routes.auth import _RATE_BUCKETS
        _RATE_BUCKETS.clear()
    except Exception:
        pass
    try:
        from utils.rate_limit import limiter
        limiter.reset()
    except Exception:
        pass
    yield
    try:
        from routes.auth import _RATE_BUCKETS
        _RATE_BUCKETS.clear()
    except Exception:
        pass
    try:
        from utils.rate_limit import limiter
        limiter.reset()
    except Exception:
        pass
