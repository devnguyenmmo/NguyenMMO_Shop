"""TÄƒng tá»‘c pg8000: cache káº¿t quáº£ convert_paramstyle theo (paramstyle, SQL).

pg8000 (driver Postgres thuáº§n Python) quÃ©t cÃ¢u SQL Tá»ªNG KÃ Tá»° á»Ÿ má»—i láº§n execute Ä‘á»ƒ Ä‘á»•i
placeholder (%s / :name) sang $1..$n. Profile trang /products/<id> cho tháº¥y riÃªng bÆ°á»›c nÃ y
tá»‘n ~1.5ms/cÃ¢u SQL (â‰ˆ20% thá»i gian request). Káº¿t quáº£ quÃ©t chá»‰ phá»¥ thuá»™c (style, SQL), khÃ´ng
phá»¥ thuá»™c giÃ¡ trá»‹ tham sá»‘, nÃªn cache Ä‘Æ°á»£c an toÃ n; giÃ¡ trá»‹ tham sá»‘ váº«n Ä‘Æ°á»£c ghÃ©p má»›i má»—i láº§n
y há»‡t logic gá»‘c (vals = args, hoáº·c tuple(args[p] for p in placeholders)).
"""

from functools import lru_cache

_installed = False
ORIGINAL = None  # hàm gốc của pg8000 (để test so sánh)


class _PlaceholderRecorder(dict):
    """args giáº£: args[name] tráº£ vá» chÃ­nh name -> láº¥y danh sÃ¡ch placeholder tá»« hÃ m gá»‘c."""

    def __getitem__(self, key):
        return key


def install():
    global _installed, ORIGINAL
    if _installed:
        return
    try:
        import pg8000.dbapi as dbapi
        import pg8000.legacy as legacy
    except ImportError:
        return
    original = getattr(dbapi, 'convert_paramstyle', None)
    if original is None or getattr(original, '_shop_cached', False):
        _installed = True
        return

    @lru_cache(maxsize=4096)
    def _scan(style, query):
        recorder = _PlaceholderRecorder()
        sql, vals = original(style, query, recorder)
        if vals is recorder:
            return sql, None  # numeric/qmark/format: truyá»n nguyÃªn args
        return sql, tuple(vals)  # named/pyformat: thá»© tá»± tÃªn placeholder

    def convert_paramstyle(style, query, args):
        if not isinstance(query, str):
            return original(style, query, args)
        sql, placeholders = _scan(style, query)
        if placeholders is None:
            return sql, args
        return sql, tuple(args[p] for p in placeholders)

    convert_paramstyle._shop_cached = True
    convert_paramstyle.cache_info = _scan.cache_info
    ORIGINAL = original
    dbapi.convert_paramstyle = convert_paramstyle
    if getattr(legacy, 'convert_paramstyle', None) is original:
        legacy.convert_paramstyle = convert_paramstyle
    _installed = True
