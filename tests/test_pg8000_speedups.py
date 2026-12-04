"""Cache convert_paramstyle cá»§a pg8000 pháº£i cho káº¿t quáº£ y há»‡t hÃ m gá»‘c."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pg8000.dbapi as dbapi  # noqa: E402

from app.utils import pg8000_speedups  # noqa: E402


class Pg8000ParamstyleCacheTest(unittest.TestCase):
    CASES = [
        ('format', 'SELECT * FROM t WHERE a = %s AND b = %s', (1, 'x')),
        ('format', "SELECT '%%' || %s, 'it''s' FROM t WHERE c LIKE 'a%%'", ('v',)),
        ('format', 'SELECT 1', ()),
        ('format', 'SELECT sum(x)::float FROM t -- %s comment\nWHERE y = %s', (5,)),
        ('qmark', 'SELECT * FROM t WHERE a = ? AND b = ?', (1, 2)),
        ('numeric', 'SELECT * FROM t WHERE a = :1 AND b = :2::int', (1, 2)),
        ('named', 'SELECT * FROM t WHERE a = :a AND b = :b AND c = :a', {'a': 1, 'b': 2}),
        ('pyformat', 'SELECT * FROM t WHERE a = %(a)s AND b = %(b)s OR a = %(a)s', {'a': 1, 'b': 2}),
        ('pyformat', 'SELECT * FROM t WHERE a = %s', (9,)),
        ('pyformat', 'SELECT 1', {}),
    ]

    def setUp(self):
        pg8000_speedups.install()
        self.cached = dbapi.convert_paramstyle
        self.assertTrue(getattr(self.cached, '_shop_cached', False))

    def test_matches_original_and_reuses_cache(self):
        original = pg8000_speedups.ORIGINAL
        for style, sql, args in self.CASES:
            with self.subTest(style=style, sql=sql):
                expected = original(style, sql, args)
                self.assertEqual(self.cached(style, sql, args), expected)
                # láº§n 2 trÃºng cache, tham sá»‘ khÃ¡c váº«n ghÃ©p Ä‘Ãºng
                if isinstance(args, dict):
                    args2 = {k: f'{v}-2' for k, v in args.items()}
                else:
                    args2 = tuple(f'{v}-2' for v in args)
                self.assertEqual(self.cached(style, sql, args2), original(style, sql, args2))

    def test_errors_are_not_cached_and_still_raised(self):
        for _ in range(2):
            with self.assertRaises(dbapi.InterfaceError):
                self.cached('format', 'SELECT %d', (1,))

    def test_legacy_module_patched(self):
        import pg8000.legacy as legacy
        self.assertIs(legacy.convert_paramstyle, self.cached)


if __name__ == '__main__':
    unittest.main()
