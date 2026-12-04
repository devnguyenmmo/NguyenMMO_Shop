"""Startup checks without a live server, tunnel, or remote database."""
import ast
from contextlib import nullcontext, redirect_stdout
import io
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from sqlalchemy import create_engine, inspect, text


SOURCE = Path(__file__).resolve().parents[1] / 'app.py'
TREE = ast.parse(SOURCE.read_text(encoding='utf-8'))


class LocalStartupTests(unittest.TestCase):
    def test_runtime_rejects_missing_database_and_sqlite_before_starting(self):
        from app.utils.database import postgres_config
        code = compile(ast.Module(body=TREE.body[-1].body, type_ignores=[]), str(SOURCE), 'exec')
        for url, error in [('', RuntimeError), ('sqlite:///shop.db', ValueError)]:
            with self.subTest(url=url), patch.dict(os.environ, {'DATABASE_URL': url}), \
                    patch('setup_local.start_local_postgres'):
                with self.assertRaises(error):
                    exec(code, dict(os=os, __file__=str(SOURCE), load_dotenv=Mock(),
                                    postgres_config=postgres_config))

    def test_shared_local_skips_seed_but_other_modes_keep_initialization(self):
        main = TREE.body[-1]
        self.assertIsInstance(main, ast.If)
        code = compile(ast.Module(body=main.body, type_ignores=[]), str(SOURCE), 'exec')
        for failover, jobs, database_url, initialize in [
            ('0', '0', 'postgresql://example/shop', False),
            ('0', '1', 'postgres://example/shop', False),
            ('0', '0', 'postgresql+pg8000://example/shop', False),
        ]:
            with self.subTest(failover=failover, jobs=jobs):
                app = Mock()
                init_db = Mock()
                tunnel = Mock()
                scheduler = Mock()
                serve = Mock()
                namespace = dict(os=os, __file__=str(SOURCE), load_dotenv=Mock(),
                                 postgres_config=Mock(), create_app=Mock(return_value=app), init_db=init_db,
                                 _free_port_before_start=Mock(), start_cloudflare_tunnel=tunnel,
                                 start_deposit_reconcile_scheduler=scheduler)
                with patch.dict(os.environ, {'FAILOVER_ENABLED': failover,
                        'RUN_BACKGROUND_JOBS': jobs, 'FLASK_DEBUG': '0',
                        'DATABASE_URL': database_url}), \
                        patch('setup_local.start_local_postgres') as start_pg, \
                        patch.dict('sys.modules', {'waitress': SimpleNamespace(serve=serve)}), \
                        redirect_stdout(io.StringIO()):
                    exec(code, namespace)
                start_pg.assert_called_once_with(SOURCE.parent)
                self.assertEqual(init_db.call_count, int(initialize))
                tunnel.assert_called_once_with()
                scheduler.assert_called_once_with(app)
                serve.assert_called_once()

    def test_direct_launch_uses_existing_local_python(self):
        import sys
        node = next(n for n in TREE.body if isinstance(n, ast.FunctionDef)
                    and n.name == '_use_local_python')
        namespace = dict(os=os, sys=SimpleNamespace(executable=str(SOURCE.parent / 'other-python.exe'),
                                                   argv=['app.py', '--example']), __file__=str(SOURCE))
        exec(compile(ast.Module(body=[node], type_ignores=[]), str(SOURCE), 'exec'), namespace)
        with patch.object(Path, 'is_file', return_value=True),                 patch('subprocess.call', return_value=7) as call:
            with self.assertRaises(SystemExit) as stopped:
                namespace['_use_local_python']()
        self.assertEqual(stopped.exception.code, 7)
        self.assertEqual(call.call_args.args[0][1:], ['-u', str(SOURCE), '--example'])

    def test_direct_launch_keeps_current_local_python_and_existing_env(self):
        import sys
        node = next(n for n in TREE.body if isinstance(n, ast.FunctionDef)
                    and n.name == '_use_local_python')
        namespace = dict(os=os, sys=sys, __file__=str(SOURCE))
        exec(compile(ast.Module(body=[node], type_ignores=[]), str(SOURCE), 'exec'), namespace)
        with patch.object(Path, 'is_file', return_value=False),                 patch.object(Path, 'exists', return_value=True),                 patch('setup_local.main') as prepare, patch('subprocess.call') as call:
            namespace['_use_local_python']()
        prepare.assert_not_called()
        call.assert_not_called()

    def test_schema_check_reuses_inspector_and_adds_missing_columns(self):
        node = next(n for n in TREE.body if isinstance(n, ast.FunctionDef)
                    and n.name == 'ensure_startup_columns')
        engine = create_engine('sqlite://')
        try:
            with engine.begin() as conn:
                conn.execute(text('CREATE TABLE products (id INTEGER PRIMARY KEY)'))
                conn.execute(text('CREATE TABLE categories (id INTEGER PRIMARY KEY)'))
            namespace = {'db': SimpleNamespace(engine=engine, text=text)}
            exec(compile(ast.Module(body=[node], type_ignores=[]), str(SOURCE), 'exec'), namespace)
            app = SimpleNamespace(app_context=nullcontext)
            for _ in range(2):
                with patch('sqlalchemy.inspect', wraps=inspect) as inspect_call, redirect_stdout(io.StringIO()):
                    namespace['ensure_startup_columns'](app)
                    inspect_call.assert_called_once_with(engine)
            columns = {c['name'] for c in inspect(engine).get_columns('products')}
            self.assertTrue({'contact_admin', 'original_price', 'sale_duration_hours',
                             'sale_repeat', 'sale_started_at'} <= columns)
            self.assertIn('check_oauth2_enabled', {c['name'] for c in inspect(engine).get_columns('categories')})
        finally:
            engine.dispose()

    def test_startup_creates_missing_tables_on_existing_schema_only(self):
        from models import db, ProductQuantityDiscount
        node = next(n for n in TREE.body if isinstance(n, ast.FunctionDef)
                    and n.name == 'ensure_startup_tables')
        empty_engine = create_engine('sqlite://')
        existing_engine = create_engine('sqlite://')
        try:
            app = SimpleNamespace(app_context=nullcontext)

            # Empty DB (before create_all in tests): must stay empty
            ns_empty = {'db': SimpleNamespace(engine=empty_engine, metadata=db.metadata)}
            exec(compile(ast.Module(body=[node], type_ignores=[]), str(SOURCE), 'exec'), ns_empty)
            with redirect_stdout(io.StringIO()):
                ns_empty['ensure_startup_tables'](app)
            self.assertEqual(inspect(empty_engine).get_table_names(), [])

            # Existing DB missing product_quantity_discounts: must create it idempotently
            db.metadata.create_all(existing_engine)
            ProductQuantityDiscount.__table__.drop(existing_engine)
            self.assertNotIn('product_quantity_discounts', inspect(existing_engine).get_table_names())

            ns_existing = {'db': SimpleNamespace(engine=existing_engine, metadata=db.metadata)}
            exec(compile(ast.Module(body=[node], type_ignores=[]), str(SOURCE), 'exec'), ns_existing)
            for _ in range(2):
                with redirect_stdout(io.StringIO()):
                    insp, tables = ns_existing['ensure_startup_tables'](app)
                self.assertIsNotNone(insp)
                self.assertIn('product_quantity_discounts', tables)
            self.assertIn('product_quantity_discounts', inspect(existing_engine).get_table_names())
            idx_names = {idx['name'] for idx in inspect(existing_engine).get_indexes('product_quantity_discounts')}
            self.assertIn('ix_pqd_product_active', idx_names)
        finally:
            empty_engine.dispose()
            existing_engine.dispose()


if __name__ == '__main__':
    unittest.main()
