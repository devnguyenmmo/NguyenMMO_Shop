"""Isolated checks for PostgreSQL configuration and lossless shop migration."""

from datetime import datetime
import importlib.util
import os
from pathlib import Path
import ssl
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from flask import Flask
from sqlalchemy import create_engine, event, select, text
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import IntegrityError

from app.utils.database import postgres_config
from app.utils.datetime_utils import sql_vn_bucket
from migrate_to_neon import copy_tables, fingerprint, snapshot_source, source_engine, validate_source
from models import db, User, Category, Product, AccountItem, WalletTransaction


class NeonConfigTests(unittest.TestCase):
    def test_plaintext_is_allowed_only_for_explicit_loopback_connection(self):
        for host in ('127.0.0.1', 'localhost', 'remote.example.com'):
            _, options = postgres_config(f'postgresql://shop:pw@{host}/shop?sslmode=disable')
            context = options['connect_args']['ssl_context']
            if host in ('127.0.0.1', 'localhost'):
                self.assertIs(context, False)
            else:
                self.assertTrue(context.check_hostname)

    def test_neon_url_preserves_password_and_enforces_verified_tls(self):
        url, options = postgres_config(
            'postgresql://owner:a%40b%3Ac@ep-example.neon.tech/neondb?sslmode=require&channel_binding=require'
        )
        self.assertEqual(url.password, 'a@b:c')
        self.assertEqual(url.drivername, 'postgresql+pg8000')
        self.assertNotIn('sslmode', url.query)
        self.assertNotIn('channel_binding', url.query)
        self.assertTrue(options['connect_args']['ssl_context'].check_hostname)
        self.assertEqual(options['connect_args']['ssl_context'].verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(options['connect_args']['timeout'], 10)
        engine = create_engine(url, **options)
        try:
            args, kwargs = engine.dialect.create_connect_args(engine.url)
            self.assertEqual(kwargs['password'], 'a@b:c')
        finally:
            engine.dispose()

    def test_rejects_incomplete_or_non_postgres_configuration(self):
        for value in ['sqlite:///shop.db', 'postgresql://owner@host/db', 'postgresql://owner:pw@host']:
            with self.subTest(value=value), self.assertRaises(ValueError):
                postgres_config(value)


class MigrationTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.source_path = Path(self.directory.name) / 'source.db'
        self.source = create_engine('sqlite:///' + str(self.source_path))
        self.target = create_engine('sqlite://')
        db.metadata.create_all(self.source)
        with self.source.begin() as conn:
            conn.execute(User.__table__.insert(), {
                'id': 7, 'username': 'migration-user', 'email': 'migration@example.test',
                'password_hash': 'preserved-hash', 'balance': 1234.5,
                'created_at': datetime(2026, 11, 10, 16, 59, 59, 123456),
            })
            conn.execute(Category.__table__.insert(), {'id': 9, 'name': 'Tiếng Việt'})
            conn.execute(Product.__table__.insert(), {
                'id': 12, 'name': 'Sản phẩm', 'price': 2500.0, 'category_id': 9,
            })
            conn.execute(AccountItem.__table__.insert(), {
                'id': 20, 'product_id': 12, 'account_data': 'test-only|value',
                'is_sold': False, 'cost_price': 1000,
            })

    def tearDown(self):
        self.source.dispose()
        self.target.dispose()
        self.directory.cleanup()

    def test_snapshot_and_copy_preserve_all_values_and_source(self):
        before = self.source_path.read_bytes()
        snapshot = Path(self.directory.name) / 'backup.db'
        snapshot_source(self.source_path, snapshot)
        source = source_engine(snapshot)
        try:
            with source.connect() as connection, self.target.begin() as destination:
                counts = validate_source(connection)
                self.assertEqual(copy_tables(connection, destination), counts)
                for table in db.metadata.sorted_tables:
                    self.assertEqual(fingerprint(connection, table), fingerprint(destination, table))
            self.assertEqual(self.source_path.read_bytes(), before)
        finally:
            source.dispose()

    def test_existing_target_is_refused_and_kept(self):
        with self.source.connect() as connection, self.target.begin() as destination:
            destination.execute(text('CREATE TABLE existing (id INTEGER)'))
            destination.execute(text('INSERT INTO existing VALUES (99)'))
            with self.assertRaisesRegex(ValueError, 'not empty'):
                copy_tables(connection, destination)
            self.assertEqual(destination.execute(text('SELECT id FROM existing')).scalar(), 99)

    def test_import_failure_rolls_back_inserted_rows(self):
        def reject_account_insert(conn, cursor, statement, parameters, context, many):
            if statement.startswith('INSERT INTO account_items'):
                raise IntegrityError('simulated target constraint', None, ValueError('test'))

        event.listen(self.target, 'before_cursor_execute', reject_account_insert)
        try:
            with self.assertRaises(IntegrityError):
                with self.source.connect() as source, self.target.begin() as target:
                    copy_tables(source, target)
            with self.target.connect() as conn:
                self.assertEqual(conn.execute(text('SELECT count(*) FROM users')).scalar(), 0)
        finally:
            event.remove(self.target, 'before_cursor_execute', reject_account_insert)

    def test_source_validation_rejects_truncation_and_invalid_booleans(self):
        for statement in [
            "UPDATE users SET username = '" + ('x' * 81) + "' WHERE id = 7",
            'UPDATE users SET is_active = 2 WHERE id = 7',
        ]:
            with self.source.connect() as conn:
                transaction = conn.begin()
                try:
                    conn.execute(text(statement))
                    with self.assertRaises(ValueError):
                        validate_source(conn)
                finally:
                    transaction.rollback()

    def test_snapshot_requires_existing_source(self):
        with self.assertRaises(FileNotFoundError):
            snapshot_source(Path(self.directory.name) / 'absent.db', Path(self.directory.name) / 'backup.db')


class AppDatabaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('shop_app_neon_test', ROOT / 'app.py')
        cls.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.module)

    def test_create_app_keeps_sqlite_and_date_boundaries(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        uri = 'sqlite:///' + str(Path(directory.name) / 'test.db')
        with patch.dict(os.environ, {'DATABASE_URL': uri, 'SECRET_KEY': 'test-only'}):
            app = self.module.create_app()
        with app.app_context():
            try:
                db.create_all()
                user = User(username='test', email='test@example.test', password_hash='hash')
                user.created_at = datetime(2026, 11, 10, 17, 15)
                db.session.add(user)
                db.session.commit()
                row = db.session.execute(select(sql_vn_bucket(User.created_at),
                                                sql_vn_bucket(User.created_at, hourly=True))).one()
                self.assertEqual(tuple(row), ('2026-11-11', '2026-11-11 00:00'))
                from routes.admin import _daily_revenue_stats_with_cost
                self.assertEqual(len(_daily_revenue_stats_with_cost('24h')), 24)
                self.assertEqual(len(_daily_revenue_stats_with_cost('7d')), 7)
                transaction = WalletTransaction(user_id=user.id, amount=1000,
                                                description='Test migration',
                                                status='completed', credited=False)
                db.session.add(transaction)
                db.session.commit()
                self.module.migrate_db(app)
                db.session.refresh(transaction)
                self.assertTrue(transaction.credited)
            finally:
                db.session.remove()
                db.engine.dispose()

    def test_app_accepts_neon_url_without_connecting_or_starting_workers(self):
        value = 'postgresql://owner:pass@ep-example.neon.tech/neondb?sslmode=require'
        with patch.dict(os.environ, {'DATABASE_URL': value, 'SECRET_KEY': 'test-only'}):
            app = self.module.create_app()
        with app.app_context():
            try:
                self.assertEqual(db.engine.dialect.name, 'postgresql')
                self.assertEqual(db.engine.dialect.driver, 'pg8000')
                from sqlalchemy.schema import CreateTable
                for table in db.metadata.sorted_tables:
                    self.assertTrue(str(CreateTable(table).compile(dialect=db.engine.dialect)))
            finally:
                db.session.remove()
                db.engine.dispose()

    def test_postgres_date_expression_compiles_without_sqlite_functions(self):
        app = Flask(__name__)
        app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql+pg8000://user:pass@localhost/db'
        db.init_app(app)
        with app.app_context():
            try:
                expression = sql_vn_bucket(User.created_at, hourly=True)
                compiled = str(expression.compile(dialect=postgresql.dialect(), compile_kwargs={'literal_binds': True}))
                self.assertIn('to_char(', compiled)
                self.assertIn("INTERVAL '7 hours'", compiled)
                self.assertIn('HH24:00', compiled)
                self.assertNotIn('strftime', compiled)
                grouped = select(expression).group_by(expression).compile(dialect=postgresql.dialect())
                self.assertEqual(grouped.params, {})
            finally:
                db.session.remove()
                db.engine.dispose()


if __name__ == '__main__':
    unittest.main()
