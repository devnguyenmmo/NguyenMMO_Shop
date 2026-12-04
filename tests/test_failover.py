"""Run: python -B -m unittest discover -s tests -p test_failover.py"""
import os
import unittest
from unittest.mock import MagicMock, patch

from flask import Flask, request
from sqlalchemy.exc import OperationalError
from utils.failover import init_failover


class FailoverTests(unittest.TestCase):
    def make_app(self):
        app = Flask(__name__)
        app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://test'
        with patch.dict(os.environ, {'FAILOVER_ENABLED': '1', 'SECRET_KEY': 'shared', 'FAILOVER_ORIGIN_SECRET': 'x' * 32}):
            init_failover(app)
        app.add_url_rule('/host', view_func=lambda: request.host_url)
        return app

    def test_auth_and_forwarded_host(self):
        client = self.make_app().test_client()
        self.assertEqual(client.get('/host').status_code, 403)
        response = client.get('/host', headers={'X-Failover-Key': 'x' * 32,
            'X-Forwarded-Host': 'nguyenmmo.store', 'X-Forwarded-Proto': 'https'})
        self.assertEqual(response.text, 'https://nguyenmmo.store/')

    def test_database_readiness(self):
        client = self.make_app().test_client()
        headers = {'X-Failover-Key': 'x' * 32}
        with patch('utils.failover.db') as database:
            response = client.get('/health/ready', headers=headers)
            self.assertEqual(response.text, 'ready')
            self.assertEqual(response.headers['Cache-Control'], 'no-store')
            database.session.execute.side_effect = OperationalError('SELECT 1', {}, Exception('offline'))
            self.assertEqual(client.get('/health/ready', headers=headers).status_code, 503)
            database.session.rollback.assert_called_once()

    def test_sqlite_skipped_and_disabled_is_unchanged(self):
        app = Flask(__name__)
        app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite://'
        with patch.dict(os.environ, {'FAILOVER_ENABLED': '1', 'SECRET_KEY': 'shared', 'FAILOVER_ORIGIN_SECRET': 'x' * 32}):
            init_failover(app)
        with patch.dict(os.environ, {'FAILOVER_ENABLED': '0'}):
            init_failover(app)
        self.assertEqual(app.test_client().get('/health/ready').status_code, 404)

    def test_pg8000_health_engine_retries_stale_connection(self):
        app = Flask(__name__)
        app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql+pg8000://u:p@host/db'
        app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {'connect_args': {'timeout': 10}}
        fake_engine = MagicMock()
        fake_engine.pool.checkedin.return_value = 1
        stale_conn = MagicMock()
        stale_conn.__enter__.return_value = stale_conn
        stale_conn.execute.side_effect = OperationalError('SELECT 1', {}, Exception('closed'))
        fresh_conn = MagicMock()
        fresh_conn.__enter__.return_value = fresh_conn
        fake_engine.connect.side_effect = [stale_conn, fresh_conn]

        with patch('utils.failover.create_engine', return_value=fake_engine) as mk_engine, \
                patch('utils.failover.atexit.register'), \
                patch.dict(os.environ, {'FAILOVER_ENABLED': '1', 'SECRET_KEY': 'shared', 'FAILOVER_ORIGIN_SECRET': 'x' * 32}):
            init_failover(app)

        self.assertEqual(mk_engine.call_args.kwargs['isolation_level'], 'AUTOCOMMIT')
        self.assertFalse(mk_engine.call_args.kwargs['pool_pre_ping'])
        self.assertEqual(mk_engine.call_args.kwargs['connect_args']['timeout'], 6)

        client = app.test_client()
        headers = {'X-Failover-Key': 'x' * 32}
        self.assertEqual(client.get('/health/ready', headers=headers).status_code, 200)
        fake_engine.dispose.assert_called_once()

        fake_engine.pool.checkedin.return_value = 0
        fake_engine.connect.side_effect = OperationalError('SELECT 1', {}, Exception('offline'))
        self.assertEqual(client.get('/health/ready', headers=headers).status_code, 503)
        self.assertEqual(fake_engine.dispose.call_count, 1)


if __name__ == '__main__':
    unittest.main()
