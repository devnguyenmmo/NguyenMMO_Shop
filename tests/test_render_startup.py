"""Render startup checks without a server, scheduler, or remote database writes."""

import os
from pathlib import Path
import runpy
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from models import db


class RenderStartupTests(unittest.TestCase):
    def load_wsgi(self, **overrides):
        values = {
            'DATABASE_URL': 'postgresql://owner:password@ep-example.neon.tech/neondb?sslmode=require',
            'SECRET_KEY': 'render-startup-test-only',
            'PREFERRED_URL_SCHEME': 'https',
            # .env thật có FAILOVER_ENABLED='1'; test trước đó có thể đã load
            # nó vào process (load_dotenv override=False). Ép tắt để guard
            # authenticate_origin của failover không chặn request kiểm tra.
            'FAILOVER_ENABLED': '0',
        }
        values.update(overrides)
        with patch.dict(os.environ, values), patch('dotenv.load_dotenv'), \
                patch('threading.Thread.start', side_effect=AssertionError('Unexpected thread')), \
                patch('sqlalchemy.engine.Engine.connect', side_effect=AssertionError('Unexpected connection')):
            return runpy.run_path(str(ROOT / 'wsgi.py'))

    def test_missing_credentials_and_sqlite_are_rejected(self):
        for key in ('DATABASE_URL', 'SECRET_KEY'):
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, key):
                self.load_wsgi(**{key: ''})
        with self.assertRaisesRegex(ValueError, 'PostgreSQL'):
            self.load_wsgi(DATABASE_URL='sqlite:///shop.db')

    def test_import_uses_app_file_without_starting_services(self):
        loaded = self.load_wsgi()
        app = loaded['app']
        self.assertEqual(Path(app.root_path), ROOT)
        self.assertTrue((Path(app.root_path) / app.template_folder / 'home.html').is_file())
        self.assertTrue(app.config['SESSION_COOKIE_SECURE'])
        self.assertEqual(app.config['SECRET_KEY'], 'render-startup-test-only')
        self.assertFalse(app.debug)
        with app.app_context():
            try:
                self.assertEqual(db.engine.url.drivername, 'postgresql+pg8000')
            finally:
                db.session.remove()
                db.engine.dispose()
        response = app.test_client().get('/page')
        self.assertEqual(response.status_code, 204)

    def test_render_port_and_single_scheduler_owner(self):
        with patch.dict(os.environ, {'PORT': '12345'}):
            config = runpy.run_path(str(ROOT / 'gunicorn.conf.py'))
        self.assertEqual(config['bind'], '0.0.0.0:12345')
        self.assertEqual(config['workers'], 1)
        self.assertFalse(config['preload_app'])


if __name__ == '__main__':
    unittest.main()
