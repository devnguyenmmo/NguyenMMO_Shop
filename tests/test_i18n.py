"""Cookie language switcher: vi default, en chrome, open-redirect blocked."""
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


class LanguageSwitchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.environment = patch.dict(os.environ, {
            'DATABASE_URL': 'sqlite:///' + str(Path(cls.directory.name) / 'i18n.db'),
            'SECRET_KEY': 'i18n-test-only',
            'TELEGRAM_BOT_TOKEN': '',
        })
        cls.environment.start()
        spec = importlib.util.spec_from_file_location('shop_i18n', ROOT / 'app.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        cls.app = module.create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, RATE_LIMIT_ENABLED=False)
        from models import db
        cls.db = db
        with cls.app.app_context():
            db.create_all()

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            cls.db.session.remove()
            cls.db.engine.dispose()
        cls.environment.stop()
        cls.directory.cleanup()

    def test_default_vietnamese_and_switch_to_english(self):
        client = self.app.test_client()
        home = client.get('/')
        html = home.get_data(as_text=True)
        self.assertEqual(home.status_code, 200)
        self.assertIn('lang="vi"', html)
        self.assertIn('Trang chủ', html)
        self.assertIn('lang-switcher-toggle', html)

        self.assertEqual(client.get('/lang/en', follow_redirects=False).status_code, 405)

        switched = client.post('/lang/en?next=/', follow_redirects=False)
        self.assertEqual(switched.status_code, 302)
        self.assertEqual(switched.headers['Location'], '/')
        cookie = switched.headers.get('Set-Cookie', '')
        self.assertIn('lang=en', cookie)
        self.assertIn('HttpOnly', cookie)

        client.set_cookie('lang', 'en')
        en_home = client.get('/')
        en_html = en_home.get_data(as_text=True)
        self.assertIn('lang="en"', en_html)
        self.assertIn('>Home<', en_html)
        self.assertNotIn('>Trang chủ<', en_html)

        login = client.get('/auth/login')
        login_html = login.get_data(as_text=True)
        self.assertIn('Welcome back', login_html)

    def test_invalid_lang_and_open_redirect(self):
        client = self.app.test_client()
        fallback = client.post('/lang/fr?next=/policy', follow_redirects=False)
        self.assertEqual(fallback.status_code, 302)
        self.assertIn('lang=vi', fallback.headers.get('Set-Cookie', ''))

        evil = client.post('/lang/en?next=https://evil.example/steal', follow_redirects=False)
        self.assertEqual(evil.headers['Location'], '/')

        proto = client.post('/lang/en?next=//evil.example', follow_redirects=False)
        self.assertEqual(proto.headers['Location'], '/')

        backslash = client.post('/lang/en?next=/\\evil.example', follow_redirects=False)
        self.assertEqual(backslash.headers['Location'], '/')

        ok = client.post('/lang/en?next=/policy', follow_redirects=False)
        self.assertEqual(ok.headers['Location'], '/policy')


if __name__ == '__main__':
    unittest.main()
