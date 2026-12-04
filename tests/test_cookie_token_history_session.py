"""Exercise history persistence after external helpers close the DB session."""
import ast
from pathlib import Path
import re
from types import SimpleNamespace
import unittest
from flask import Flask, request, jsonify
from models import db, User, GetCookieTokenRun, GetCookieTokenRunItem


class CookieTokenHistorySessionTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite://'
        db.init_app(self.app)
        self.context = self.app.app_context()
        self.context.push()
        db.create_all()
        db.session.add(User(id=1, username='test', email='test@example.test', password_hash='test'))
        db.session.commit()
        user = SimpleNamespace(id=1, is_admin=lambda: True)
        self.namespace = dict(db=db, GetCookieTokenRun=GetCookieTokenRun,
                              GetCookieTokenRunItem=GetCookieTokenRunItem,
                              get_auth_user=lambda: user, request=request, jsonify=jsonify,
                              re=re, _is_user_tool_vip=lambda *args: False,
                              parse_input_string=lambda value: ('123', 'test-only', '', '', '', ''),
                              check_single_uid_live=lambda uid: 'live')
        source = Path(__file__).resolve().parents[1] / 'routes' / 'tools.py'
        tree = ast.parse(source.read_text(encoding='utf-8'))
        names = {'_create_get_cookie_token_run', '_append_get_cookie_token_run_item', 'api_get_cookie_token'}
        nodes = [n for n in tree.body if (
            isinstance(n, ast.FunctionDef) and n.name in names
            or isinstance(n, ast.ClassDef) and n.name == 'FacebookPasswordEncryptionError'
        )]
        for node in nodes:
            node.decorator_list = []
        exec(compile(ast.Module(body=nodes, type_ignores=[]), str(source), 'exec'), self.namespace)

    def tearDown(self):
        db.session.remove()
        db.engine.dispose()
        self.context.pop()

    def test_history_success_survives_session_close(self):
        run_id = self.namespace['_create_get_cookie_token_run']('single', 1)
        self.assertIsInstance(run_id, int)
        db.session.close()
        self.namespace['_append_get_cookie_token_run_item'](run_id, '123', 'success', 'OK')
        db.session.commit()
        self.assertEqual(db.session.get(GetCookieTokenRun, run_id).success_count, 1)
        self.assertEqual(GetCookieTokenRunItem.query.one().status, 'success')

    def test_upstream_rejection_is_json_and_history_survives_session_close(self):
        def login():
            db.session.close()
            return {'success': False, 'error': 'Upstream rejected test login'}
        self.namespace['FacebookLogin'] = lambda **kwargs: SimpleNamespace(login=login)
        with self.app.test_request_context(json={'input_str': '123|test-only'}):
            response, status = self.namespace['api_get_cookie_token']()
        self.assertEqual(status, 400)
        self.assertEqual(response.get_json()['message'], 'Upstream rejected test login')
        self.assertEqual(GetCookieTokenRun.query.one().failed_count, 1)
        self.assertEqual(GetCookieTokenRunItem.query.one().status, 'failed')

    def test_exception_after_session_close_does_not_mask_original_failure(self):
        def login():
            db.session.close()
            raise RuntimeError('Simulated upstream connection failure')
        self.namespace['FacebookLogin'] = lambda **kwargs: SimpleNamespace(login=login)
        with self.app.test_request_context(json={'input_str': '123|test-only'}):
            response, status = self.namespace['api_get_cookie_token']()
        body = response.get_json()
        self.assertEqual(status, 500)
        self.assertFalse(body['success'])
        self.assertNotIn('Simulated upstream connection failure', body['message'])
        self.assertEqual(body['message'], 'Đã xảy ra lỗi khi xử lý yêu cầu.')
        self.assertEqual(GetCookieTokenRun.query.one().status, 'failed')

    def test_key_fetch_failure_returns_actionable_error_and_records_history(self):
        def fail_login(**kwargs):
            db.session.close()
            raise self.namespace['FacebookPasswordEncryptionError'](
                'Chưa cấu hình FB_ACCESS_TOKEN_PWD.', status_code=503,
            )
        self.namespace['FacebookLogin'] = fail_login
        with self.app.test_request_context(json={'input_str': '123|test-only'}):
            response, status = self.namespace['api_get_cookie_token']()
        self.assertEqual(status, 503)
        self.assertEqual(response.get_json(), {
            'success': False, 'message': 'Chưa cấu hình FB_ACCESS_TOKEN_PWD.',
        })
        self.assertEqual(GetCookieTokenRun.query.one().failed_count, 1)
        self.assertEqual(GetCookieTokenRunItem.query.one().status, 'failed')


if __name__ == '__main__':
    unittest.main()
