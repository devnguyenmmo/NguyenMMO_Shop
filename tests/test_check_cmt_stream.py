"""Batch streams keep request/user context until history has been persisted."""
import ast
from datetime import datetime
import json
from pathlib import Path
import unittest
import uuid
from flask import Flask, request, jsonify, Response, stream_with_context
from flask_login import LoginManager, current_user
from models import db, User, CheckCommentHistory


class CommentStreamTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.app.config.update(TESTING=True, SECRET_KEY='test-only', SQLALCHEMY_DATABASE_URI='sqlite://')
        db.init_app(self.app)
        manager = LoginManager(self.app)
        manager.user_loader(lambda uid: db.session.get(User, int(uid)))
        with self.app.app_context():
            db.create_all()
            db.session.add(User(id=1, username='stream-test', email='stream@test.local', password_hash='test'))
            db.session.commit()
        ns = dict(request=request, jsonify=jsonify, Response=Response, stream_with_context=stream_with_context,
                  db=db, current_user=current_user, datetime=datetime, json=json, uuid=uuid,
                  CheckCommentHistory=CheckCommentHistory, _check_cmt_ensure_ready=lambda: None,
                  _check_cmt_get_proxy_pool=lambda: [],
                  _check_cmt_run_one=lambda url, *args, **kwargs: {
                      'url': url, 'trang_thai': 'Hiện', 'comment_created_time': 'test'},
                  _check_cmt_get_qq88_settings=lambda: {})
        source = Path(__file__).resolve().parents[1] / 'routes' / 'tools.py'
        names = {'api_check_cmt_sentlink', 'api_check_cmt_check_batch', '_check_cmt_save_results'}
        nodes = [node for node in ast.parse(source.read_text(encoding='utf-8')).body
                 if isinstance(node, ast.FunctionDef) and node.name in names]
        for node in nodes:
            node.decorator_list = []
        exec(compile(ast.Module(body=nodes, type_ignores=[]), str(source), 'exec'), ns)
        for name in ('api_check_cmt_sentlink', 'api_check_cmt_check_batch'):
            self.app.add_url_rule('/' + name, view_func=ns[name], methods=['POST'])
        self.client = self.app.test_client()
        with self.client.session_transaction() as session:
            session['_user_id'] = '1'
            session['_fresh'] = True

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.engine.dispose()

    def test_both_streams_finish_and_save_history_without_hop_by_hop_headers(self):
        for name in ('api_check_cmt_sentlink', 'api_check_cmt_check_batch'):
            with self.subTest(endpoint=name):
                response = self.client.post('/' + name + '?stream=1',
                    json={'url': 'https://example.test/1\nhttps://example.test/2'}, buffered=False)
                try:
                    self.assertEqual(response.status_code, 200)
                    self.assertNotIn('Transfer-Encoding', response.headers)
                    self.assertNotIn('Connection', response.headers)
                    body = b''.join(response.response)
                    self.assertIn(b'data: RESULT:', body)
                finally:
                    response.close()
        with self.app.app_context():
            self.assertEqual(CheckCommentHistory.query.filter_by(user_id=1).count(), 4)
