"""Comment token validation and VIP eligibility, with no external calls or workers."""

from datetime import timedelta
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from flask import Flask
from flask_login import LoginManager, login_required
import requests

import appcmt
from app.utils.datetime_utils import utc_now
from models import db, Setting, User, UserToolVip


class InlineExecutor:
    """Run the production validation mapping deterministically in the test thread."""

    def __init__(self, max_workers):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def map(self, function, values):
        return map(function, values)


class CommentTokenValidationTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.app.config.update(
            TESTING=True,
            SECRET_KEY='comment-validation-test-only',
            SQLALCHEMY_DATABASE_URI='sqlite:///:memory:',
        )
        db.init_app(self.app)
        manager = LoginManager(self.app)
        manager.user_loader(lambda uid: db.session.get(User, int(uid)))
        self.app.add_url_rule('/check_tokens', view_func=login_required(appcmt.check_tokens), methods=['POST'])
        self.app.add_url_rule('/start', view_func=login_required(appcmt.start), methods=['POST'])
        self.context = self.app.app_context()
        self.context.push()
        self.addCleanup(self.context.pop)
        self.addCleanup(db.engine.dispose)
        self.addCleanup(db.session.remove)
        db.metadata.create_all(db.engine, tables=[User.__table__, UserToolVip.__table__, Setting.__table__])
        self.user = User(username='buyer', email='buyer@test.local', password_hash='unused', role='user')
        db.session.add(self.user)
        Setting.set_value(appcmt.COMMENT_CONSOLE_REQUIRE_SOLD_UID_KEY, '1')
        db.session.commit()
        self.client = self.app.test_client()
        with self.client.session_transaction() as session:
            session['_user_id'] = str(self.user.id)
            session['_fresh'] = True
        self.enterContext(patch.object(appcmt, 'ThreadPoolExecutor', InlineExecutor))
        self.enterContext(patch.dict(appcmt._jobs, {}, clear=True))
        self.graph = self.enterContext(patch.object(appcmt.FB_SESSION, 'get'))
        self.graph.return_value = Mock(status_code=200)
        self.graph.return_value.json.return_value = {
            'uid': 123456789,
            'access_token': 'test-exchanged-token',
            'session_key': 'test-session',
            'secret': 'test-secret',
            'session_cookies': [{'name': 'c_user', 'value': '123456789'}],
        }
        self.catalog = self.enterContext(patch.object(appcmt, 'get_sold_catalog_uids', return_value=set()))

    def grant_vip(self, expires_at, tool_key='binh_luan'):
        db.session.add(UserToolVip(user_id=self.user.id, tool_key=tool_key, expires_at=expires_at))
        db.session.commit()

    def check_token(self, expected_calls=2):
        response = self.client.post('/check_tokens', json={'tokens': 'test-token'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.graph.call_count, expected_calls)
        return response.get_json()

    def test_active_vip_accepts_valid_token_outside_shop(self):
        self.grant_vip(utc_now() + timedelta(days=1))
        body = self.check_token()
        self.assertEqual((body['valid_count'], body['rejected_count']), (1, 0))
        self.assertEqual(body['tokens'][0]['uid'], '123456789')
        self.assertEqual(body['tokens'][0], {'token': 'test-token', 'uid': '123456789', 'name': ''})
        self.assertEqual(self.graph.call_args_list[0].args[0], 'https://graph.facebook.com/me')
        self.graph.assert_called_with(
            'https://api.facebook.com/method/auth.getSessionforApp',
            params={
                'access_token': 'test-token', 'format': 'json',
                'new_app_id': '350685531728', 'generate_session_cookies': '1',
            },
            timeout=(5, 15),
        )
        self.catalog.assert_not_called()

    def mock_page_token(self, page_data=None):
        account_response = Mock(status_code=200)
        account_response.json.return_value = {
            'error_code': 100, 'error_msg': 'User access token required',
        }
        page_response = Mock(status_code=200)
        page_response.json.return_value = page_data if page_data is not None else {
            'id': '987654321', 'name': 'Test Page', 'category': 'Website',
        }
        self.graph.side_effect = [page_response, account_response]
        return page_response

    def test_vip_accepts_page_token(self):
        self.grant_vip(None)
        self.mock_page_token()
        body = self.check_token(expected_calls=1)
        self.assertEqual((body['valid_count'], body['rejected_count']), (1, 0))
        self.assertEqual(body['tokens'][0], {
            'token': 'test-token', 'uid': '987654321', 'name': 'Test Page',
        })
        self.graph.assert_called_with(
            'https://graph.facebook.com/me',
            params={'access_token': 'test-token', 'fields': 'id,name,category'},
            timeout=(5, 15),
        )
        self.catalog.assert_not_called()

    def test_page_token_still_obeys_shop_rule(self):
        self.mock_page_token()
        body = self.check_token(expected_calls=1)
        self.assertEqual((body['valid_count'], body['rejected_count']), (0, 1))
        self.assertEqual(body['rejected_tokens'][0]['uid'], '987654321')
        self.assertIn('Không phải tài khoản mua trong shop', body['rejected_tokens'][0]['status'])

    def test_shop_page_token_is_accepted(self):
        self.mock_page_token()
        self.catalog.return_value = {'987654321'}
        self.assertEqual(self.check_token(expected_calls=1)['valid_count'], 1)

    def test_page_check_failure_falls_back_to_valid_account(self):
        self.grant_vip(None)
        for page_result in (
            Mock(status_code=400, json=Mock(return_value={'error': {'code': 100}})),
            Mock(status_code=200, json=Mock(return_value={'id': '123456789', 'name': 'User'})),
            Mock(status_code=200, json=Mock(return_value=[])),
            Mock(status_code=200, json=Mock(side_effect=ValueError('Not JSON'))),
            requests.exceptions.Timeout(),
        ):
            with self.subTest(page_result=page_result):
                self.graph.reset_mock()
                self.graph.side_effect = [page_result, self.graph.return_value]
                body = self.check_token()
                self.assertEqual(body['valid_count'], 1)
                self.assertEqual(body['tokens'][0]['uid'], '123456789')
                self.assertEqual(self.graph.call_args_list[0].args[0], 'https://graph.facebook.com/me')
                self.assertEqual(self.graph.call_args_list[1].args[0],
                                 'https://api.facebook.com/method/auth.getSessionforApp')

    def test_page_check_does_not_accept_user_profile(self):
        self.grant_vip(None)
        self.mock_page_token({'id': '123456789', 'name': 'User'})
        self.assertEqual(self.check_token(expected_calls=2)['valid_count'], 0)

    def test_page_http_error_cannot_pass_with_id(self):
        self.grant_vip(None)
        self.mock_page_token().status_code = 403
        self.assertEqual(self.check_token(expected_calls=2)['valid_count'], 0)

    def test_permanent_vip_accepts_valid_token_outside_shop(self):
        self.grant_vip(None)
        self.assertEqual(self.check_token()['valid_count'], 1)
        self.catalog.assert_not_called()

    def test_admin_without_vip_accepts_valid_token_outside_shop(self):
        self.user.role = 'admin'
        db.session.commit()
        body = self.check_token()
        self.assertEqual((body['valid_count'], body['rejected_count']), (1, 0))
        self.assertEqual(body['tokens'][0]['uid'], '123456789')
        self.catalog.assert_not_called()

    def test_admin_does_not_override_facebook_rejection(self):
        self.user.role = 'admin'
        db.session.commit()
        self.graph.return_value.json.return_value = {
            'error_code': 190, 'error_subcode': 0,
            'error_msg': 'The session has been invalidated. (190)',
        }
        body = self.check_token(expected_calls=2)
        self.assertEqual((body['valid_count'], body['rejected_count']), (0, 1))
        self.assertIn('code 190, subcode 0', body['rejected_tokens'][0]['status'])
        self.catalog.assert_not_called()

    def test_expired_vip_still_requires_shop_token(self):
        self.grant_vip(utc_now() - timedelta(seconds=1))
        body = self.check_token()
        self.assertEqual((body['valid_count'], body['rejected_count']), (0, 1))
        self.assertIn('Không phải tài khoản mua trong shop', body['rejected_tokens'][0]['status'])
        self.catalog.assert_called_once()

    def test_vip_for_another_tool_does_not_bypass_shop_rule(self):
        self.grant_vip(None, tool_key='read_mail')
        self.assertEqual(self.check_token()['rejected_count'], 1)
        self.catalog.assert_called_once()

    def test_regular_user_rejected_outside_shop(self):
        self.assertEqual(self.check_token()['rejected_count'], 1)
        self.catalog.assert_called_once()

    def test_regular_user_accepts_shop_token(self):
        self.catalog.return_value = {'123456789'}
        self.assertEqual(self.check_token()['valid_count'], 1)

    def test_disabled_shop_rule_still_accepts_regular_user(self):
        Setting.set_value(appcmt.COMMENT_CONSOLE_REQUIRE_SOLD_UID_KEY, '0')
        db.session.commit()
        self.assertEqual(self.check_token()['valid_count'], 1)
        self.catalog.assert_not_called()

    def test_vip_does_not_override_facebook_rejection(self):
        self.grant_vip(None)
        self.graph.return_value.status_code = 400
        self.graph.return_value.json.return_value = {'error': {
            'code': 190,
            'error_subcode': 452,
            'message': 'The session has been invalidated.',
        }}
        body = self.check_token(expected_calls=2)
        self.assertEqual((body['valid_count'], body['rejected_count']), (0, 1))
        self.assertIn('code 190, subcode 452', body['rejected_tokens'][0]['status'])
        self.catalog.assert_not_called()

    def test_mixed_valid_and_invalid_tokens_are_reported_separately(self):
        self.grant_vip(None)
        with patch.object(appcmt, 'get_token_uid_detail', side_effect=[
            ('123', 'User', ''), (None, None, 'Token không hợp lệ'),
        ]):
            response = self.client.post('/check_tokens', json={'tokens': 'good-token' + chr(10) + 'bad-token'})
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertEqual((body['valid_count'], body['rejected_count']), (1, 1))
        self.assertEqual(body['tokens'][0]['uid'], '123')
        self.assertEqual(body['rejected_tokens'][0]['status'], 'Token không hợp lệ')

    def test_graph_timeout_is_not_reported_as_revocation(self):
        self.grant_vip(None)
        self.graph.side_effect = requests.exceptions.Timeout()
        body = self.check_token()
        self.assertEqual(body['valid_count'], 0)
        self.assertIn('timeout', body['rejected_tokens'][0]['status'])
        self.assertNotIn('thu hồi', body['rejected_tokens'][0]['status'])

    def test_flat_facebook_error_with_http_200_is_rejected(self):
        self.grant_vip(None)
        self.graph.return_value.json.return_value = {
            'error_code': 190, 'error_subcode': 0,
            'error_msg': 'The session has been invalidated. (190)',
            'request_args': [{'key': 'access_token', 'value': '--sanitized--'}],
        }
        body = self.check_token(expected_calls=2)
        self.assertEqual((body['valid_count'], body['rejected_count']), (0, 1))
        self.assertIn('code 190, subcode 0', body['rejected_tokens'][0]['status'])
        self.assertIn('session has been invalidated', body['rejected_tokens'][0]['status'])
        self.catalog.assert_not_called()

    def test_error_takes_precedence_over_uid(self):
        self.grant_vip(None)
        self.graph.return_value.json.return_value = {
            'uid': '123456789', 'error_code': 100, 'error_msg': 'Invalid parameter',
        }
        body = self.check_token(expected_calls=2)
        self.assertEqual(body['valid_count'], 0)
        self.assertIn('code 100', body['rejected_tokens'][0]['status'])
        self.assertNotIn('thu hồi', body['rejected_tokens'][0]['status'])

    def test_missing_uid_is_not_success(self):
        self.grant_vip(None)
        self.graph.return_value.json.return_value = {'session_key': 'test-session'}
        body = self.check_token(expected_calls=2)
        self.assertEqual(body['valid_count'], 0)
        self.assertIn('không trả UID', body['rejected_tokens'][0]['status'])

    def test_non_object_json_is_rejected(self):
        self.grant_vip(None)
        self.graph.return_value.json.return_value = []
        body = self.check_token()
        self.assertEqual(body['valid_count'], 0)
        self.assertIn('dữ liệu kiểm tra token không hợp lệ', body['rejected_tokens'][0]['status'])

    def test_non_json_response_is_rejected(self):
        self.grant_vip(None)
        self.graph.return_value.json.side_effect = ValueError('Not JSON')
        body = self.check_token()
        self.assertEqual(body['valid_count'], 0)
        self.assertIn('không phải JSON', body['rejected_tokens'][0]['status'])

    def test_http_error_cannot_pass_with_uid(self):
        self.grant_vip(None)
        self.graph.return_value.status_code = 503
        body = self.check_token()
        self.assertEqual(body['valid_count'], 0)
        self.assertIn('HTTP 503', body['rejected_tokens'][0]['status'])

    def test_request_error_does_not_expose_token_url(self):
        self.grant_vip(None)
        self.graph.side_effect = requests.exceptions.TooManyRedirects('url?access_token=test-token')
        body = self.check_token()
        self.assertEqual(body['valid_count'], 0)
        self.assertNotIn('test-token', body['rejected_tokens'][0]['status'])

    def test_unauthenticated_check_is_rejected(self):
        response = self.app.test_client().post('/check_tokens', json={'tokens': 'test-token'})
        self.assertEqual(response.status_code, 401)
        self.graph.assert_not_called()

    def test_vip_start_accepts_external_token_without_launching_worker(self):
        self.grant_vip(utc_now() + timedelta(days=1))
        with patch.object(appcmt, '_claim_active_run', return_value=(True, None)), \
                patch.object(appcmt, '_create_persisted_run', return_value=1), \
                patch.object(appcmt, '_touch_active_run'), \
                patch.object(appcmt.threading, 'Thread') as worker:
            response = self.client.post('/start', json={
                'tokens': 'test-token', 'post_ids': '123', 'fixed': 'Test', 'use_proxy': False,
            })
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()['ok'])
        self.catalog.assert_not_called()
        self.assertEqual(self.graph.call_count, 2)
        worker.return_value.start.assert_called_once()

    def test_admin_start_accepts_external_token_without_launching_worker(self):
        self.user.role = 'admin'
        db.session.commit()
        with patch.object(appcmt, '_claim_active_run', return_value=(True, None)), \
                patch.object(appcmt, '_create_persisted_run', return_value=1), \
                patch.object(appcmt, '_touch_active_run'), \
                patch.object(appcmt, '_release_active_run'), \
                patch.object(appcmt.threading, 'Thread') as worker:
            response = self.client.post('/start', json={
                'tokens': 'test-token', 'post_ids': '123', 'fixed': 'Test', 'use_proxy': False,
            })
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()['ok'])
        self.catalog.assert_not_called()
        self.assertEqual(self.graph.call_count, 2)
        worker.return_value.start.assert_called_once()

    def test_static_proxy_fewer_than_tokens_requires_confirmation(self):
        self.user.role = 'admin'
        db.session.commit()
        with patch.object(appcmt, '_claim_active_run', return_value=(True, None)), \
                patch.object(appcmt, '_create_persisted_run', return_value=1), \
                patch.object(appcmt, '_touch_active_run'), \
                patch.object(appcmt, '_release_active_run') as release_run, \
                patch.object(appcmt.threading, 'Thread') as worker:
            response = self.client.post('/start', json={
                'tokens': 'token-1\ntoken-2',
                'post_ids': '123',
                'fixed': 'Test',
                'use_proxy': True,
                'proxy_mode': 'static',
                'proxy_keys': '1.1.1.1:8080:u1:p1',
                'token_concurrency': 2,
            })
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertFalse(body['ok'])
        self.assertTrue(body['needs_confirm'])
        self.assertEqual(body['code'], 'STATIC_PROXY_FEWER_THAN_TOKENS')
        self.assertEqual((body['proxy_count'], body['token_count']), (1, 2))
        release_run.assert_called_once()
        worker.return_value.start.assert_not_called()

    def test_static_proxy_fewer_than_tokens_starts_when_confirmed(self):
        self.user.role = 'admin'
        db.session.commit()
        with patch.object(appcmt, '_claim_active_run', return_value=(True, None)), \
                patch.object(appcmt, '_create_persisted_run', return_value=1), \
                patch.object(appcmt, '_touch_active_run'), \
                patch.object(appcmt, '_release_active_run'), \
                patch.object(appcmt.threading, 'Thread') as worker:
            response = self.client.post('/start', json={
                'tokens': 'token-1\ntoken-2',
                'post_ids': '123',
                'fixed': 'Test',
                'use_proxy': True,
                'proxy_mode': 'static',
                'proxy_keys': '1.1.1.1:8080:u1:p1',
                'token_concurrency': 2,
                'confirm_shared_proxy': True,
            })
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()['ok'])
        worker.return_value.start.assert_called_once()

    def test_static_proxy_greater_or_equal_tokens_starts_without_confirmation(self):
        self.user.role = 'admin'
        db.session.commit()
        with patch.object(appcmt, '_claim_active_run', return_value=(True, None)), \
                patch.object(appcmt, '_create_persisted_run', return_value=1), \
                patch.object(appcmt, '_touch_active_run'), \
                patch.object(appcmt, '_release_active_run'), \
                patch.object(appcmt.threading, 'Thread') as worker:
            response = self.client.post('/start', json={
                'tokens': 'token-1\ntoken-2',
                'post_ids': '123',
                'fixed': 'Test',
                'use_proxy': True,
                'proxy_mode': 'static',
                'proxy_keys': '1.1.1.1:8080:u1:p1\n1.0.0.1:8080:u2:p2',
                'token_concurrency': 2,
            })
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()['ok'])
        worker.return_value.start.assert_called_once()

    def test_kiot_proxy_mode_does_not_trigger_static_token_proxy_confirmation(self):
        self.user.role = 'admin'
        db.session.commit()
        with patch.object(appcmt, '_claim_active_run', return_value=(True, None)), \
                patch.object(appcmt, '_create_persisted_run', return_value=1), \
                patch.object(appcmt, '_touch_active_run'), \
                patch.object(appcmt, '_release_active_run'), \
                patch.object(appcmt.threading, 'Thread') as worker:
            response = self.client.post('/start', json={
                'tokens': 'token-1\ntoken-2',
                'post_ids': '123',
                'fixed': 'Test',
                'use_proxy': True,
                'proxy_mode': 'kiot',
                'proxy_keys': 'kiot-key-1',
                'token_concurrency': 1,
            })
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()['ok'])
        worker.return_value.start.assert_called_once()

    def test_static_proxy_canonical_duplicates_count_as_one_and_require_confirmation(self):
        self.user.role = 'admin'
        db.session.commit()
        with patch.object(appcmt, '_claim_active_run', return_value=(True, None)), \
                patch.object(appcmt, '_create_persisted_run', return_value=1), \
                patch.object(appcmt, '_touch_active_run'), \
                patch.object(appcmt, '_release_active_run') as release_run, \
                patch.object(appcmt.threading, 'Thread') as worker:
            response = self.client.post('/start', json={
                'tokens': 'token-1\ntoken-2',
                'post_ids': '123',
                'fixed': 'Test',
                'use_proxy': True,
                'proxy_mode': 'static',
                'proxy_keys': '1.1.1.1:8080:u1:p1\nhttp://u1:p1@1.1.1.1:8080',
                'token_concurrency': 2,
            })
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertFalse(body['ok'])
        self.assertTrue(body['needs_confirm'])
        self.assertEqual(body['code'], 'STATIC_PROXY_FEWER_THAN_TOKENS')
        self.assertEqual((body['proxy_count'], body['token_count']), (1, 2))
        release_run.assert_called_once()
        worker.return_value.start.assert_not_called()

    def test_static_proxy_lines_auto_detected_when_mode_is_kiot(self):
        self.user.role = 'admin'
        db.session.commit()
        with patch.object(appcmt, '_claim_active_run', return_value=(True, None)), \
                patch.object(appcmt, '_create_persisted_run', return_value=1), \
                patch.object(appcmt, '_touch_active_run'), \
                patch.object(appcmt, '_release_active_run') as release_run, \
                patch.object(appcmt.threading, 'Thread') as worker:
            response = self.client.post('/start', json={
                'tokens': 'token-1\ntoken-2',
                'post_ids': '123',
                'fixed': 'Test',
                'use_proxy': True,
                'proxy_mode': 'kiot',
                'proxy_keys': '1.1.1.1:8080:u1:p1',
                'token_concurrency': 2,
            })
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertFalse(body['ok'])
        self.assertTrue(body['needs_confirm'])
        self.assertEqual(body['code'], 'STATIC_PROXY_FEWER_THAN_TOKENS')
        self.assertEqual((body['proxy_count'], body['token_count']), (1, 2))
        release_run.assert_called_once()
        worker.return_value.start.assert_not_called()


if __name__ == '__main__':
    unittest.main()
