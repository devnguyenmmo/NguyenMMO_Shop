"""Comment runtime regressions without network calls, workers, or persisted runs."""

from concurrent.futures import Future
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, mock_open, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import appcmt


class InlineExecutor:
    def __init__(self, max_workers):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def submit(self, function, *args):
        future = Future()
        try:
            future.set_result(function(*args))
        except Exception as exc:
            future.set_exception(exc)
        return future


class CommentRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.state = appcmt.JobState(owner_user_id=1)
        self.state.running = True
        self.post = self.enterContext(patch.object(appcmt.FB_SESSION, 'post'))
        self.enterContext(patch.object(appcmt, 'ThreadPoolExecutor', InlineExecutor))
        self.enterContext(patch.object(appcmt, '_append_persisted_item'))
        self.finalize = self.enterContext(patch.object(appcmt, '_finalize_persisted_run'))
        self.enterContext(patch('builtins.open', mock_open()))
        self.enterContext(patch('builtins.print'))

    def run_engine(self, replies, target=8, delay=0):
        calls = 0

        def respond(*args, **kwargs):
            nonlocal calls
            calls += 1
            # Keep a broken retry loop finite when reproducing the regression.
            if calls > max(4, len(replies)):
                self.state.mark_stop()
            status, body = replies[min(calls - 1, len(replies) - 1)]
            return Mock(status_code=status, headers={}, json=Mock(return_value=body))

        self.post.side_effect = respond
        appcmt.start_commenting_engine(
            ['test-token'], ['123'], target, target, 'test comment', None,
            target, target, delay, delay, use_proxy=False,
            prevalidated_token_info=[{'token': 'test-token', 'uid': '456', 'name': ''}],
            job_state=self.state,
        )

    def test_graph_fallback_detects_proxy_http_failure(self):
        fb = appcmt.FacebookAPI('test-token', user_id='456')
        fb.proxy_url = 'http://proxy.test:8080'
        fb.session = Mock()
        fb.session.post.return_value = Mock(status_code=407, headers={}, text='proxy')
        fb.last_error_kind = 'invalid_query'
        fb.last_error_code = 1
        self.assertEqual(fb._comment_via_graph_edge('123', 'text'), (False, None))
        self.assertEqual(fb.last_error_kind, 'proxy')
        self.assertIsNone(fb.last_error_code)

    def test_graph_fallback_detects_proxy_connection_failure(self):
        fb = appcmt.FacebookAPI('test-token', user_id='456')
        fb.proxy_url = 'http://proxy.test:8080'
        fb.session = Mock()
        fb.session.post.side_effect = appcmt.requests.exceptions.ProxyError('proxy unavailable')
        self.assertEqual(fb._comment_via_graph_edge('123', 'text'), (False, None))
        self.assertEqual(fb.last_error_kind, 'proxy')

    def test_graph_fallback_reports_its_own_network_error(self):
        fb = appcmt.FacebookAPI('test-token', user_id='456')
        fb.session = Mock()
        fb.session.post.side_effect = appcmt.requests.exceptions.ConnectionError('offline')
        fb.last_error_kind = 'invalid_query'
        self.assertEqual(fb._comment_via_graph_edge('123', 'text'), (False, None))
        self.assertEqual(fb.last_error_kind, 'network')

    def test_graph_fallback_keeps_permanent_facebook_restriction(self):
        fb = appcmt.FacebookAPI('test-token', user_id='456')
        fb.session = Mock()
        fb.session.post.return_value = Mock(status_code=403, headers={}, json=Mock(
            return_value={'error': {'code': 190, 'message': 'Expired token'}}))
        fb.last_error_kind = 'invalid_query'
        self.assertEqual(fb._comment_via_graph_edge('123', 'text'), (False, None))
        self.assertEqual(fb.last_error_code, 190)
        self.assertIsNone(fb.last_error_kind)
        fb.session.post.assert_called_once()

    def test_invalid_query_stops_after_one_attempt(self):
        self.run_engine([(200, {'errors': [{
            'summary': 'Incorrect Query',
            'description': 'The query provided was invalid.',
            'code': 1,
        }]})])
        self.assertEqual(self.post.call_count, 2)
        self.assertIn('/123/comments', self.post.call_args_list[-1].args[0])
        self.assertFalse(self.state.running)
        self.assertEqual(self.state.grand_total, 0)
        self.assertEqual(len(self.state.comment_links), 1)
        self.assertIn('Incorrect Query', self.state.comment_links[0]['status'])
        self.assertIn('code 1', self.state.comment_links[0]['status'])
        self.assertIn('truy vấn Facebook', self.state.token_stats['456']['status'])
        self.finalize.assert_called_once_with(None, None, 'failed')

    def test_http_error_keeps_facebook_error_details(self):
        self.run_engine([(400, {'error': {
            'message': 'Incorrect Query: The query provided was invalid.',
            'code': 1, 'error_subcode': 0,
        }})])
        self.assertEqual(self.post.call_count, 2)
        self.assertIn('/123/comments', self.post.call_args_list[-1].args[0])
        self.assertIn('Incorrect Query', self.state.comment_links[0]['status'])
        self.assertIn('subcode 0', self.state.comment_links[0]['status'])
        self.finalize.assert_called_once_with(None, None, 'failed')

    def test_repeated_other_errors_are_bounded(self):
        self.run_engine([(500, {'error': {'message': 'Temporary server failure', 'code': 2}})])
        self.assertEqual(self.post.call_count, 3)
        self.assertEqual(self.state.grand_total, 0)
        self.assertFalse(self.state.running)
        self.finalize.assert_called_once_with(None, None, 'failed')

    def test_retry_waits_for_configured_delay_and_can_be_stopped(self):
        with patch.object(appcmt.time, 'sleep', side_effect=lambda _: self.state.mark_stop()) as sleep:
            self.run_engine([(500, {'error': {'message': 'Temporary server failure', 'code': 2}})], delay=15)
        self.assertEqual(self.post.call_count, 1)
        sleep.assert_called_once()
        self.assertIn('Người dùng dừng', self.state.token_stats['456']['status'])
        self.finalize.assert_called_once_with(None, None, 'stopped')

    def test_success_still_counts_only_created_comments(self):
        self.run_engine([(200, {'data': {'comment_create': {'comment': {'id': '123_789'}}}})], target=2)
        self.assertEqual(self.post.call_count, 2)
        self.assertEqual(self.state.grand_total, 2)
        self.assertEqual(self.state.completed_post_ids, ['123'])
        self.assertFalse(self.state.running)
        self.finalize.assert_called_once_with(None, None, 'completed')

    def test_facebook_token_rejection_still_stops(self):
        self.run_engine([(200, {'error': {'message': 'Invalid token', 'code': 190}})])
        self.post.assert_called_once()
        self.assertIn('Token die', self.state.token_stats['456']['status'])
        self.finalize.assert_called_once_with(None, None, 'failed')

    def test_success_resets_consecutive_error_limit(self):
        error = (500, {'error': {'message': 'Temporary server failure', 'code': 2}})
        success = (200, {'data': {'comment_create': {'comment': {'id': '123_789'}}}})
        self.run_engine([error, error, success, error, error, success], target=2)
        self.assertEqual(self.post.call_count, 6)
        self.assertEqual(self.state.grand_total, 2)
        self.finalize.assert_called_once_with(None, None, 'completed')

    def test_default_count_and_delay_ranges(self):
        with patch.object(appcmt, 'save_config') as save_config:
            saved = appcmt.save_comment_config_from_payload({})
        self.assertEqual((saved['count_min'], saved['count_max']), (10, 12))
        self.assertEqual((saved['delay_min'], saved['delay_max']), (15, 20))
        config = save_config.call_args.args[0]
        self.assertEqual(config['count_per_token'], '10-12')
        self.assertEqual(config['delay_between_cmt'], '15-20')

    def test_proxy_error_loop_is_bounded(self):
        """Every attempt failing with a proxy error must stop, not spin at (0/target) forever."""
        attempts = []

        def fail(self, post_id, text, image_path=None):
            attempts.append(post_id)
            self.last_error_kind = 'proxy'
            self.last_error_message = 'proxy down'
            self.last_error_code = None
            self.last_error_subcode = None
            self.last_error_api_code = None
            return (False, None)

        with patch.object(appcmt, 'kiot_current_proxy_result',
                           return_value={'proxy_url': 'http://p:8080', 'ip': '1.1.1.1'}),              patch.object(appcmt, 'change_proxy_ip',
                          return_value={'proxy_url': 'http://p:8080', 'ip': '1.1.1.1'}),              patch.object(appcmt.FacebookAPI, 'comment_on_post', autospec=True, side_effect=fail):
            appcmt.start_commenting_engine(
                ['test-token'], ['123'], 8, 8, 'test comment', None,
                8, 8, 0, 0, use_proxy=True, proxy_keys=['k1'],
                prevalidated_token_info=[{'token': 'test-token', 'uid': '456', 'name': ''}],
                job_state=self.state,
            )
        self.assertLessEqual(len(attempts), 5)
        self.assertFalse(self.state.running)
        self.assertEqual(self.state.grand_total, 0)
        self.finalize.assert_called_once_with(None, None, 'failed')
        self.assertIn('Dừng', self.state.token_stats['456']['status'])

    def test_consecutive_proxy_errors_hit_new_circuit_breaker(self):
        """With several strict proxies, repeated proxy failures must trip the new breaker."""
        def fail(self, post_id, text, image_path=None):
            self.last_error_kind = 'proxy'
            self.last_error_message = 'proxy down'
            self.last_error_code = None
            self.last_error_subcode = None
            self.last_error_api_code = None
            return (False, None)

        with patch.object(appcmt, 'kiot_current_proxy_result',
                           return_value={'proxy_url': 'http://p:8080', 'ip': '1.1.1.1'}),              patch.object(appcmt, 'change_proxy_ip',
                          return_value={'proxy_url': 'http://p:8080', 'ip': '1.1.1.1'}),              patch.object(appcmt.FacebookAPI, 'comment_on_post', autospec=True, side_effect=fail):
            appcmt.start_commenting_engine(
                ['test-token'], ['123'], 8, 8, 'test comment', None,
                8, 8, 0, 0, use_proxy=True, proxy_keys=['k1', 'k2', 'k3', 'k4', 'k5'],
                proxy_strict=True,
                prevalidated_token_info=[{'token': 'test-token', 'uid': '456', 'name': ''}],
                job_state=self.state,
            )
        self.assertFalse(self.state.running)
        self.finalize.assert_called_once_with(None, None, 'failed')

    def test_stop_rejects_mismatched_session(self):
        job = appcmt.JobState(owner_user_id=1)
        job.running = True
        job.session_id = 'abc123'
        with patch.object(appcmt, '_current_user_id', return_value=1),              patch.object(appcmt, '_get_user_job', return_value=job):
            with appcmt.app.test_request_context('/stop', method='POST', json={'session_id': 'other999'}):
                resp = appcmt.stop()
        status = resp[1] if isinstance(resp, tuple) else resp.status_code
        self.assertEqual(status, 409)
        self.assertTrue(job.running)

    def test_stop_accepts_matching_session(self):
        job = appcmt.JobState(owner_user_id=1)
        job.running = True
        job.session_id = 'abc123'
        with patch.object(appcmt, '_current_user_id', return_value=1),              patch.object(appcmt, '_get_user_job', return_value=job):
            with appcmt.app.test_request_context('/stop', method='POST', json={'session_id': 'abc123'}):
                resp = appcmt.stop()
        data = resp.get_json() if not isinstance(resp, tuple) else resp[0].get_json()
        self.assertTrue(data['ok'])
        self.assertTrue(job.stop_requested())
        self.assertFalse(job.running)

    def test_delay_range_cannot_be_lower_than_fifteen_seconds(self):
        with patch.object(appcmt, 'save_config'):
            saved = appcmt.save_comment_config_from_payload({'delay_min': '10', 'delay_max': '12'})
        self.assertEqual((saved['delay_min'], saved['delay_max']), (15, 15))

    def test_cannot_access_object_id_translates_and_stops_single_post(self):
        self.run_engine([
            (200, {'errors': [{
                'summary': 'Incorrect Query',
                'description': 'The query provided was invalid.',
                'code': 1,
            }]}),
            (400, {'error': {
                'message': '(#200) Cannot access object_id: 1602722431895374',
                'type': 'OAuthException',
                'code': 200,
            }}),
        ], target=3, delay=0)
        self.assertEqual(self.post.call_count, 2)
        self.assertFalse(self.state.running)
        self.assertEqual(self.state.grand_total, 0)
        self.assertEqual(len(self.state.comment_links), 1)
        status_text = self.state.comment_links[0]['status']
        self.assertIn('Không truy cập được bài viết 1602722431895374', status_text)
        self.assertIn('code 200', status_text)
        self.finalize.assert_called_once_with(None, None, 'failed')

    def test_cannot_access_object_id_continues_to_other_posts(self):
        replies = [
            (400, {'error': {
                'message': '(#200) Cannot access object_id: 1602722431895374',
                'type': 'OAuthException',
                'code': 200,
            }}),
            (200, {'data': {'comment_create': {'comment': {'id': '999_111'}}}}),
        ]
        calls = 0

        def respond(*args, **kwargs):
            nonlocal calls
            calls += 1
            status, body = replies[min(calls - 1, len(replies) - 1)]
            return Mock(status_code=status, headers={}, json=Mock(return_value=body))

        self.post.side_effect = respond
        appcmt.start_commenting_engine(
            ['test-token'], ['1602722431895374', '999'], 1, 1, 'test comment', None,
            1, 1, 0, 0, use_proxy=False,
            prevalidated_token_info=[{'token': 'test-token', 'uid': '456', 'name': ''}],
            job_state=self.state,
        )
        self.assertEqual(self.post.call_count, 2)
        self.assertEqual(self.state.grand_total, 1)
        self.assertEqual(len(self.state.comment_links), 2)
        self.finalize.assert_called_once_with(None, None, 'completed')

    def test_stop_cleans_orphaned_session_when_not_running(self):
        with patch.object(appcmt, '_current_user_id', return_value=1), \
             patch.object(appcmt, '_get_user_job', return_value=None), \
             patch.object(appcmt, '_finalize_orphaned_running_session') as finalize_orphan:
            with appcmt.app.test_request_context('/stop', method='POST', json={'session_id': '36d64b67486c'}):
                resp = appcmt.stop()
        data = resp.get_json() if not isinstance(resp, tuple) else resp[0].get_json()
        self.assertTrue(data['ok'])
        finalize_orphan.assert_called_once()
        self.assertEqual(finalize_orphan.call_args.args[1:], (1, '36d64b67486c'))

    def test_static_proxy_assigns_one_distinct_proxy_per_token_when_enough_proxies(self):
        recorded_assignments = []
        orig_facebook_api = appcmt.FacebookAPI

        def capture_api(access_token, proxy_url=None, user_id=None):
            recorded_assignments.append((str(user_id), proxy_url))
            return orig_facebook_api(access_token, proxy_url=proxy_url, user_id=user_id)

        mock_session = Mock()
        mock_session.post.return_value = Mock(
            status_code=200,
            headers={},
            json=Mock(return_value={'data': {'comment_create': {'comment': {'id': '123_1'}}}}),
        )
        proxies = ['1.1.1.1:8080:u1:p1', '1.0.0.1:8080:u2:p2', '8.8.8.8:8080:u3:p3']
        token_info = [
            {'token': 'tok1', 'uid': '101', 'name': ''},
            {'token': 'tok2', 'uid': '102', 'name': ''},
            {'token': 'tok3', 'uid': '103', 'name': ''},
        ]
        with patch.object(appcmt, 'FacebookAPI', side_effect=capture_api), \
             patch.object(appcmt, 'build_proxy_session', return_value=mock_session), \
             patch.object(appcmt, 'get_current_proxy_ip', return_value='1.1.1.1'):
            appcmt.start_commenting_engine(
                ['tok1', 'tok2', 'tok3'], ['123'], 10, 10, 'test comment', None,
                1, 1, 0, 0, use_proxy=True, proxy_keys=proxies, token_concurrency=3,
                prevalidated_token_info=token_info,
                job_state=self.state,
            )

        self.assertEqual(self.state.grand_total, 3)
        self.assertEqual(recorded_assignments, [
            ('101', 'http://u1:p1@1.1.1.1:8080'),
            ('102', 'http://u2:p2@1.0.0.1:8080'),
            ('103', 'http://u3:p3@8.8.8.8:8080'),
        ])
        self.finalize.assert_called_once_with(None, None, 'completed')

    def test_static_proxy_distributes_evenly_when_fewer_proxies_than_tokens(self):
        recorded_assignments = []
        orig_facebook_api = appcmt.FacebookAPI

        def capture_api(access_token, proxy_url=None, user_id=None):
            recorded_assignments.append((str(user_id), proxy_url))
            return orig_facebook_api(access_token, proxy_url=proxy_url, user_id=user_id)

        mock_session = Mock()
        mock_session.post.return_value = Mock(
            status_code=200,
            headers={},
            json=Mock(return_value={'data': {'comment_create': {'comment': {'id': '123_1'}}}}),
        )
        proxies = ['1.1.1.1:8080:u1:p1', '1.0.0.1:8080:u2:p2']
        token_info = [
            {'token': 'tok1', 'uid': '101', 'name': ''},
            {'token': 'tok2', 'uid': '102', 'name': ''},
            {'token': 'tok3', 'uid': '103', 'name': ''},
            {'token': 'tok4', 'uid': '104', 'name': ''},
        ]
        with patch.object(appcmt, 'FacebookAPI', side_effect=capture_api), \
             patch.object(appcmt, 'build_proxy_session', return_value=mock_session), \
             patch.object(appcmt, 'get_current_proxy_ip', return_value='1.1.1.1'):
            appcmt.start_commenting_engine(
                ['tok1', 'tok2', 'tok3', 'tok4'], ['123'], 10, 10, 'test comment', None,
                1, 1, 0, 0, use_proxy=True, proxy_keys=proxies, token_concurrency=4,
                prevalidated_token_info=token_info,
                job_state=self.state,
            )

        self.assertEqual(self.state.grand_total, 4)
        self.assertEqual(recorded_assignments, [
            ('101', 'http://u1:p1@1.1.1.1:8080'),
            ('102', 'http://u2:p2@1.0.0.1:8080'),
            ('103', 'http://u1:p1@1.1.1.1:8080'),
            ('104', 'http://u2:p2@1.0.0.1:8080'),
        ])
        self.finalize.assert_called_once_with(None, None, 'completed')

    def test_static_proxy_exclusive_mode_uses_spare_proxy_without_stealing_reserved(self):
        recorded_attempts = []
        orig_facebook_api = appcmt.FacebookAPI

        def capture_api(access_token, proxy_url=None, user_id=None):
            recorded_attempts.append((str(user_id), proxy_url))
            return orig_facebook_api(access_token, proxy_url=proxy_url, user_id=user_id)

        def build_session(proxy_url):
            session = Mock()
            if '1.1.1.1' in proxy_url:
                session.post.side_effect = appcmt.requests.exceptions.ProxyError('p0 dead')
            else:
                session.post.return_value = Mock(
                    status_code=200,
                    headers={},
                    json=Mock(return_value={'data': {'comment_create': {'comment': {'id': '123_1'}}}}),
                )
            return session

        proxies = [
            '1.1.1.1:8080:u1:p1',
            '1.0.0.1:8080:u2:p2',
            '8.8.8.8:8080:u3:p3',
            '8.8.4.4:8080:u4:p4',
        ]
        token_info = [
            {'token': 'tok1', 'uid': '101', 'name': ''},
            {'token': 'tok2', 'uid': '102', 'name': ''},
            {'token': 'tok3', 'uid': '103', 'name': ''},
        ]
        with patch.object(appcmt, 'FacebookAPI', side_effect=capture_api), \
             patch.object(appcmt, 'build_proxy_session', side_effect=build_session):
            appcmt.start_commenting_engine(
                ['tok1', 'tok2', 'tok3'], ['123'], 10, 10, 'test comment', None,
                1, 1, 0, 0, use_proxy=True, proxy_keys=proxies, proxy_mode='static',
                proxy_strict=True, token_concurrency=2,
                prevalidated_token_info=token_info,
                job_state=self.state,
            )

        self.assertEqual(self.state.grand_total, 3)
        self.assertEqual(recorded_attempts, [
            ('101', 'http://u1:p1@1.1.1.1:8080'),
            ('101', 'http://u4:p4@8.8.4.4:8080'),
            ('102', 'http://u2:p2@1.0.0.1:8080'),
            ('103', 'http://u3:p3@8.8.8.8:8080'),
        ])
        self.assertEqual(self.state.token_stats['101']['ip'], '8.8.4.4:8080')
        self.assertEqual(self.state.token_stats['102']['ip'], '1.0.0.1:8080')
        self.assertEqual(self.state.token_stats['103']['ip'], '8.8.8.8:8080')
        self.finalize.assert_called_once_with(None, None, 'completed')

    def test_static_proxy_exclusive_mode_stops_when_no_spare_proxy_left(self):
        recorded_attempts = []
        orig_facebook_api = appcmt.FacebookAPI

        def capture_api(access_token, proxy_url=None, user_id=None):
            recorded_attempts.append((str(user_id), proxy_url))
            return orig_facebook_api(access_token, proxy_url=proxy_url, user_id=user_id)

        def build_session(proxy_url):
            session = Mock()
            if '1.1.1.1' in proxy_url:
                session.post.side_effect = appcmt.requests.exceptions.ProxyError('p0 dead')
            else:
                session.post.return_value = Mock(
                    status_code=200,
                    headers={},
                    json=Mock(return_value={'data': {'comment_create': {'comment': {'id': '123_1'}}}}),
                )
            return session

        proxies = ['1.1.1.1:8080:u1:p1', '1.0.0.1:8080:u2:p2', '8.8.8.8:8080:u3:p3']
        token_info = [
            {'token': 'tok1', 'uid': '101', 'name': ''},
            {'token': 'tok2', 'uid': '102', 'name': ''},
            {'token': 'tok3', 'uid': '103', 'name': ''},
        ]
        with patch.object(appcmt, 'FacebookAPI', side_effect=capture_api), \
             patch.object(appcmt, 'build_proxy_session', side_effect=build_session):
            appcmt.start_commenting_engine(
                ['tok1', 'tok2', 'tok3'], ['123'], 10, 10, 'test comment', None,
                1, 1, 0, 0, use_proxy=True, proxy_keys=proxies, proxy_mode='static',
                proxy_strict=True, token_concurrency=3,
                prevalidated_token_info=token_info,
                job_state=self.state,
            )

        self.assertEqual(self.state.grand_total, 2)
        self.assertEqual(recorded_attempts, [
            ('101', 'http://u1:p1@1.1.1.1:8080'),
            ('102', 'http://u2:p2@1.0.0.1:8080'),
            ('103', 'http://u3:p3@8.8.8.8:8080'),
        ])
        self.assertIn('Hết proxy dự phòng', self.state.token_stats['101']['status'])
        self.finalize.assert_called_once_with(None, None, 'failed')

    def test_static_proxy_shared_mode_avoids_concurrent_collision_on_busy_proxy(self):
        import concurrent.futures
        import threading

        lock = threading.Lock()
        active_by_proxy = {}
        max_concurrent_by_proxy = {}
        total_by_proxy = {}
        first_started = threading.Event()
        release_first = threading.Event()
        first_done = threading.Event()
        second_wave_on_free = threading.Event()

        def fake_comment(api_self, post_id, text, image_path=None):
            proxy_url = api_self.proxy_url
            uid = str(api_self.user_id)
            with lock:
                active_by_proxy[proxy_url] = active_by_proxy.get(proxy_url, 0) + 1
                total_by_proxy[proxy_url] = total_by_proxy.get(proxy_url, 0) + 1
                max_concurrent_by_proxy[proxy_url] = max(
                    max_concurrent_by_proxy.get(proxy_url, 0),
                    active_by_proxy[proxy_url],
                )
            try:
                if uid == '101':
                    first_started.set()
                    release_first.wait(timeout=5)
                elif uid == '102':
                    first_started.wait(timeout=5)
                elif uid == '103':
                    second_wave_on_free.set()
                    release_first.set()
                    first_done.wait(timeout=5)
            finally:
                with lock:
                    active_by_proxy[proxy_url] -= 1
                if uid == '101':
                    first_done.set()
            return True, f'{post_id}_{uid}'

        proxies = ['1.1.1.1:8080:u1:p1', '1.0.0.1:8080:u2:p2']
        token_info = [
            {'token': 'tok1', 'uid': '101', 'name': ''},
            {'token': 'tok2', 'uid': '102', 'name': ''},
            {'token': 'tok3', 'uid': '103', 'name': ''},
            {'token': 'tok4', 'uid': '104', 'name': ''},
        ]
        with patch.object(appcmt, 'ThreadPoolExecutor', concurrent.futures.ThreadPoolExecutor), \
             patch.object(appcmt.FacebookAPI, 'comment_on_post', autospec=True, side_effect=fake_comment), \
             patch.object(appcmt, 'build_proxy_session', return_value=Mock()):
            appcmt.start_commenting_engine(
                ['tok1', 'tok2', 'tok3', 'tok4'], ['123'], 10, 10, 'test comment', None,
                1, 1, 0, 0, use_proxy=True, proxy_keys=proxies, proxy_mode='static',
                proxy_strict=True, token_concurrency=2,
                prevalidated_token_info=token_info,
                job_state=self.state,
            )

        self.assertTrue(second_wave_on_free.is_set())
        self.assertEqual(self.state.grand_total, 4)
        self.assertEqual(total_by_proxy, {
            'http://u1:p1@1.1.1.1:8080': 2,
            'http://u2:p2@1.0.0.1:8080': 2,
        })
        self.assertEqual(max_concurrent_by_proxy, {
            'http://u1:p1@1.1.1.1:8080': 1,
            'http://u2:p2@1.0.0.1:8080': 1,
        })
        self.finalize.assert_called_once_with(None, None, 'completed')

    def test_static_proxy_shared_mode_keeps_exact_even_quota_for_seven_tokens_three_proxies(self):
        import concurrent.futures
        import threading

        lock = threading.Lock()
        total_by_proxy = {}
        first_started = threading.Event()
        release_first = threading.Event()

        def fake_comment(api_self, post_id, text, image_path=None):
            proxy_url = api_self.proxy_url
            uid = str(api_self.user_id)
            with lock:
                total_by_proxy[proxy_url] = total_by_proxy.get(proxy_url, 0) + 1
                seen_total = sum(total_by_proxy.values())
            if uid == '101':
                first_started.set()
                release_first.wait(timeout=5)
            else:
                first_started.wait(timeout=5)
                if seen_total >= 6:
                    release_first.set()
            return True, f'{post_id}_{uid}'

        proxies = ['1.1.1.1:8080:u1:p1', '1.0.0.1:8080:u2:p2', '8.8.8.8:8080:u3:p3']
        token_info = [{'token': f'tok{i}', 'uid': str(100 + i), 'name': ''} for i in range(1, 8)]
        with patch.object(appcmt, 'ThreadPoolExecutor', concurrent.futures.ThreadPoolExecutor), \
             patch.object(appcmt.FacebookAPI, 'comment_on_post', autospec=True, side_effect=fake_comment), \
             patch.object(appcmt, 'build_proxy_session', return_value=Mock()):
            appcmt.start_commenting_engine(
                [t['token'] for t in token_info], ['123'], 10, 10, 'test comment', None,
                1, 1, 0, 0, use_proxy=True, proxy_keys=proxies, proxy_mode='static',
                proxy_strict=True, token_concurrency=3,
                prevalidated_token_info=token_info,
                job_state=self.state,
            )

        self.assertEqual(self.state.grand_total, 7)
        self.assertEqual(sorted(total_by_proxy.values()), [2, 2, 3])
        self.finalize.assert_called_once_with(None, None, 'completed')

    def test_static_proxy_canonical_dedupe_and_port_display(self):
        recorded_assignments = []
        orig_facebook_api = appcmt.FacebookAPI

        def capture_api(access_token, proxy_url=None, user_id=None):
            recorded_assignments.append((str(user_id), proxy_url))
            return orig_facebook_api(access_token, proxy_url=proxy_url, user_id=user_id)

        mock_session = Mock()
        mock_session.post.return_value = Mock(
            status_code=200,
            headers={},
            json=Mock(return_value={'data': {'comment_create': {'comment': {'id': '123_1'}}}}),
        )
        proxies = [
            '1.1.1.1:10001:u1:p1',
            'http://u1:p1@1.1.1.1:10001',
            '1.1.1.1:10002:u2:p2',
        ]
        token_info = [
            {'token': 'tok1', 'uid': '101', 'name': ''},
            {'token': 'tok2', 'uid': '102', 'name': ''},
        ]
        with patch.object(appcmt, 'FacebookAPI', side_effect=capture_api), \
             patch.object(appcmt, 'build_proxy_session', return_value=mock_session):
            appcmt.start_commenting_engine(
                ['tok1', 'tok2'], ['123'], 10, 10, 'test comment', None,
                1, 1, 0, 0, use_proxy=True, proxy_keys=proxies, proxy_mode='static',
                proxy_strict=True, token_concurrency=2,
                prevalidated_token_info=token_info,
                job_state=self.state,
            )

        self.assertEqual(recorded_assignments, [
            ('101', 'http://u1:p1@1.1.1.1:10001'),
            ('102', 'http://u2:p2@1.1.1.1:10002'),
        ])
        self.assertEqual(self.state.token_stats['101']['ip'], '1.1.1.1:10001')
        self.assertEqual(self.state.token_stats['102']['ip'], '1.1.1.1:10002')
        self.finalize.assert_called_once_with(None, None, 'completed')


class CommentPersistenceTests(unittest.TestCase):
    def test_append_persisted_item_counts_hien_as_success(self):
        fake_run = Mock(id=10, total_count=0, success_count=0, failed_count=0)
        with patch.object(appcmt, '_db_ready', return_value=True), \
             patch.object(appcmt, '_with_app_context', side_effect=lambda _app, cb: cb()), \
             patch.object(appcmt, 'CommentConsoleRun') as run_model, \
             patch.object(appcmt, 'CommentConsoleRunItem') as item_model, \
             patch.object(appcmt, 'db') as fake_db:
            run_model.query.get.return_value = fake_run
            appcmt._append_persisted_item(None, 10, '456', 'https://fb.com/1', 'hi', 'Hiện', 'tok')
            appcmt._append_persisted_item(None, 10, '456', '', 'hi', 'Không truy cập được bài viết 1 (code 200)', 'tok')
        self.assertEqual(fake_run.total_count, 2)
        self.assertEqual(fake_run.success_count, 1)
        self.assertEqual(fake_run.failed_count, 1)
        self.assertEqual(item_model.call_count, 2)
        self.assertEqual(fake_db.session.commit.call_count, 2)

    def test_finalize_orphaned_running_session_marks_stopped(self):
        fake_run = Mock(id=64, status='running', finished_at=None, updated_at=None)
        fake_app = Mock(extensions={'sqlalchemy': object()})
        with patch.object(appcmt, '_with_app_context', side_effect=lambda _app, cb: cb()), \
             patch.object(appcmt, '_release_active_run') as release_active, \
             patch.object(appcmt, 'CommentConsoleRun') as run_model, \
             patch.object(appcmt, 'db') as fake_db:
            run_model.query.filter_by.return_value.first.return_value = fake_run
            result = appcmt._finalize_orphaned_running_session(fake_app, 1, '36d64b67486c')
        self.assertEqual(result, 64)
        self.assertEqual(fake_run.status, 'stopped')
        self.assertIsNotNone(fake_run.finished_at)
        fake_db.session.commit.assert_called_once()
        release_active.assert_called_once_with(fake_app, 1, '36d64b67486c')


if __name__ == '__main__':
    unittest.main()
