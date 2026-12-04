"""Network failures must finish without hanging a web worker."""
import unittest
from unittest.mock import Mock, patch
import requests
from routes.facebook_api import FacebookAPI


class FacebookAPIConnectionTests(unittest.TestCase):
    def test_user_lookup_has_connection_and_read_deadlines_and_verified_tls(self):
        with patch('routes.facebook_api.requests.get', return_value=Mock(
                json=lambda: {'id': '123'})) as get:
            api = FacebookAPI('test-only-token')
        self.assertEqual(api.user_id, '123')
        self.assertEqual(get.call_args.kwargs['timeout'], (5, 30))
        self.assertTrue(get.call_args.kwargs['verify'])

    def test_user_lookup_timeout_returns_error(self):
        with patch('routes.facebook_api.requests.get', side_effect=requests.Timeout('test timeout')):
            with self.assertRaisesRegex(Exception, 'test timeout'):
                FacebookAPI('test-only-token')

    def test_mutation_timeout_returns_failure(self):
        api = FacebookAPI('test-only-token', user_id='123')
        with patch('routes.facebook_api.requests.post', side_effect=requests.Timeout('test timeout')) as post:
            self.assertFalse(api._set_profile_picture('photo-test'))
        self.assertEqual(post.call_args.kwargs['timeout'], (5, 30))
        self.assertTrue(post.call_args.kwargs['verify'])
