"""Unit tests cho công cụ Đọc Email (OAuth2 / Graph API) trên /tools/read-mail."""
import os
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault('SECRET_KEY', 'test-secret')
_SAFE_DB_FD, _SAFE_DB_PATH = tempfile.mkstemp(suffix='.db')
os.close(_SAFE_DB_FD)
os.environ['DATABASE_URL'] = f'sqlite:///{_SAFE_DB_PATH}'


def load_app_module():
    import importlib.util
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    spec = importlib.util.spec_from_file_location('shop_app_read_mail', os.path.join(root, 'app.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ReadMailToolTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db_fd, cls.db_path = tempfile.mkstemp(suffix='.db')
        os.close(cls.db_fd)

        app_module = load_app_module()
        cls.app_module = app_module
        from models import db

        cls.app = app_module.create_app()
        cls.app.config.update(
            TESTING=True,
            WTF_CSRF_ENABLED=False,
            RATE_LIMIT_ENABLED=False,
            SQLALCHEMY_DATABASE_URI=f'sqlite:///{cls.db_path}',
        )
        cls.db = db
        with cls.app.app_context():
            db.drop_all()
            db.create_all()
            app_module.seed_vip_tool_products()

            from models import User
            admin = User(
                username='mail_admin',
                email='mail_admin@test.local',
                role='admin',
                is_active=True,
                balance=0,
            )
            admin.set_password('admin12345')
            db.session.add(admin)
            db.session.commit()

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            cls.db.session.remove()
            cls.db.engine.dispose()
        for p in (cls.db_path, _SAFE_DB_PATH):
            try:
                os.unlink(p)
            except OSError:
                pass

    def _login_admin(self, client):
        return client.post(
            '/auth/login',
            data={'username': 'mail_admin', 'password': 'admin12345'},
            follow_redirects=True,
        )

    def test_parse_mail_oauth_line_variants(self):
        from routes.tools import parse_mail_oauth_line

        # 4-part standard format
        res4 = parse_mail_oauth_line('demo1@outlook.com|Pwd#123|rt_demo_token_01|cid_demo_01')
        self.assertTrue(res4['valid'])
        self.assertEqual(res4['email'], 'demo1@outlook.com')
        self.assertEqual(res4['password'], 'Pwd#123')
        self.assertEqual(res4['refresh_token'], 'rt_demo_token_01')
        self.assertEqual(res4['client_id'], 'cid_demo_01')

        # 3-part format (without password)
        res3 = parse_mail_oauth_line('demo2@hotmail.com|rt_demo_token_02|cid_demo_02')
        self.assertTrue(res3['valid'])
        self.assertEqual(res3['email'], 'demo2@hotmail.com')
        self.assertEqual(res3['password'], '')
        self.assertEqual(res3['refresh_token'], 'rt_demo_token_02')
        self.assertEqual(res3['client_id'], 'cid_demo_02')

        # Whitespace/tab separated format
        res_ws = parse_mail_oauth_line('demo3@live.com\tPass99\trt_demo_03\tcid_03')
        self.assertTrue(res_ws['valid'])
        self.assertEqual(res_ws['client_id'], 'cid_03')

        # Invalid line
        bad = parse_mail_oauth_line('only_two_parts|abc')
        self.assertFalse(bad['valid'])

    def test_tools_page_and_read_mail_default_oauth2(self):
        client = self.app.test_client()
        self._login_admin(client)

        tools_resp = client.get('/tools/')
        self.assertEqual(tools_resp.status_code, 200)
        html_tools = tools_resp.get_data(as_text=True)
        self.assertIn('/tools/read-mail', html_tools)
        self.assertIn('Đọc Email', html_tools)

        page_resp = client.get('/tools/read-mail')
        self.assertEqual(page_resp.status_code, 200)
        html_page = page_resp.get_data(as_text=True)
        self.assertIn('value="oauth2" checked', html_page)
        self.assertIn('value="graph"', html_page)

    @patch('routes.tools.read_oauth_mail')
    def test_api_read_mail_messages_oauth2_default_and_empty_inbox(self, mock_post):
        mock_post.return_value = {
            'email': 'box1@outlook.com',
            'status': True,
            'code': '',
            'messages': [],
            'content': 'Connected, inbox empty.',
        }

        client = self.app.test_client()
        self._login_admin(client)

        resp = client.post(
            '/tools/api/read-mail/messages',
            json={'line': 'box1@outlook.com|secretPass|rt_synth_001|cid_synth_001'},
        )
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertTrue(body['status'])
        self.assertTrue(body['empty'])
        self.assertEqual(body['mode'], 'oauth2')
        self.assertEqual(body['messages'], [])

        mock_post.assert_called_once_with('box1@outlook.com', 'rt_synth_001', 'cid_synth_001')

    @patch('routes.tools.read_oauth_mail')
    def test_api_read_mail_messages_populated_and_graph_mode(self, mock_post):
        mock_post.return_value = {
            'email': 'box2@hotmail.com',
            'status': True,
            'code': '',
            'messages': [
                {
                    'uid': 11,
                    'date': '2026-11-11T10:35:26.000Z',
                    'from': [{'name': 'Service Verify', 'address': 'noreply@example.com'}],
                    'subject': 'Xác nhận tài khoản mới',
                    'code': '56924',
                    'message': '<html><head><style>.a{color:red}</style></head><body>Mã xác nhận của bạn là <b>56924</b>.</body></html>',
                }
            ],
        }

        client = self.app.test_client()
        self._login_admin(client)

        resp = client.post(
            '/tools/api/read-mail/messages',
            json={
                'line': 'box2@hotmail.com|pass2|rt_synth_002|cid_synth_002',
                'mode': 'graph',
            },
        )
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertTrue(body['status'])
        self.assertFalse(body['empty'])
        self.assertEqual(body['mode'], 'graph')
        self.assertEqual(len(body['messages']), 1)
        msg = body['messages'][0]
        self.assertEqual(msg['code'], '56924')
        self.assertEqual(msg['from'], 'Service Verify <noreply@example.com>')
        self.assertIn('56924', msg['snippet'])
        self.assertNotIn('<style>', msg['snippet'])

        mock_post.assert_called_once_with('box2@hotmail.com', 'rt_synth_002', 'cid_synth_002')

    @patch('routes.tools.read_oauth_mail')
    def test_api_read_mail_quick_code(self, mock_post):
        mock_post.return_value = {
            'email': 'box3@outlook.com',
            'status': True,
            'code': '884120',
            'content': 'OTP found',
        }

        client = self.app.test_client()
        self._login_admin(client)

        resp = client.post(
            '/tools/api/read-mail/code',
            json={
                'line': 'box3@outlook.com|pass3|rt_synth_003|cid_synth_003',
                'type': 'facebook',
            },
        )
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertTrue(body['status'])
        self.assertEqual(body['code'], '884120')
        self.assertEqual(body['type'], 'facebook')

        mock_post.assert_called_once_with(
            'box3@outlook.com', 'rt_synth_003', 'cid_synth_003', service_type='facebook',
        )

    @patch('routes.tools.read_oauth_mail')
    def test_read_mail_access_log_identifies_caller_without_secrets(self, mock_read):
        from models import ApiKey, User

        token = ApiKey.generate_key()
        with self.app.app_context():
            user_id = User.query.filter_by(username='mail_admin').one().id
            self.db.session.add(ApiKey(user_id=user_id, key_prefix=token[:16],
                                       key_hash=ApiKey.hash_key(token), name='Mail log test'))
            self.db.session.commit()

        mock_read.return_value = {'status': True, 'code': '884120', 'messages': [], 'content': 'Private mail content'}
        web = self.app.test_client()
        self._login_admin(web)
        api = self.app.test_client()
        payload = {'line': 'log-test@example.com|synthetic-password|synthetic-refresh|synthetic-client'}

        with patch.dict(self.app.config, ACCESS_LOG_ENABLED=True), patch.object(self.app_module, '_access_log') as log:
            self.assertEqual(web.post('/tools/api/read-mail/messages?probe=private-query', json=payload).status_code, 200)
            self.assertEqual(api.post('/tools/api/read-mail/code', json=payload,
                                      headers={'Authorization': f'Bearer {token}'}).status_code, 200)
            self.assertEqual(api.post('/tools/api/read-mail/code', json=payload).status_code, 401)

        messages, code, denied = [call.args[0] for call in log.call_args_list]
        self.assertIn(f'user_id={user_id} auth=session', messages)
        self.assertIn(f'user_id={user_id} auth=api_key', code)
        self.assertIn('user_id=- auth=-', denied)
        for line in (messages, code, denied):
            self.assertRegex(line, r' at=\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$')
            for secret in (*payload['line'].split('|'), token, 'private-query', '884120', 'Private mail content'):
                self.assertNotIn(secret, line)


class DirectMicrosoftMailTest(unittest.TestCase):
    def setUp(self):
        import read_email
        self.reader = read_email
        self.token_post = self.enterContext(patch('read_email.requests.post'))
        self.token_post.return_value = MagicMock(status_code=200)
        self.token_post.return_value.json.return_value = {'access_token': 'test-access'}
        self.graph = self.enterContext(patch.object(read_email.OutlookAuth, 'make_request'))
        self.graph.return_value = MagicMock(status_code=200)
        self.graph.return_value.json.return_value = {'value': []}
        self.storage = self.enterContext(patch.object(read_email, 'TokenStorage'))

    def read(self, **kwargs):
        return self.reader.read_oauth_mail('test@outlook.com', 'test-refresh', 'test-client', **kwargs)

    def test_empty_inbox_reads_both_folders_without_storage(self):
        result = self.read()
        self.assertTrue(result['status'])
        self.assertEqual(result['messages'], [])
        self.assertEqual(self.graph.call_count, 2)
        self.assertIn('/Inbox/messages?', self.graph.call_args_list[0].args[1])
        self.assertIn('/JunkEmail/messages?', self.graph.call_args_list[1].args[1])
        self.token_post.assert_called_once_with(
            'https://login.microsoftonline.com/common/oauth2/v2.0/token',
            data={'client_id': 'test-client', 'refresh_token': 'test-refresh',
                  'grant_type': 'refresh_token', 'scope': 'https://graph.microsoft.com/.default'},
            timeout=(5, 25),
        )
        self.storage.assert_not_called()

    def test_messages_and_service_code(self):
        inbox = MagicMock(status_code=200)
        inbox.json.return_value = {'value': [{
            'id': 'mail-1', 'subject': 'Your code: 884120',
            'receivedDateTime': '2026-11-13T10:00:00Z',
            'from': {'emailAddress': {'address': 'security@facebookmail.com'}},
            'body': {'content': '<b>884120</b>', 'contentType': 'html'},
        }]}
        self.graph.side_effect = [inbox, self.graph.return_value]
        result = self.read(service_type='facebook')
        self.assertEqual(result['code'], '884120')
        self.assertEqual(result['messages'][0]['uid'], 'mail-1')
        self.assertEqual(result['messages'][0]['message'], '<b>884120</b>')
        self.assertEqual(self.graph.call_args.kwargs['headers'], {'Authorization': 'Bearer test-access'})

    def test_service_filter_excludes_other_senders(self):
        with patch.object(self.reader.OutlookAuth, 'read_mail', return_value=[{
            'id': 'other', 'sender': 'notice@notfacebook.com', 'subject': 'Code 123456',
            'body': '', 'date': '2026-11-13T10:00:00Z',
        }]):
            result = self.read(service_type='facebook')
        self.assertEqual(result['messages'], [])
        self.assertEqual(result['code'], '')

    def test_rejected_refresh_token_does_not_read_mail(self):
        self.token_post.return_value.status_code = 400
        self.token_post.return_value.json.return_value = {'error': 'invalid_grant'}
        self.assertFalse(self.read()['status'])
        self.graph.assert_not_called()

    def test_folder_failure_is_not_empty_success(self):
        self.graph.return_value.status_code = 503
        with self.assertRaises(self.reader.requests.RequestException):
            self.read()

    def test_token_timeout_propagates(self):
        self.token_post.side_effect = self.reader.requests.Timeout()
        with self.assertRaises(self.reader.requests.Timeout):
            self.read()
        self.graph.assert_not_called()

    def test_otp_extraction_ignores_zip_css_and_plain_numbers(self):
        extract = self.reader.extract_otp_code

        # Email thông báo thêm security info của Microsoft chứa ZIP 98052, entity và CSS
        ms_notice = (
            '<html><head><style>.wrap{max-width:600px;z-index:1000}</style></head><body>'
            '<p>Microsoft account</p>'
            '<p>Security info was added</p>'
            '<p>The following security info was recently added to the Microsoft account '
            'ju**u@hotmail.com on 16/11/2026 22:10:55&#8203;.</p>'
            '<p>Microsoft Corporation, One Microsoft Way, Redmond, WA 98052</p>'
            '</body></html>'
        )
        self.assertEqual(extract('Microsoft account security info was added', ms_notice), '')

        # Email thông báo thường có order/error/copyright/ending in
        plain_notice = (
            'Order #45921 confirmed on 16/11/2026. Error code 4001 does not apply. '
            'Phone ending in 7890. Copyright 2026 Example Inc.'
        )
        self.assertEqual(extract('Order confirmation', plain_notice), '')

    def test_otp_extraction_handles_real_code_formats_with_footer_zip(self):
        extract = self.reader.extract_otp_code

        cases = [
            (
                'Microsoft account security code',
                '<p>Please use the following security code:</p>'
                '<div style="font-size:24px"><b>4829105</b></div>'
                '<p>Microsoft Corporation, One Microsoft Way, Redmond, WA 98052</p>',
                '4829105',
            ),
            (
                'FB-56924 is your confirmation code',
                '<p>Meta Platforms, Inc., Menlo Park, CA 94025</p>',
                '56924',
            ),
            (
                'Google verification code',
                'G-847291 is your Google verification code.',
                '847291',
            ),
            (
                'Verify your email',
                'Enter 619204 to verify your email address.',
                '619204',
            ),
            (
                'Xác nhận tài khoản mới',
                '<html><head><style>.a{font-size:1200%}</style></head>'
                '<body>Mã xác nhận của bạn là <b>56924</b>.</body></html>',
                '56924',
            ),
            (
                'Xác nhận',
                '56924 là mã xác nhận của bạn.',
                '56924',
            ),
        ]
        for subject, body, expected in cases:
            with self.subTest(subject=subject):
                self.assertEqual(extract(subject, body), expected)

    def test_otp_extraction_handles_localized_facebook_subjects(self):
        cases = [
            ('Tu código de confirmación de Facebook es 12345', '12345'),
            ('23456 es tu código de confirmación de Facebook', '23456'),
            ('34567 é seu código de confirmação do Facebook', '34567'),
            ('45678 是你的 Facebook 確認碼', '45678'),
            ('회원님의 Facebook 인증 코드는 01234입니다', '01234'),
            ('56789 is your Facebook confirmation code', '56789'),
            ('Welcome to Facebook', ''),
            ('Tu código de confirmación de Facebook es 123456789', ''),
        ]
        for subject, expected in cases:
            with self.subTest(subject=subject):
                self.assertEqual(self.reader.extract_otp_code(subject, ''), expected)

    def test_read_mail_does_not_bleed_code_to_non_otp_first_message(self):
        with patch.object(self.reader.OutlookAuth, 'read_mail', return_value=[
            {
                'id': 'notice-1',
                'sender': 'account-security-noreply@accountprotection.microsoft.com',
                'subject': 'Microsoft account security info was added',
                'body': '<p>Security info was added.</p><p>Redmond, WA 98052</p>',
                'date': '2026-11-16T15:10:55Z',
            },
            {
                'id': 'otp-2',
                'sender': 'security@facebookmail.com',
                'subject': 'Your code: 884120',
                'body': '<p>884120 is your Facebook confirmation code.</p>',
                'date': '2026-11-16T15:00:00Z',
            },
        ]):
            result = self.read()
        self.assertEqual(result['messages'][0]['code'], '')
        self.assertEqual(result['messages'][1]['code'], '884120')
        self.assertEqual(result['code'], '884120')


if __name__ == '__main__':
    unittest.main()
