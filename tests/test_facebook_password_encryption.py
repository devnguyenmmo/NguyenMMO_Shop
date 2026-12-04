"""Verify key-fetch failures and the encrypted password wire format offline."""
import ast
import base64
import io
import os
from pathlib import Path
import struct
import time
import unittest
from unittest.mock import Mock, patch

import requests
from Crypto.Cipher import AES, PKCS1_v1_5
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes


class FacebookPasswordEncryptionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = Path(__file__).resolve().parents[1] / 'routes' / 'tools.py'
        tree = ast.parse(source.read_text(encoding='utf-8'))
        nodes = [node for node in tree.body if isinstance(node, ast.ClassDef)
                 and node.name in {'FacebookPasswordEncryptor', 'FacebookPasswordEncryptionError'}]
        cls.namespace = dict(os=os, requests=requests, AES=AES, PKCS1_v1_5=PKCS1_v1_5,
                             RSA=RSA, get_random_bytes=get_random_bytes, time=time,
                             io=io, struct=struct, base64=base64, TOOLS_REQUEST_TIMEOUT=60)
        exec(compile(ast.Module(body=nodes, type_ignores=[]), str(source), 'exec'), cls.namespace)
        cls.encryptor = cls.namespace['FacebookPasswordEncryptor']
        cls.error = cls.namespace['FacebookPasswordEncryptionError']
        cls.private_key = RSA.generate(1024)

    def setUp(self):
        self.session = Mock()
        self.namespace['_check_cmt_create_session'] = Mock(return_value=self.session)
        self.namespace['_check_cmt_pick_proxy'] = Mock(return_value=None)
        self.env = patch.dict(os.environ, {'FB_ACCESS_TOKEN_PWD': 'test-token'})
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_missing_token_does_not_send_request(self):
        os.environ.pop('FB_ACCESS_TOKEN_PWD', None)
        with self.assertRaises(self.error) as caught:
            self.encryptor.encrypt('test-password')
        self.assertEqual(caught.exception.status_code, 503)
        self.assertIn('FB_ACCESS_TOKEN_PWD', str(caught.exception))
        self.session.post.assert_not_called()

    def test_invalid_responses_are_rejected_before_rsa(self):
        for payload in (None, [], {'error': {'message': 'private-upstream-detail'}},
                        {}, {'public_key': None, 'key_id': 25},
                        {'public_key': 'key', 'key_id': None},
                        {'public_key': 'key', 'key_id': 256},
                        {'public_key': 'key', 'key_id': True}):
            with self.subTest(payload=payload):
                self.session.post.return_value.json.return_value = payload
                with patch.object(RSA, 'import_key') as import_key:
                    with self.assertRaises(self.error) as caught:
                        self.encryptor.encrypt('test-password')
                    self.assertNotIn('private-upstream-detail', str(caught.exception))
                    import_key.assert_not_called()
                self.session.close.assert_called()

    def test_network_http_and_json_failures_do_not_expose_secrets(self):
        for stage, error in (('post', requests.ConnectionError('test-token')),
                             ('status', requests.HTTPError('test-token')),
                             ('json', ValueError('test-token'))):
            with self.subTest(stage=stage):
                self.session.reset_mock(return_value=True, side_effect=True)
                target = {'post': self.session.post,
                          'status': self.session.post.return_value.raise_for_status,
                          'json': self.session.post.return_value.json}[stage]
                target.side_effect = error
                with self.assertRaises(self.error) as caught:
                    self.encryptor.get_public_key()
                self.assertNotIn('test-token', str(caught.exception))
                self.session.close.assert_called_once()

    def test_invalid_pem_is_a_controlled_failure(self):
        with self.assertRaises(self.error):
            self.encryptor.encrypt('test-password', public_key='not-a-pem')

    def test_successful_fetch_encrypts_a_decryptable_password(self):
        self.session.post.return_value.json.return_value = {
            'public_key': self.private_key.public_key().export_key().decode(), 'key_id': 25,
        }
        encrypted = self.encryptor.encrypt('test-password')
        prefix, version, timestamp, encoded = encrypted.split(':')
        self.assertEqual((prefix, version), ('#PWD_FB4A', '2'))
        data = base64.b64decode(encoded)
        self.assertEqual(data[:2], bytes([1, 25]))
        key_length = struct.unpack('<h', data[14:16])[0]
        key = PKCS1_v1_5.new(self.private_key).decrypt(data[16:16 + key_length], b'')
        aes = AES.new(key, AES.MODE_GCM, nonce=data[2:14])
        aes.update(timestamp.encode())
        tag_start = 16 + key_length
        self.assertEqual(aes.decrypt_and_verify(data[tag_start + 16:], data[tag_start:tag_start + 16]),
                         b'test-password')
        self.session.post.return_value.raise_for_status.assert_called_once()
        self.assertTrue(self.session.post.call_args.kwargs['verify'])
        self.session.close.assert_called_once()

    def test_facebook_login_requires_fb_env_and_reads_dynamically(self):
        import routes.tools as tools_mod
        with patch.object(tools_mod, '_check_cmt_pick_proxy', return_value=None), \
             patch.object(tools_mod, '_check_cmt_create_session', return_value=self.session), \
             patch.object(tools_mod.FacebookLogin, 'ACCESS_TOKEN', None), \
             patch.object(tools_mod.FacebookLogin, 'API_KEY', None), \
             patch.object(tools_mod.FacebookLogin, 'SIG', None), \
             patch.dict(os.environ, {'FB_ACCESS_TOKEN': '', 'FB_API_KEY': '', 'FB_SIG': ''}):
            with self.assertRaises(tools_mod.FacebookPasswordEncryptionError) as caught:
                tools_mod.FacebookLogin('123', '#PWD_FB4A:2:0:abc')
            self.assertEqual(caught.exception.status_code, 503)
            self.assertIn('FB_ACCESS_TOKEN', str(caught.exception))

        with patch.object(tools_mod, '_check_cmt_pick_proxy', return_value=None), \
             patch.object(tools_mod, '_check_cmt_create_session', return_value=self.session), \
             patch.object(tools_mod.FacebookLogin, 'ACCESS_TOKEN', None), \
             patch.object(tools_mod.FacebookLogin, 'API_KEY', None), \
             patch.object(tools_mod.FacebookLogin, 'SIG', None), \
             patch.dict(os.environ, {
                 'FB_ACCESS_TOKEN': 'tok-env',
                 'FB_API_KEY': 'key-env',
                 'FB_SIG': 'sig-env',
             }):
            login = tools_mod.FacebookLogin('123', '#PWD_FB4A:2:0:abc')
            self.assertEqual(login.data['access_token'], 'tok-env')
            self.assertEqual(login.data['api_key'], 'key-env')
            self.assertEqual(login.data['sig'], 'sig-env')
