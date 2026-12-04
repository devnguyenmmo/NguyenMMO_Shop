"""Large OAuth exports fit the configured bound without dropping the limit."""
from flask import request
from tests.security_e2e_helpers import IsolatedShopApp


def test_large_oauth_form_is_accepted_and_oversized_body_is_rejected():
    with IsolatedShopApp(env_overrides={'MAX_CONTENT_LENGTH_MB': None}) as shop:
        assert shop.app.config['MAX_CONTENT_LENGTH'] == 32 * 1024 * 1024
        assert shop.app.config['MAX_FORM_MEMORY_SIZE'] == shop.app.config['MAX_CONTENT_LENGTH']
        # Synthetic token-shaped payload exceeds the old eight-MiB default.
        payload = '\n'.join(f'account{i}@example.test|' + 'x' * 1100 for i in range(8000))
        with shop.app.test_request_context('/admin/products/add', method='POST', data={'accounts_text': payload}):
            assert request.form['accounts_text'] == payload
        with shop.app.test_request_context('/admin/products/add', method='POST',
                                          data={'accounts_text': 'x' * (33 * 1024 * 1024)}):
            from werkzeug.exceptions import RequestEntityTooLarge
            try:
                request.form
            except RequestEntityTooLarge:
                response = shop.app.handle_user_exception(RequestEntityTooLarge())
                assert response[1] == 413
                assert '32 MB' in response[0].get_json()['message']
            else:
                raise AssertionError('Oversized form was accepted')


def test_explicit_body_limit_remains_effective():
    with IsolatedShopApp(env_overrides={'MAX_CONTENT_LENGTH_MB': '2'}) as shop:
        assert shop.app.config['MAX_CONTENT_LENGTH'] == 2 * 1024 * 1024
        assert shop.app.config['MAX_FORM_MEMORY_SIZE'] == 2 * 1024 * 1024


def test_invalid_body_limit_uses_bounded_default():
    with IsolatedShopApp(env_overrides={'MAX_CONTENT_LENGTH_MB': 'invalid'}) as shop:
        assert shop.app.config['MAX_CONTENT_LENGTH'] == 32 * 1024 * 1024
