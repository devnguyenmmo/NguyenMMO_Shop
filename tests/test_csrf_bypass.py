import pytest
from tests.security_e2e_helpers import IsolatedShopApp, seed_user, login_web_user

@pytest.fixture
def shop_app():
    with IsolatedShopApp(seed_defaults=True) as app_ctx:
        yield app_ctx

def test_csrf_bypass(shop_app):
    user = seed_user(shop_app.app, 'user', 'u@example.com', 'password', role='user')
    # Use login_web_user which does a GET+POST to handle CSRF token,
    # but then we do a POST without CSRF
    client = shop_app.client
    login_web_user(client, user['username'], user['password'])
    
    # POST without CSRF token
    resp = client.post('/account/profile', data={'email': 'new@example.com'}, follow_redirects=False)
    
    # Should be 400 or 403
    assert resp.status_code in [400, 403]
