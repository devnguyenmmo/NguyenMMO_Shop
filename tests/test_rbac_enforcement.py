import pytest
from tests.security_e2e_helpers import IsolatedShopApp, seed_user, login_web_user

@pytest.fixture
def shop_app():
    with IsolatedShopApp(seed_defaults=True) as app_ctx:
        yield app_ctx

def test_rbac_api_access_enforced(shop_app):
    user = seed_user(shop_app.app, 'user', 'user@example.com', 'password', role='user')
    login_web_user(shop_app.client, user['username'], user['password'])
    
    resp = shop_app.client.get('/admin/')
    # Ideally it should be 403. If it's 302, it might be redirecting to login.
    assert resp.status_code == 403
