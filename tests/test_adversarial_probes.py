import pytest
from tests.security_e2e_helpers import IsolatedShopApp, seed_user, login_web_user

@pytest.fixture
def shop_app():
    with IsolatedShopApp(seed_defaults=True) as app_ctx:
        yield app_ctx

def test_rbac_api_access_strict(shop_app):
    # Setup users
    user = seed_user(shop_app.app, 'user', 'user@example.com', 'password', role='user')
    
    # Login as user
    login_web_user(shop_app.client, user['username'], user['password'])
    
    # Try to access admin endpoint. Should be strictly 403 Forbidden.
    # 302 Redirect is insecure if we are already logged in as a lower-privilege user.
    resp = shop_app.client.get('/admin/')
    assert resp.status_code == 403, f"Expected 403, but got {resp.status_code}. Redirect to login is insecure for logged-in users."

def test_dos_rate_limiting_bypass_attempt(shop_app):
    # Attempt to bypass rate limiting by changing user-agent
    client = shop_app.client
    for i in range(350):
        # Using different user agents for each request
        client.get('/', headers={'User-Agent': f'Mozilla/5.0 (Adversarial{i})'})
    
    # If the rate limiter relies on User-Agent, this might bypass it.
    resp = client.get('/')
    assert resp.status_code == 429, "Rate limiter bypassed! User was able to make requests after threshold."
