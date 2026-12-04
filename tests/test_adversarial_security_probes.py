import pytest
from tests.security_e2e_helpers import IsolatedShopApp, seed_user, login_web_user

@pytest.fixture
def shop_app():
    with IsolatedShopApp(seed_defaults=True) as app_ctx:
        yield app_ctx

def test_adversarial_csrf_invalid_token(shop_app):
    # Try sending an invalid CSRF token (random string)
    client = shop_app.client
    # Get to the login page to ensure session is initialized
    client.get('/auth/login')
    
    resp = client.post('/auth/login', 
                       data={'username': 'test', 'password': 'password', 'csrf_token': 'not-a-valid-token'}, 
                       follow_redirects=False)
    # Should be 400 or 403, definitely not 200/302
    assert resp.status_code in [400, 403]

def test_adversarial_rbac_method_bypass(shop_app):
    # Try accessing admin with a regular user but using a different method
    user = seed_user(shop_app.app, 'user', 'user@example.com', 'password', role='user')
    login_web_user(shop_app.client, user['username'], user['password'])
    
    # Try HEAD or OPTIONS, some frameworks might bypass RBAC if it's only looking for GET/POST
    resp = shop_app.client.head('/admin/')
    assert resp.status_code in [403, 404]

def test_adversarial_idor_boundary_conditions(shop_app):
    # Try to access orders with non-numeric, negative, or extremely large IDs
    user = seed_user(shop_app.app, 'user', 'u@example.com', 'password', role='user')
    login_web_user(shop_app.client, user['username'], user['password'])
    
    # Try negative
    resp = shop_app.client.get('/account/orders/-1')
    assert resp.status_code in [403, 404]
    
    # Try string ID
    resp = shop_app.client.get('/account/orders/abc')
    assert resp.status_code in [403, 404]
