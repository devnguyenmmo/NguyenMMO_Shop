import pytest
from tests.security_e2e_helpers import IsolatedShopApp
from utils.ip_helper import get_real_ip

@pytest.fixture
def shop_app():
    with IsolatedShopApp(seed_defaults=True) as app_ctx:
        yield app_ctx

def test_ip_resolution(shop_app):
    client = shop_app.client
    shop_app.app.add_url_rule('/test-ip', 'test_ip', lambda: get_real_ip())
    
    resp = client.get('/test-ip', headers={'CF-Connecting-IP': '1.1.1.1'})
    # It should return 127.0.0.1 if it doesn't trust the header
    assert resp.data.decode() == '127.0.0.1'
