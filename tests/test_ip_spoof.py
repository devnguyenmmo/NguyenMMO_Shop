import pytest
from tests.security_e2e_helpers import IsolatedShopApp

@pytest.fixture
def shop_app():
    with IsolatedShopApp(seed_defaults=True) as app_ctx:
        yield app_ctx

def test_ip_spoofing_bypass(shop_app):
    client = shop_app.client
    # 1. Spoof IP 1.1.1.1 and hit rate limit
    for _ in range(301):
        client.get('/', headers={'CF-Connecting-IP': '1.1.1.1'})
    
    # This should be rate limited
    resp1 = client.get('/', headers={'CF-Connecting-IP': '1.1.1.1'})
    assert resp1.status_code == 429
    
    # 2. Now use a different spoofed IP 2.2.2.2
    # This should NOT be rate limited
    resp2 = client.get('/', headers={'CF-Connecting-IP': '2.2.2.2'})
    assert resp2.status_code == 200

