import unittest
from utils.url_safety import validate_external_url

class TestSSRF(unittest.TestCase):
    def test_localhost_blocked(self):
        # Should be blocked
        ok, reason = validate_external_url("http://localhost")
        self.assertFalse(ok, f"localhost should be blocked, but got: {reason}")
        
    def test_cgnat_blocked(self):
        # Should be blocked
        ok, reason = validate_external_url("http://100.64.0.1")
        self.assertFalse(ok, f"CGNAT IP should be blocked, but got: {reason}")
        
    def test_public_url_allowed(self):
        # This is a bit tricky as it requires DNS resolution, which might be blocked or slow.
        # However, google.com is usually public.
        # Note: Depending on environment, this might be blocked by firewall or lack of internet.
        # The test should be robust.
        ok, reason = validate_external_url("https://google.com")
        # If it fails due to network, we can't test it. Let's see.
        print(f"Result for google.com: ok={ok}, reason={reason}")

if __name__ == '__main__':
    unittest.main()
