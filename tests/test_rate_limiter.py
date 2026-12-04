import unittest
import time
from utils.rate_limit import FixedWindowLimiter

class TestRateLimiter(unittest.TestCase):
    def setUp(self):
        self.limiter = FixedWindowLimiter(max_keys=100)

    def test_basic_limit(self):
        # limit 2 per 1 second
        key = "test_ip"
        
        # 1st request - allowed
        allowed, retry = self.limiter.hit(key, 2, 1)
        self.assertTrue(allowed)
        
        # 2nd request - allowed
        allowed, retry = self.limiter.hit(key, 2, 1)
        self.assertTrue(allowed)
        
        # 3rd request - blocked
        allowed, retry = self.limiter.hit(key, 2, 1)
        self.assertFalse(allowed)
        self.assertGreaterEqual(retry, 1)
        
    def test_window_reset(self):
        # limit 1 per 1 second
        key = "test_ip"
        
        # 1st request - allowed
        self.limiter.hit(key, 1, 1)
        
        # 2nd request - blocked
        allowed, _ = self.limiter.hit(key, 1, 1)
        self.assertFalse(allowed)
        
        # wait 1.1s for window to reset
        time.sleep(1.1)
        
        # 3rd request - allowed
        allowed, _ = self.limiter.hit(key, 1, 1)
        self.assertTrue(allowed)

    def test_max_keys_eviction(self):
        # max_keys 2
        limiter = FixedWindowLimiter(max_keys=2)
        
        # fill 2 keys
        limiter.hit("ip1", 1, 60)
        limiter.hit("ip2", 1, 60)
        
        # 3rd key should evict one (LRU)
        limiter.hit("ip3", 1, 60)
        
        # Verify eviction (this depends on implementation details of OrderedDict)
        # Check if ip1 is evicted
        remaining = limiter.remaining("ip1", 1, 60)
        self.assertEqual(remaining, 1, "ip1 should have been evicted/reset")

if __name__ == '__main__':
    unittest.main()
