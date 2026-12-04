"""Locust load test (tải "người dùng thật": mỗi user nghỉ 1-3s giữa 2 request).

Chạy headless, tái lập được (xem docs/PERFORMANCE.md):
  .venv-local\\Scripts\\locust.exe -f locustfile.py --headless -u 20 -r 5 -t 60s \\
      --host http://127.0.0.1:5100 --csv .agents/perf/locust_after --only-summary
"""
import os

from locust import HttpUser, between, task

PRODUCT_ID = int(os.environ.get('BENCH_PRODUCT_ID', '2'))


class WebsiteUser(HttpUser):
    wait_time = between(1, 3)

    @task(4)
    def home(self):
        self.client.get('/')

    @task(2)
    def product_detail(self):
        self.client.get(f'/products/{PRODUCT_ID}', name='/products/<id>')

    @task(1)
    def policy(self):
        self.client.get('/policy')

    @task(1)
    def login_page(self):
        self.client.get('/auth/login')

    @task(1)
    def api_docs(self):
        self.client.get('/api-docs/')
