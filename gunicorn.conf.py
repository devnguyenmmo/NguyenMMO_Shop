"""Small Render instance, with one owner for the existing deposit scheduler."""

import os


bind = '0.0.0.0:' + os.environ.get('PORT', '10000')
workers = 1
worker_class = 'gthread'
# Phần lớn thời gian request là chờ I/O (Postgres Neon, API ngân hàng) nên thêm
# luồng giúp phục vụ song song nhiều hơn mà không tốn thêm RAM đáng kể.
threads = 8
timeout = 120
preload_app = False
keepalive = 5
graceful_timeout = 30
limit_request_line = 4094
limit_request_fields = 100
limit_request_field_size = 8190
max_requests = 1000
max_requests_jitter = 100


def post_worker_init(worker):
    from wsgi import shop

    shop.start_deposit_reconcile_scheduler(worker.wsgi)
    from services.email_inventory_checks import start_email_inventory_scheduler
    start_email_inventory_scheduler(worker.wsgi)
