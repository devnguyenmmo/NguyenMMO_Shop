import threading
import time
import os

from waitress import serve
from app import app as flask_app, bootstrap_cookie_pool, start_cookie_manager

print(" * Bootstrapping cookies...", flush=True)
bootstrap_cookie_pool()
start_cookie_manager()
print(" * Cookies ready!", flush=True)

print(" * Local: http://127.0.0.1:5000", flush=True)
print(" * Running with waitress (multi-threaded)", flush=True)
serve(flask_app, host="0.0.0.0", port=5000, threads=100, channel_timeout=300)
