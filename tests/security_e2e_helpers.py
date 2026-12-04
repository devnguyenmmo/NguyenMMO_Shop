"""Shared E2E test harness and helper primitives for security & resilience tests.

Provides:
- ``IsolatedShopApp``: context manager creating an isolated temp directory,
  SQLite database, deterministic environment variables (neutralizing ``.env``),
  and fresh Flask ``create_app()`` instance with ``TESTING=True``,
  ``WTF_CSRF_ENABLED=True``, and ``RATE_LIMIT_ENABLED=True``.
- ``seed_user``: creates a ``User`` row and returns a plain ``dict``.
- ``seed_category_and_product``: creates ``Category``, ``Product``, and
  available ``AccountItem`` rows and syncs stock.
- ``extract_csrf_token``: parses ``<meta name="csrf-token">`` or
  ``<input name="csrf_token">`` using ``html.parser.HTMLParser``.
- ``get_csrf_token``: fetches a CSRF token for an active test client session.
- ``login_web_user``: performs CSRF-aware ``GET /auth/login`` + ``POST /auth/login``.
- ``create_api_key_for_user``: creates an ``ApiKey`` using
  ``ApiKey.generate_key()`` and ``ApiKey.hash_key()`` without touching ``key_value``.
- ``LiveWaitressServer``: context manager running a real Waitress WSGI server
  on ``127.0.0.1`` with an ephemeral port for TCP/HTTP-level tests.
"""

from __future__ import annotations

import gc
from html.parser import HTMLParser
import importlib.util
import os
from pathlib import Path
import secrets
import shutil
import socket
import sys
import tempfile
import threading
import time
from urllib.parse import urlencode

import waitress
from werkzeug.local import LocalProxy

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_APP_MODULE_NAME = 'shop_app_e2e'


def _load_shop_app_module():
    """Load root ``app.py`` once without shadowing the ``app/`` package."""
    mod = sys.modules.get(_APP_MODULE_NAME)
    if mod is not None:
        return mod
    app_py = ROOT / 'app.py'
    spec = importlib.util.spec_from_file_location(_APP_MODULE_NAME, str(app_py))
    if spec is None or spec.loader is None:
        raise RuntimeError(f'Unable to load Flask app module from {app_py}')
    mod = importlib.util.module_from_spec(spec)
    sys.modules[_APP_MODULE_NAME] = mod
    spec.loader.exec_module(mod)
    return mod


def _reset_global_state(*, limiters_only: bool = False) -> None:
    """Reset process-global rate limiters and (optionally) caches between tests."""
    try:
        import utils.rate_limit as rate_limit_mod
        for obj in list(vars(rate_limit_mod).values()):
            if isinstance(obj, LocalProxy):
                continue
            try:
                reset_fn = getattr(obj, 'reset', None)
                if callable(reset_fn):
                    reset_fn()
            except Exception:
                pass
        limiter_obj = getattr(rate_limit_mod, 'limiter', None)
        if limiter_obj is not None and callable(getattr(limiter_obj, 'reset', None)):
            limiter_obj.reset()
    except Exception:
        pass

    try:
        import routes.auth as auth_mod
        buckets = getattr(auth_mod, '_RATE_BUCKETS', None)
        if isinstance(buckets, dict):
            buckets.clear()
        for obj in list(vars(auth_mod).values()):
            if isinstance(obj, LocalProxy):
                continue
            try:
                reset_fn = getattr(obj, 'reset', None)
                if callable(reset_fn):
                    reset_fn()
            except Exception:
                pass
    except Exception:
        pass

    if limiters_only:
        return

    try:
        from models import Setting
        if hasattr(Setting, 'clear_cache'):
            Setting.clear_cache()
    except Exception:
        pass

    try:
        import routes.main as main_mod
        if hasattr(main_mod, 'invalidate_home_cache'):
            main_mod.invalidate_home_cache()
    except Exception:
        pass

    try:
        from telegram_bot import cache as tg_cache
        if hasattr(tg_cache, 'clear'):
            tg_cache.clear()
    except Exception:
        pass

    try:
        import telegram_bot.services as tg_services
        for attr in ('_link_cache', '_login_attempts'):
            obj = getattr(tg_services, attr, None)
            if isinstance(obj, dict):
                obj.clear()
    except Exception:
        pass


class _CsrfHTMLParser(HTMLParser):
    """Extract CSRF tokens from <meta name='csrf-token'> or <input name='csrf_token'>."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.meta_token: str | None = None
        self.input_token: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        if tag_l == 'meta' and self.meta_token is None:
            attr_map = {k.lower(): (v or '') for k, v in attrs}
            if attr_map.get('name', '').lower() == 'csrf-token':
                content = attr_map.get('content', '').strip()
                if content:
                    self.meta_token = content
        elif tag_l == 'input' and self.input_token is None:
            attr_map = {k.lower(): (v or '') for k, v in attrs}
            if attr_map.get('name', '').lower() == 'csrf_token':
                value = attr_map.get('value', '').strip()
                if value:
                    self.input_token = value


def extract_csrf_token(html_bytes_or_str: bytes | str) -> str | None:
    """Extract a Flask-WTF CSRF token from HTML bytes or text."""
    if html_bytes_or_str is None:
        return None
    if isinstance(html_bytes_or_str, bytes):
        text = html_bytes_or_str.decode('utf-8', errors='replace')
    else:
        text = str(html_bytes_or_str)
    parser = _CsrfHTMLParser()
    parser.feed(text)
    parser.close()
    return parser.meta_token or parser.input_token


class IsolatedShopApp:
    """Isolated Flask app + SQLite DB + environment snapshot context manager.

    Note on ``env_overrides``: passing ``{'KEY': None}`` pops ``KEY`` from
    ``os.environ`` before ``app.create_app()`` executes
    ``load_dotenv(..., override=False)``, which allows a ``.env`` entry for
    ``KEY`` to repopulate. Callers wanting to force an empty/neutralized value
    should pass ``''`` instead of ``None``.
    """

    def __init__(
        self,
        config_overrides: dict | None = None,
        env_overrides: dict[str, str | None] | None = None,
        seed_defaults: bool = False,
        reset_rate_limits: bool = True,
    ) -> None:
        self.config_overrides = dict(config_overrides or {})
        self.env_overrides = dict(env_overrides or {})
        self.seed_defaults = bool(seed_defaults)
        self.reset_rate_limits = bool(reset_rate_limits)

        self.app = None
        self.client = None
        self.temp_dir: Path | None = None
        self.db_path: Path | None = None
        self._tmpdir: tempfile.TemporaryDirectory | None = None
        self._saved_env: dict[str, str] | None = None
        self._saved_tg_state: tuple | None = None

    def reset_rate_limiters(self) -> None:
        """Reset all in-process rate limiter buckets."""
        _reset_global_state(limiters_only=True)

    def __enter__(self) -> IsolatedShopApp:
        self._saved_env = os.environ.copy()

        try:
            import telegram_bot as tg_mod
            self._saved_tg_state = (tg_mod._state.get('bot'), tg_mod._state.get('app'))
        except Exception:
            self._saved_tg_state = None

        self._tmpdir = tempfile.TemporaryDirectory(prefix='nguyenmmo_e2e_')
        self.temp_dir = Path(self._tmpdir.name)
        self.db_path = self.temp_dir / 'e2e_test.db'

        isolation_env = {
            'DATABASE_URL': f'sqlite:///{self.db_path.as_posix()}',
            'SECRET_KEY': f'e2e-test-secret-{secrets.token_hex(16)}',
            'FAILOVER_ENABLED': '0',
            'RUN_BACKGROUND_JOBS': '0',
            'CLOUDFLARE_TUNNEL_ENABLED': '0',
            'TELEGRAM_BOT_TOKEN': '',
            'TELEGRAM_ALLOW_IN_TESTS': '',
            'TELEGRAM_MODE': 'webhook',
            'TELEGRAM_WEBHOOK_BASE': '',
            'TELEGRAM_ADMIN_IDS': '',
            'PREFERRED_URL_SCHEME': 'http',
            'TRUSTED_PROXY_CIDRS': '',
            'TRUST_PROXY_HEADERS': '',
            'ACCESS_LOG_ENABLED': '0',
            'AUTOCAPTCHA_KEY': '',
            'ANTHROPIC_AUTH_TOKEN': '',
            'FAILOVER_ORIGIN_SECRET': '',
            'FLASK_DEBUG': '',
            'LOCAL_POSTGRES_ENABLED': '0',
            'DATABASE_URL_UNPOOLED': '',
            'FVIA_TOKEN': '',
            'SMTP_PASS': '',
            'SMTP_USER': '',
        }
        for key, val in isolation_env.items():
            os.environ[key] = val

        for key, val in self.env_overrides.items():
            if val is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = str(val)

        try:
            if self.reset_rate_limits:
                _reset_global_state(limiters_only=False)

            shop_mod = _load_shop_app_module()
            self.app = shop_mod.create_app()

            db_uri = self.app.config.get('SQLALCHEMY_DATABASE_URI', '')
            if not str(db_uri).startswith('sqlite:'):
                raise AssertionError(f'Expected isolated SQLite URI, got {db_uri!r}')

            self.app.config.update(
                TESTING=True,
                WTF_CSRF_ENABLED=True,
                RATE_LIMIT_ENABLED=True,
            )

            if 'TRUSTED_PROXY_CIDRS' in self.env_overrides:
                cidr_val = self.env_overrides['TRUSTED_PROXY_CIDRS']
                self.app.config['TRUSTED_PROXY_CIDRS'] = '' if cidr_val is None else str(cidr_val)
            if 'TRUST_PROXY_HEADERS' in self.env_overrides:
                hdr_val = self.env_overrides['TRUST_PROXY_HEADERS']
                if hdr_val is not None:
                    self.app.config['TRUST_PROXY_HEADERS'] = str(hdr_val).strip().lower() in ('1', 'true', 'yes', 'on')

            if self.config_overrides:
                self.app.config.update(self.config_overrides)

            from models import db, AccountItem
            with self.app.app_context():
                db.create_all()
                if self.seed_defaults and hasattr(shop_mod, 'init_db'):
                    shop_mod.init_db(self.app)

            self.client = self.app.test_client()
            return self
        except Exception:
            self.__exit__(*sys.exc_info())
            raise

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        try:
            try:
                import telegram_bot as tg_mod
                current_bot = tg_mod._state.get('bot')
                saved_bot = self._saved_tg_state[0] if self._saved_tg_state else None
                if current_bot is not None and current_bot is not saved_bot:
                    try:
                        current_bot.stop()
                    except Exception:
                        pass
                if self._saved_tg_state is not None:
                    tg_mod._state['bot'] = self._saved_tg_state[0]
                    tg_mod._state['app'] = self._saved_tg_state[1]
            except Exception:
                pass

            if self.app is not None:
                try:
                    from models import db
                    with self.app.app_context():
                        try:
                            db.session.rollback()
                        except Exception:
                            pass
                        try:
                            db.session.remove()
                        except Exception:
                            pass
                        try:
                            db.engine.dispose()
                        except Exception:
                            pass
                except Exception:
                    pass

            _reset_global_state(limiters_only=False)
        finally:
            if self._saved_env is not None:
                os.environ.clear()
                os.environ.update(self._saved_env)

            if self._tmpdir is not None:
                gc.collect()
                for _ in range(5):
                    try:
                        self._tmpdir.cleanup()
                        break
                    except PermissionError:
                        time.sleep(0.05)
                    except OSError:
                        break
                else:
                    shutil.rmtree(self._tmpdir.name, ignore_errors=True)
                self._tmpdir = None


def seed_user(
    app,
    username: str,
    email: str,
    password: str,
    role: str = 'user',
    is_active: bool = True,
    balance: float = 0.0,
) -> dict:
    """Create a User in the isolated DB and return a plain metadata dict."""
    from models import db, User

    with app.app_context():
        user = User(
            username=username,
            email=email,
            role=role,
            is_active=is_active,
            balance=float(balance),
        )
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        return {
            'id': user.id,
            'username': user.username,
            'email': user.email,
            'password': password,
            'role': user.role,
            'is_active': bool(user.is_active),
            'balance': float(user.balance or 0.0),
        }


def seed_category_and_product(
    app,
    cat_name: str = 'Test Cat',
    prod_name: str = 'Test Prod',
    price: float = 10.0,
    stock_items: list[str] | None = None,
    *,
    name: str | None = None,
) -> dict:
    """Create a Category (if missing), Product, and AccountItem rows, syncing stock."""
    from models import db, Category, Product, AccountItem

    effective_cat_name = name if name is not None else cat_name
    items = ['acc1|pass1', 'acc2|pass2', 'acc3|pass3'] if stock_items is None else list(stock_items)

    with app.app_context():
        cat = Category.query.filter_by(name=effective_cat_name).first()
        if cat is None:
            cat = Category(name=effective_cat_name)
            db.session.add(cat)
            db.session.flush()

        product = Product(
            name=prod_name,
            description=f'{prod_name} description',
            price=float(price),
            cost_price=0.0,
            stock=0,
            category_id=cat.id,
            category=cat.name,
            is_deleted=False,
        )
        db.session.add(product)
        db.session.flush()

        for raw in items:
            db.session.add(AccountItem(
                product_id=product.id,
                account_data=raw,
                cost_price=0.0,
                is_sold=False,
                is_deleted=False,
            ))

        db.session.flush()
        product.sync_stock()
        db.session.commit()

        return {
            'category_id': cat.id,
            'category_name': cat.name,
            'product_id': product.id,
            'product_name': product.name,
            'price': float(product.price),
            'stock': int(product.stock),
            'account_count': len(items),
        }


def get_csrf_token(
    client,
    path: str = '/account/',
    headers: dict[str, str] | None = None,
    environ_base: dict | None = None,
) -> str | None:
    """Fetch an HTML page and extract a CSRF token for the active session."""
    candidates = [path, '/', '/account/', '/auth/login']
    seen = set()
    for candidate in candidates:
        if candidate in seen:
            continue
        seen.add(candidate)
        resp = client.get(
            candidate,
            headers=headers or {},
            environ_base=environ_base or {},
            follow_redirects=False,
        )
        if resp.status_code == 200:
            token = extract_csrf_token(resp.get_data(as_text=True))
            if token:
                return token
    return None


def login_web_user(
    client,
    username: str,
    password: str,
    next_url: str | None = None,
    headers: dict[str, str] | None = None,
    environ_base: dict | None = None,
):
    """Perform CSRF-aware web login via GET /auth/login + POST /auth/login."""
    login_path = '/auth/login'
    if next_url is not None:
        login_path = f'/auth/login?{urlencode({"next": next_url})}'

    req_headers = dict(headers or {})
    req_env = dict(environ_base or {})

    get_resp = client.get(
        login_path,
        headers=req_headers,
        environ_base=req_env,
        follow_redirects=False,
    )
    csrf_token = extract_csrf_token(get_resp.get_data(as_text=True))

    data = {'username': username, 'password': password}
    if csrf_token:
        data['csrf_token'] = csrf_token

    return client.post(
        login_path,
        data=data,
        headers=req_headers,
        environ_base=req_env,
        follow_redirects=False,
    )


def create_api_key_for_user(
    app,
    user_id: int,
    name: str = 'e2e-key',
    is_active: bool = True,
) -> str:
    """Create an ApiKey record compatible with pre/post-M3 schemas and return raw token."""
    from models import db, ApiKey

    with app.app_context():
        raw_key = ApiKey.generate_key()
        key_hash = ApiKey.hash_key(raw_key)
        api_key = ApiKey(
            user_id=user_id,
            key_hash=key_hash,
            key_prefix=raw_key[:16],
            name=name,
            is_active=is_active,
        )
        db.session.add(api_key)
        db.session.commit()
        return raw_key


class LiveWaitressServer:
    """Context manager running Waitress WSGI on 127.0.0.1:<ephemeral_port>."""

    def __init__(
        self,
        app,
        host: str = '127.0.0.1',
        port: int = 0,
        threads: int = 8,
        channel_timeout: int = 15,
        connection_limit: int = 200,
        **waitress_kwargs,
    ) -> None:
        self.app = app
        self.host = host
        self.port = port
        self.threads = threads
        self.channel_timeout = channel_timeout
        self.connection_limit = connection_limit
        self.waitress_kwargs = dict(waitress_kwargs)

        self.base_url: str = ''
        self._server = None
        self._thread: threading.Thread | None = None
        self._stopping = False

    def url(self, path: str = '/') -> str:
        """Return full URL for a relative path on this live server."""
        if not path.startswith('/'):
            path = '/' + path
        return f'{self.base_url}{path}'

    def _serve(self) -> None:
        try:
            self._server.run()
        except OSError:
            if not self._stopping:
                raise

    def __enter__(self) -> LiveWaitressServer:
        kwargs = dict(self.waitress_kwargs)
        kwargs.setdefault('asyncore_loop_timeout', 0.1)
        self._server = waitress.create_server(
            self.app,
            host=self.host,
            port=self.port,
            threads=self.threads,
            channel_timeout=self.channel_timeout,
            connection_limit=self.connection_limit,
            **kwargs,
        )
        self.port = int(self._server.effective_port)
        self.base_url = f'http://{self.host}:{self.port}'
        self._stopping = False

        self._thread = threading.Thread(
            target=self._serve,
            name=f'e2e-waitress-{self.port}',
            daemon=True,
        )
        self._thread.start()

        deadline = time.monotonic() + 5.0
        last_err: Exception | None = None
        while time.monotonic() < deadline:
            try:
                with socket.create_connection((self.host, self.port), timeout=0.5):
                    return self
            except OSError as exc:
                last_err = exc
                time.sleep(0.02)

        self.__exit__(RuntimeError, last_err, None)
        raise RuntimeError(f'LiveWaitressServer failed to bind on {self.base_url}: {last_err}')

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self._stopping = True
        if self._server is not None:
            try:
                self._server.task_dispatcher.shutdown(cancel_pending=True, timeout=3)
            except Exception:
                pass
            try:
                self._server.trigger.pull_trigger()
            except Exception:
                pass
            for dispatcher in list(getattr(self._server, '_map', {}).values()):
                try:
                    dispatcher.close()
                except Exception:
                    pass
            try:
                self._server.close()
            except Exception:
                pass

        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
