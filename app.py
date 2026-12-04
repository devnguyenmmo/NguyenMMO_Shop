# ============================================================
# APP.PY - FLASK SHOP
# ============================================================
# Ứng dụng web bán hàng trực tuyến
# Chạy local bằng Flask + SQLite
# ============================================================

import queue
import threading

# Access log bất đồng bộ: request chỉ put vào queue (không chờ stdout/console Windows).
# Worker được khởi động lười ở lần log đầu tiên -> import app.py (wsgi/test) không tạo thread.
# Queue có giới hạn: nếu stdout nghẽn thì bỏ dòng log thay vì làm chậm/ăn RAM.
log_queue = queue.Queue(maxsize=10_000)
_log_worker_started = False
_log_worker_lock = threading.Lock()


def _log_worker():
    while True:
        msg = log_queue.get()
        try:
            if msg is None:
                break
            print(msg, flush=True)
        except Exception:
            pass
        finally:
            log_queue.task_done()


def _access_log(msg):
    global _log_worker_started
    if not _log_worker_started:
        with _log_worker_lock:
            if not _log_worker_started:
                threading.Thread(target=_log_worker, name='log-worker', daemon=True).start()
                _log_worker_started = True
    try:
        log_queue.put_nowait(msg)
    except queue.Full:
        pass


import os
import sys

def _use_local_python():
    """Use the project's existing environment when app.py is launched directly."""
    from pathlib import Path
    root = Path(__file__).resolve().parent
    executable = root / '.venv-local' / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python')
    if executable.is_file() and Path(sys.executable).resolve() != executable.resolve():
        import subprocess
        raise SystemExit(subprocess.call([str(executable), '-u', str(root / 'app.py'), *sys.argv[1:]]))
    if not (root / '.env').exists():
        from setup_local import main as prepare_local
        prepare_local()


if __name__ == '__main__':
    _use_local_python()
    print('[startup] Loading application...', flush=True)

try:
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    if hasattr(sys.stderr, 'reconfigure'):
        sys.stderr.reconfigure(encoding='utf-8', errors='replace')
except Exception:
    pass
import secrets
import subprocess
import atexit
import time
import threading
from datetime import timedelta
from sqlalchemy import event
from sqlalchemy.engine import Engine
from sqlalchemy.pool import NullPool
from types import SimpleNamespace
from flask import Flask, render_template, request, jsonify, make_response, g
from flask_login import LoginManager, current_user
from flask_wtf.csrf import CSRFProtect, CSRFError
from flask_babel import Babel, gettext as _, lazy_gettext as _l, get_locale as babel_get_locale
from jinja2 import ChoiceLoader, FileSystemLoader
from dotenv import load_dotenv
from app.utils.database import postgres_config
from models import db, User, Setting, SiteNotification, CreationMachineStat, IpQualityRecord
from utils.url_safety import safe_http_url
from forms import *

from app.utils.datetime_utils import (
    VN_TZ,
    utc_now,
    ensure_utc,
    to_vietnam_time,
    format_vn_datetime,
    format_vn_date,
    format_vn_iso,
    time_ago_vn,
    vn_date_range_to_utc,
)


@event.listens_for(Engine, 'connect')
def _set_sqlite_pragma(dbapi_connection, connection_record):
    try:
        module_name = getattr(dbapi_connection.__class__, '__module__', '') or ''
        if 'sqlite' not in module_name.lower():
            return
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute('PRAGMA journal_mode=WAL;')
            cursor.execute('PRAGMA synchronous=NORMAL;')
            cursor.execute('PRAGMA busy_timeout=30000;')
            cursor.execute('PRAGMA foreign_keys=ON;')
        finally:
            cursor.close()
    except Exception:
        pass


def get_locale():
    try:
        lang = request.cookies.get('lang', '').strip().lower()
    except Exception:
        lang = ''
    return lang if lang in ('vi', 'en') else 'vi'


def _cleanup_stale_shop_cloudflared(cloudflared_path):
    """Dọn các tiến trình cloudflared.exe cũ của đúng thư mục NguyenMMO_Shop."""
    if os.name != 'nt':
        return
    target_norm = os.path.normcase(os.path.abspath(cloudflared_path))
    ps_cmd = (
        "Get-CimInstance Win32_Process -Filter \"Name='cloudflared.exe'\" "
        "| Select-Object ProcessId, ExecutablePath"
    )
    try:
        out = subprocess.check_output(
            ['powershell', '-NoProfile', '-Command', ps_cmd],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=8,
        )
        for line in out.splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) < 2 or not parts[0].isdigit():
                continue
            pid = int(parts[0])
            exe_path = os.path.normcase(os.path.abspath(parts[1].strip()))
            if exe_path == target_norm:
                subprocess.run(
                    ['taskkill', '/PID', str(pid), '/F'],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                )
    except Exception:
        pass


def start_cloudflare_tunnel():
    if os.environ.get('CLOUDFLARE_TUNNEL_ENABLED', '1') == '0':
        return None
    basedir = os.path.abspath(os.path.dirname(__file__))
    cloudflared_path = os.path.join(basedir, 'cloudflare', 'cloudflared.exe')
    config_path = os.path.join(basedir, 'cloudflare', 'config.yml')

    if not os.path.exists(cloudflared_path) or not os.path.exists(config_path):
        return None

    _cleanup_stale_shop_cloudflared(cloudflared_path)

    stop_event = threading.Event()
    state = {'process': None}
    cmd = [
        cloudflared_path,
        'tunnel',
        '--config', config_path,
        '--protocol', 'http2',
        '--edge-ip-version', '4',
        '--retries', '10',
        '--no-autoupdate',
        'run',
        '--dns-resolver-addrs', '1.1.1.1:53',
        '--dns-resolver-addrs', '1.0.0.1:53',
        '--dns-resolver-addrs', '8.8.8.8:53',
        '--dns-resolver-addrs', '8.8.4.4:53',
    ]

    def _spawn():
        proc = subprocess.Popen(cmd, cwd=basedir)
        state['process'] = proc
        return proc

    try:
        first_proc = _spawn()
    except Exception as e:
        print(f'  [tunnel] Không thể khởi động cloudflared: {e}')
        return None

    def _shutdown_tunnel():
        stop_event.set()
        proc = state.get('process')
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
            except Exception:
                pass

    atexit.register(_shutdown_tunnel)

    def _watchdog():
        while not stop_event.wait(5):
            proc = state.get('process')
            if proc is None or proc.poll() is not None:
                if stop_event.is_set():
                    break
                exit_code = proc.returncode if proc is not None else None
                print(f'  [tunnel] cloudflared đã dừng (code={exit_code}), tự khởi động lại sau 2 giây...')
                if stop_event.wait(2):
                    break
                try:
                    _spawn()
                    print('  [tunnel] Đã khởi động lại cloudflared thành công.')
                except Exception as exc:
                    print(f'  [tunnel] Lỗi khi khởi động lại cloudflared: {exc}')

    threading.Thread(target=_watchdog, name='cloudflared-watchdog', daemon=True).start()
    return first_proc


def start_deposit_reconcile_scheduler(app, poll_interval=10, idle_fallback=300):
    """Worker nền đối soát nạp tiền theo SỰ KIỆN (chỉ chạy khi có người tạo đơn).

    Cách hoạt động:
    - Khi rảnh (không có đơn nạp), thread NGỦ chờ tín hiệu `notify_deposit_created()`
      thay vì poll ngân hàng liên tục. Có thêm nhịp `idle_fallback` như lưới an toàn
      để bắt đơn còn sót sau khi app khởi động lại và tự giao đơn đặt trước.
      Mỗi lần thức dậy đều đối soát cửa sổ 48 giờ, kể cả khi hết phiên quét dày.
    - Khi có đơn nạp mới (hoặc còn đơn đang theo dõi), thread quét DÀY mỗi
      `poll_interval` giây trong suốt cửa sổ theo dõi (EXPIRY_MINUTES + grace),
      để không sót giao dịch nào tiền về trong vòng 3 phút.

    Dùng threading thuần (không phụ thuộc APScheduler) để khớp cách khởi động
    bằng `python app.py`.
    """
    import threading

    if os.environ.get('RUN_BACKGROUND_JOBS', '1') != '1':
        return None
    stop_event = threading.Event()

    def _reconcile_deposits():
        try:
            with app.app_context():
                try:
                    from routes.wallet import reconcile_all_pending_transactions
                    credited = reconcile_all_pending_transactions()
                    if credited:
                        print(f'  [reconcile] Đã tự cộng {credited} giao dịch nạp tiền.')
                finally:
                    db.session.remove()
        except Exception as e:
            print(f'  [reconcile] Lỗi khi đối soát nạp tiền: {e}')

    def _fulfill_preorders():
        try:
            with app.app_context():
                try:
                    from api import fulfill_all_waiting_preorders
                    delivered = fulfill_all_waiting_preorders()
                    if delivered:
                        print(f'  [preorder] Đã tự giao {delivered} tài khoản cho đơn đặt trước.')
                finally:
                    db.session.remove()
        except Exception as e:
            print(f'  [preorder] Lỗi khi tự giao đơn đặt trước: {e}')

    def _active_deposits():
        try:
            with app.app_context():
                try:
                    from routes.wallet import has_active_deposits
                    return has_active_deposits()
                finally:
                    db.session.remove()
        except Exception as e:
            print(f'  [reconcile] Lỗi khi kiểm tra đơn nạp đang chờ: {e}')
            return False

    def _purge_expired_trash():
        try:
            with app.app_context():
                try:
                    from api import purge_expired_trashed_accounts
                    removed = purge_expired_trashed_accounts()
                    if removed:
                        print(f'  [trash] Đã tự xóa {removed} acc trong thùng rác quá 3 ngày.')
                finally:
                    db.session.remove()
        except Exception as e:
            print(f'  [trash] Lỗi khi dọn thùng rác: {e}')

    def _loop():
        # Chờ một nhịp đầu để app khởi động xong hẳn.
        stop_event.wait(3)
        while not stop_event.is_set():
            # Đơn đặt trước chỉ đụng DB (không gọi API ngân hàng) -> luôn thử giao.
            _fulfill_preorders()

            # Khôi phục đơn cũ ngay khi khởi động và ở mỗi lượt định kỳ.
            # Hàm đối soát tự bỏ qua API ngân hàng nếu không có đơn cần xử lý.
            _reconcile_deposits()

            # Thùng rác lưu full account_data đủ 3 ngày, quá hạn tự xóa vĩnh viễn
            # (chỉ acc chưa bán; acc đã bán giữ lại để giữ lịch sử đơn hàng).
            _purge_expired_trash()

            # Đơn mới được quét dày; đơn hết cửa sổ theo dõi vẫn được quét định kỳ.
            while not stop_event.is_set() and _active_deposits():
                if stop_event.wait(poll_interval):
                    break
                _reconcile_deposits()

            if not stop_event.is_set():
                from routes.wallet import wait_for_deposit_event
                wait_for_deposit_event(timeout=idle_fallback)

    thread = threading.Thread(target=_loop, name='deposit-reconcile', daemon=True)
    thread.start()
    atexit.register(stop_event.set)
    return thread


# Cấu hình app
def create_app():
    app = Flask(__name__)
    basedir = os.path.abspath(os.path.dirname(__file__))
    load_dotenv(os.path.join(basedir, '.env'), override=False)
    app.config['ACCESS_LOG_ENABLED'] = os.environ.get(
        'ACCESS_LOG_ENABLED', '1' if __name__ == '__main__' else '0'
    ).strip().lower() in ('1', 'true', 'yes')
    app.jinja_loader = ChoiceLoader([
        app.jinja_loader,
        FileSystemLoader(os.path.join(basedir, 'templates_cmt')),
    ])

    # Cấu hình secret key (fail-closed ngoài SQLite local dev/test)
    _database_url_raw = (os.environ.get('DATABASE_URL') or '').strip()
    _is_sqlite_env = _database_url_raw.startswith('sqlite:')
    _is_debug_env = os.environ.get('FLASK_DEBUG', '').strip().lower() in ('1', 'true', 'yes')
    _allow_ephemeral = os.environ.get('ALLOW_EPHEMERAL_SECRET', '').strip() == '1'
    _is_prod_env = (
        os.environ.get('FLASK_ENV', '').strip().lower() == 'production'
        or os.environ.get('ENV', '').strip().lower() == 'production'
    )
    _secret = (os.environ.get('SECRET_KEY') or '').strip()
    if not _secret:
        if _is_prod_env or not (_is_sqlite_env or _is_debug_env or _allow_ephemeral):
            raise RuntimeError('SECRET_KEY environment variable must be configured for non-SQLite/production deployments.')
        _secret = secrets.token_hex(32)
        print('  ! SECRET_KEY chưa cấu hình — đã tạo key tạm cho phiên này (restart sẽ logout hết session).')
    app.config['SECRET_KEY'] = _secret
    try:
        _session_hours = max(1, int(os.environ.get('SESSION_LIFETIME_HOURS', '24')))
    except ValueError:
        _session_hours = 24
    try:
        _remember_days = max(1, int(os.environ.get('REMEMBER_COOKIE_DAYS', '14')))
    except ValueError:
        _remember_days = 14
    app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=_session_hours)
    app.config['REMEMBER_COOKIE_DURATION'] = timedelta(days=_remember_days)
    app.config['SESSION_COOKIE_HTTPONLY'] = True
    app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
    app.config['REMEMBER_COOKIE_HTTPONLY'] = True
    app.config['REMEMBER_COOKIE_SAMESITE'] = 'Lax'
    _scheme = os.environ.get('PREFERRED_URL_SCHEME', '').strip().lower()
    if _scheme == 'https' or (_is_prod_env and _scheme != 'http'):
        app.config['SESSION_COOKIE_SECURE'] = True
        app.config['REMEMBER_COOKIE_SECURE'] = True

    # File tĩnh: url_for('static') tự thêm ?v=<mtime>; chỉ URL có version mới được cache 1 năm,
    # nên deploy/sửa file sẽ đổi URL và trình duyệt không dùng bản cũ.
    static_root = app.static_folder

    @app.url_defaults
    def _static_cache_bust(endpoint, values):
        if endpoint == 'static' and 'v' not in values and values.get('filename'):
            try:
                values['v'] = int(os.stat(os.path.join(static_root, values['filename'])).st_mtime)
            except OSError:
                pass

    def _static_max_age(filename):
        return 31536000 if request.args.get('v') else None

    app.get_send_file_max_age = _static_max_age

    # Runtime requires an explicit database; SQLite URLs are only used by tests.
    database_url = os.environ.get('DATABASE_URL')
    if not database_url:
        raise RuntimeError('DATABASE_URL must be configured with the Neon PostgreSQL connection string.')
    app.config['SQLALCHEMY_DATABASE_URI'] = database_url
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
    if database_url.startswith('sqlite:'):
        app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {
            'connect_args': {'timeout': 30, 'check_same_thread': False},
            'poolclass': NullPool,
        }
    elif database_url.startswith(('postgres:', 'postgresql:', 'postgresql+pg8000:')):
        database_uri, engine_options = postgres_config(database_url)
        app.config['SQLALCHEMY_DATABASE_URI'] = database_uri
        app.config['SQLALCHEMY_ENGINE_OPTIONS'] = engine_options

    # OAuth exports contain long tokens; keep large imports bounded by one body limit.
    try:
        _max_mb = max(1, int(os.environ.get('MAX_CONTENT_LENGTH_MB', '32')))
    except ValueError:
        _max_mb = 32
    app.config['MAX_CONTENT_LENGTH'] = _max_mb * 1024 * 1024
    app.config['MAX_FORM_MEMORY_SIZE'] = app.config['MAX_CONTENT_LENGTH']
    app.config['UPLOAD_FOLDER'] = os.path.join(basedir, 'static', 'images')

    app.config['BABEL_DEFAULT_LOCALE'] = 'vi'
    app.config['BABEL_TRANSLATION_DIRECTORIES'] = 'translations'

    # Khởi tạo extensions
    db.init_app(app)
    from utils.failover import init_failover
    init_failover(app)

    babel = Babel()
    babel.init_app(app, locale_selector=get_locale)

    # CSRF Protection (tự gọi trong before_request sau _app_rate_limit để 429 chạy trước và Bearer tách khỏi cookie)
    app.config['WTF_CSRF_CHECK_DEFAULT'] = False
    # Keep open forms usable for the lifetime of their signing session.
    app.config['WTF_CSRF_TIME_LIMIT'] = int(app.permanent_session_lifetime.total_seconds())
    csrf = CSRFProtect()
    csrf.init_app(app)

    # Login Manager
    login_manager = LoginManager()
    login_manager.init_app(app)
    login_manager.login_view = 'auth.login'
    login_manager.login_message = _l('Please log in to continue.')
    login_manager.login_message_category = 'warning'

    @login_manager.user_loader
    def load_user(user_id):
        if request.blueprint in ('api', 'tools', 'comment_console'):
            auth_header = (request.headers.get('Authorization') or '').strip().lower()
            if auth_header.startswith('bearer'):
                return None

        raw = str(user_id or '')
        if ':' in raw:
            uid_part, ver_part = raw.split(':', 1)
            if not uid_part.isdigit() or not ver_part.isdigit():
                return None
            user = db.session.get(User, int(uid_part))
            if user is None or not user.is_active:
                return None
            if int(ver_part) != int(user.session_version or 1):
                return None
            return user

        # Legacy unversioned _user_id permitted ONLY in TESTING mode while session_version == 1
        if not raw.isdigit() or not app.config.get('TESTING'):
            return None
        user = db.session.get(User, int(raw))
        if user is None or not user.is_active or int(user.session_version or 1) != 1:
            return None
        return user

    notification_cache = {'expires_at': 0, 'value': None}
    preorder_cache = {'expires_at': 0, 'value': None}

    @app.context_processor
    def inject_i18n_context():
        if request.endpoint == 'main.recent_activity':
            return {'current_lang': str(babel_get_locale() or 'vi')}
        active_notification = notification_cache['value']
        now_monotonic = time.monotonic()
        if now_monotonic >= notification_cache['expires_at']:
            try:
                now = utc_now()
                notification = SiteNotification.query.filter(
                    SiteNotification.is_active == True,
                    db.or_(SiteNotification.starts_at.is_(None), SiteNotification.starts_at <= now),
                    db.or_(SiteNotification.ends_at.is_(None), SiteNotification.ends_at >= now),
                ).order_by(SiteNotification.updated_at.desc()).first()
                active_notification = SimpleNamespace(
                    id=notification.id,
                    title=notification.title,
                    body=notification.body,
                    dismiss_label=notification.dismiss_label,
                    link_url=safe_http_url(notification.link_url, allow_relative=True),
                    link_label=notification.link_label,
                    snooze_hours=notification.snooze_hours,
                    updated_at=notification.updated_at,
                ) if notification else None
            except Exception:
                active_notification = None
            notification_cache['value'] = active_notification
            notification_cache['expires_at'] = now_monotonic + 30
        preorder_config = preorder_cache['value']
        if now_monotonic >= preorder_cache['expires_at']:
            try:
                from api import get_preorder_config
                preorder_config = get_preorder_config()
            except Exception:
                preorder_config = {'enabled': True, 'min_qty': 10, 'max_qty': 50}
            preorder_cache['value'] = preorder_config
            preorder_cache['expires_at'] = now_monotonic + 30
        return {
            'current_lang': str(babel_get_locale() or 'vi'),
            'active_site_notification': active_notification,
            'preorder_config': preorder_config,
        }

    # --- Datetime filters (delegated to app.utils.datetime_utils) ---

    @app.template_filter('timeago')
    def timeago_filter(dt):
        return time_ago_vn(dt)

    @app.template_filter('vn_datetime')
    def vn_datetime_filter(dt):
        return format_vn_datetime(dt, with_seconds=True)

    @app.template_filter('vn_datetime_min')
    def vn_datetime_min_filter(dt):
        return format_vn_datetime(dt, with_seconds=False)

    @app.template_filter('vn_date')
    def vn_date_filter(dt):
        return format_vn_date(dt)

    @app.template_filter('vn_iso')
    def vn_iso_filter(dt):
        return format_vn_iso(dt)

    # Jinja2 filter: vn_currency - định dạng số kiểu Việt Nam (1.900 thay vì 1,900)
    @app.template_filter('vn_currency')
    def vn_currency_filter(value):
        """Định dạng số theo kiểu Việt Nam: 1900 -> 1.900"""
        if value is None:
            return '0'
        try:
            return f'{int(value):,}'.replace(',', '.')
        except (ValueError, TypeError):
            return '0'

    @app.template_filter('localtime')
    def localtime_filter(dt):
        """Chuyển UTC trong database sang giờ Việt Nam"""
        return to_vietnam_time(dt)

    # Đăng ký blueprints
    from routes.auth import auth_bp
    from routes.main import main_bp
    from routes.products import products_bp
    from routes.admin import admin_bp
    from routes.orders import orders_bp
    from routes.api_docs import api_docs_bp
    from routes.wallet import wallet_bp
    from routes.account import account_bp
    from routes.tools import tools_bp, comment_console_bp, _check_cmt_ensure_ready
    from routes.discounts import discounts_bp
    from api import api_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(main_bp)
    app.register_blueprint(products_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(orders_bp)
    app.register_blueprint(api_docs_bp)
    app.register_blueprint(wallet_bp)
    app.register_blueprint(account_bp)
    app.register_blueprint(tools_bp)
    app.register_blueprint(comment_console_bp)
    app.register_blueprint(discounts_bp)
    app.register_blueprint(api_bp)

    # Chỉ exempt các endpoint API stateless không dùng session (cookie requests trên api/tools/comment_console vẫn kiểm tra CSRF)
    for _exempt_ep in ('api.api_login', 'api.api_register', 'api.api_public_read_mail'):
        if _exempt_ep in app.view_functions:
            csrf.exempt(app.view_functions[_exempt_ep])

    # Render khởi động qua wsgi -> create_app (không chạy migrate_db): tự tạo bảng/cột/index mới nếu thiếu.
    _startup_inspector, _startup_tables = ensure_startup_tables(app)
    if _startup_inspector is not None:
        ensure_startup_columns(app, inspector=_startup_inspector, table_names=_startup_tables)
    ensure_startup_indexes(app)
    from models import ADMIN_CONTACT_URL
    app.jinja_env.globals['ADMIN_CONTACT_URL'] = ADMIN_CONTACT_URL
    from utils.order_limits import MAX_ORDER_QUANTITY
    app.jinja_env.globals['max_order_quantity'] = MAX_ORDER_QUANTITY

    # Bot Telegram bán hàng (dùng chung DB/logic với web; chỉ bật khi có TELEGRAM_BOT_TOKEN)
    if os.environ.get('RUN_TELEGRAM_BOT_IN_APP', '1') == '1':
        from telegram_bot import init_telegram
        init_telegram(app)

    # Làm ấm cache trang chủ ở thread nền: request đầu sau deploy/restart
    # trúng cache ấm ngay thay vì chịu full cold cost của Neon (~10s, tunnel cắt).
    # Bỏ qua trong test (unittest/pytest trong sys.modules) và khi tắt job nền.
    if os.environ.get('RUN_BACKGROUND_JOBS', '1') == '1' \
            and 'unittest' not in sys.modules and 'pytest' not in sys.modules:
        def _warm_storefront():
            try:
                from routes.main import warm_storefront_cache
                warm_storefront_cache(app)
            except Exception as e:
                print(f'  [warmup] Bỏ qua làm ấm cache trang chủ: {e}', flush=True)

        threading.Thread(target=_warm_storefront, name='storefront-warmup', daemon=True).start()

    with app.app_context():
        _check_cmt_ensure_ready()

    # Trang lỗi tùy chỉnh
    @app.errorhandler(404)
    def not_found(error):
        return render_template('errors/404.html'), 404

    @app.errorhandler(413)
    def request_too_large(error):
        limit_mb = app.config['MAX_CONTENT_LENGTH'] // (1024 * 1024)
        return jsonify({'success': False, 'message': (
            f'Dữ liệu gửi lên vượt giới hạn {limit_mb} MB. '
            'Vui lòng chia nhỏ danh sách tài khoản.'
        )}), 413

    @app.errorhandler(CSRFError)
    def handle_csrf_error(error):
        path = request.path or '/'
        if (
            path.startswith(('/api/', '/wallet/api/', '/tools/api/', '/binh-luan/'))
            or request.is_json
            or request.accept_mimetypes.best == 'application/json'
        ):
            return jsonify({'success': False, 'message': 'CSRF token không hợp lệ hoặc đã hết hạn.'}), 400
        return make_response(
            '<!doctype html><meta charset="utf-8"><title>400</title>'
            '<body style="background:#09090b;color:#e4e4e7;font-family:Inter,system-ui,sans-serif;'
            'display:grid;place-items:center;min-height:100vh;margin:0">'
            '<div style="text-align:center"><h1 style="margin:0 0 8px">400</h1>'
            '<p>Phiên làm việc hoặc CSRF token không hợp lệ. Vui lòng tải lại trang.</p></div></body>',
            400,
        )

    # ----- Chống DoS tầng ứng dụng: giới hạn tần suất theo IP -----
    from utils.rate_limit import check_request as _rate_check, limiter as _rate_limiter
    from utils.ip_helper import (
        _get_trusted_networks,
        _is_failover_authenticated,
        _parse_ip,
        _should_trust_proxy_headers,
        get_real_ip as _client_ip,
    )

    def _is_bearer_admin_request(client_ip):
        if request.blueprint not in ('api', 'tools', 'comment_console'):
            return False
        auth_header = (request.headers.get('Authorization') or '').strip()
        if not auth_header.lower().startswith('bearer'):
            return False
        parts = auth_header.split(None, 1)
        raw_key = parts[1].strip() if len(parts) == 2 else ''
        if len(raw_key) < 16:
            return False
        # Giới hạn số lần kiểm tra DB thất bại theo IP để spam Bearer giả sau 429 không gây tải DB.
        fail_key = f'bearer_admin_rl_fail:{client_ip}'
        if _rate_limiter.remaining(fail_key, 5, 60) <= 0:
            return False
        from models import ApiKey
        candidates = ApiKey.query.filter_by(key_prefix=raw_key[:16], is_active=True).all()
        matched_key = next(
            (k for k in candidates if k.verify_key(raw_key) and k.user and k.user.is_active),
            None,
        )
        if matched_key is not None and matched_key.user.is_admin():
            g.api_user = matched_key.user
            g._bearer_auth_only = True
            return True
        _rate_limiter.hit(fail_key, 5, 60)
        return False

    @app.before_request
    def _app_rate_limit():
        g._req_started = time.perf_counter()
        path = request.path or '/'
        if path == '/health/ready' or path.startswith('/static/') or not app.config.get('RATE_LIMIT_ENABLED', True):
            return None
        client_ip = _client_ip()
        allowed, retry_after, _group = _rate_check(client_ip, request.method, path)
        if allowed:
            return None
        # API đọc thư công khai luôn áp dụng cứng 100 lượt/phút/IP (kể cả khi đang đăng nhập admin).
        if _group != 'public_read_mail':
            # Admin đã đăng nhập (session web hoặc Bearer API key) không bị chặn (tránh tự khoá mình khi thao tác nhiều).
            if current_user.is_authenticated and current_user.is_admin():
                return None
            if _is_bearer_admin_request(client_ip):
                return None
        if _group == 'public_read_mail':
            message = 'Vượt giới hạn tối đa 100 lượt đọc thư mỗi phút cho mỗi IP. Vui lòng thử lại sau.'
            resp = jsonify({'success': False, 'status': False, 'message': message, 'retry_after': retry_after})
            resp.status_code = 429
            resp.headers['Retry-After'] = str(retry_after)
            resp.headers['X-RateLimit-Limit'] = '100'
            resp.headers['X-RateLimit-Remaining'] = '0'
            resp.headers['Cache-Control'] = 'no-store'
            return resp
        message = 'Bạn thao tác quá nhanh. Vui lòng thử lại sau ít giây.'
        if path.startswith(('/api/', '/wallet/api/', '/tools/api/', '/binh-luan/')) or request.is_json:
            resp = jsonify({'success': False, 'message': message, 'retry_after': retry_after})
        else:
            resp = make_response(
                '<!doctype html><meta charset="utf-8"><title>429</title>'
                '<body style="background:#09090b;color:#e4e4e7;font-family:Inter,system-ui,sans-serif;'
                'display:grid;place-items:center;min-height:100vh;margin:0">'
                f'<div style="text-align:center"><h1 style="margin:0 0 8px">429</h1><p>{message}</p></div></body>'
            )
        resp.status_code = 429
        resp.headers['Retry-After'] = str(retry_after)
        return resp

    @app.before_request
    def _enforce_csrf():
        if request.blueprint in ('api', 'tools', 'comment_console'):
            if getattr(g, '_bearer_auth_only', False) and getattr(g, 'api_user', None) is not None:
                return None
            auth_header = (request.headers.get('Authorization') or '').strip()
            if auth_header.lower().startswith('bearer'):
                parts = auth_header.split(None, 1)
                raw_key = parts[1].strip() if len(parts) == 2 else ''
                if not raw_key or len(raw_key) < 16:
                    return jsonify({'success': False, 'message': 'Token không hợp lệ'}), 401
                from models import ApiKey
                candidates = ApiKey.query.filter_by(key_prefix=raw_key[:16], is_active=True).all()
                matched_key = next(
                    (k for k in candidates if k.verify_key(raw_key) and k.user and k.user.is_active),
                    None,
                )
                if matched_key is None:
                    return jsonify({'success': False, 'message': 'Token không hợp lệ hoặc đã hết hạn'}), 401
                g.api_user = matched_key.user
                g._bearer_auth_only = True
                return None

        if not app.config.get('WTF_CSRF_ENABLED', True):
            return None
        if request.method not in app.config.get('WTF_CSRF_METHODS', ['POST', 'PUT', 'PATCH', 'DELETE']):
            return None
        # Flask-WTF lưu Blueprint OBJECT trong _exempt_blueprints (không phải tên) -> so theo tên.
        # Thiếu bước này webhook Telegram (/telegram/webhook) bị CSRF chặn -> 400, bot không phản hồi.
        if request.blueprint and request.blueprint in {
            getattr(bp, 'name', bp) for bp in getattr(csrf, '_exempt_blueprints', set())
        }:
            return None
        view = app.view_functions.get(request.endpoint)
        if view:
            view_location = f'{view.__module__}.{view.__name__}'
            if view_location in getattr(csrf, '_exempt_views', set()):
                return None

        if request.blueprint in ('api', 'tools', 'comment_console'):
            if current_user.is_authenticated:
                csrf.protect()
            return None

        csrf.protect()
        return None

    _CSP_POLICY = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdn.sheetjs.com https://telegram.org; "
        "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
        "font-src 'self' https://cdn.jsdelivr.net https://fonts.gstatic.com data:; "
        "img-src 'self' data: https:; "
        "connect-src 'self' https://cdn.jsdelivr.net; "
        "frame-src 'self' https://oauth.telegram.org; "
        "frame-ancestors 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )

    # ----- Security headers cho mọi response -----
    @app.after_request
    def _security_headers(resp):
        headers = resp.headers
        started = getattr(g, '_req_started', None)
        if started is not None and (
            app.debug
            or app.config.get('SERVER_TIMING_ENABLED')
            or os.environ.get('ENABLE_SERVER_TIMING') == '1'
        ):
            # Thời gian xử lý trong app (ms) — chỉ bật khi debug hoặc cho phép rõ ràng.
            headers['Server-Timing'] = f'app;dur={(time.perf_counter() - started) * 1000:.1f}'
        if app.config.get('ACCESS_LOG_ENABLED'):
            # Log route patterns, excluding query strings and secret path parameters.
            route = request.url_rule.rule if request.url_rule else '<unmatched>'
            if route == '<unmatched>' and resp.status_code == 405:
                try:
                    exc = getattr(request, 'routing_exception', None)
                    valid_methods = getattr(exc, 'valid_methods', None) or ()
                    ordered_methods = sorted(
                        valid_methods,
                        key=lambda m: (m in ('OPTIONS', 'HEAD'), m),
                    )
                    adapter = app.url_map.bind_to_environ(request.environ)
                    for candidate_method in ordered_methods:
                        try:
                            rule, _ = adapter.match(return_rule=True, method=candidate_method)
                            route = rule.rule
                            break
                        except Exception:
                            continue
                except Exception:
                    pass
            elapsed = f'{(time.perf_counter() - started) * 1000:.1f}ms' if started is not None else '-'
            actor = ''
            if request.method == 'POST' and request.endpoint in (
                'tools.api_read_mail_messages', 'tools.api_read_mail_code', 'api.api_public_read_mail',
            ):
                user_id = getattr(getattr(g, 'api_user', None), 'id', None)
                if request.endpoint == 'api.api_public_read_mail' and user_id is None:
                    user_id, auth = '-', 'public'
                else:
                    auth = 'api_key' if getattr(g, '_bearer_auth_only', False) else 'session'
                    if user_id is None:
                        user_id, auth = '-', '-'
                at = utc_now().isoformat(timespec='milliseconds') + 'Z'
                actor = f' user_id={user_id} auth={auth} at={at}'
            _access_log(f'[request] {request.method} {route} -> {resp.status_code} ({elapsed}){actor}')
        headers.setdefault('X-Content-Type-Options', 'nosniff')
        headers.setdefault('X-Frame-Options', 'SAMEORIGIN')
        headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
        headers.setdefault('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()')
        headers.setdefault('Cross-Origin-Opener-Policy', 'same-origin')
        headers.setdefault('Content-Security-Policy', _CSP_POLICY)
        forwarded_proto = ''
        failover_authed = _is_failover_authenticated()
        if _should_trust_proxy_headers(failover_authed):
            peer_ip = _parse_ip(request.remote_addr)
            if failover_authed or (peer_ip is not None and any(peer_ip in net for net in _get_trusted_networks())):
                forwarded_proto = (request.headers.get('X-Forwarded-Proto') or '').split(',')[0].strip().lower()
        if request.is_secure or forwarded_proto == 'https':
            headers.setdefault('Strict-Transport-Security', 'max-age=31536000')
        return resp

    @app.errorhandler(500)
    def internal_error(error):
        db.session.rollback()
        return render_template('errors/500.html'), 500

    @app.teardown_appcontext
    def cleanup_db_session(exception=None):
        try:
            if exception is not None:
                db.session.rollback()
        except Exception:
            pass
        finally:
            try:
                db.session.remove()
            except Exception:
                pass

    return app


# Tạo database và seed data
def ensure_startup_tables(app):
    """Tạo các bảng mới còn thiếu khi DB đã có schema chính (idempotent, chạy mỗi lần khởi động)."""
    from sqlalchemy import inspect
    with app.app_context():
        try:
            inspector = inspect(db.engine)
            table_names = set(inspector.get_table_names())
        except Exception as e:
            print(f'  ⚠ Không thể kiểm tra bảng khởi động: {e}')
            return None, None
        if 'products' not in table_names:
            return inspector, table_names  # DB mới/trống (vd test): để create_all() tự khởi tạo
        missing = [
            table for table in db.metadata.sorted_tables
            if not table.name.startswith('telegram_') and table.name not in table_names
        ]
        if not missing:
            return inspector, table_names
        try:
            db.metadata.create_all(bind=db.engine, tables=missing, checkfirst=True)
            table_names.update(t.name for t in missing)
            print(f"  ✓ Đã tạo bảng mới: {', '.join(t.name for t in missing)}")
        except Exception as e:
            print(f'  ⚠ Không thể tạo bảng khởi động: {e}')
        return inspector, table_names


def ensure_startup_columns(app, inspector=None, table_names=None):
    """Thêm cột mới nếu DB chưa có (idempotent, chạy mỗi lần khởi động)."""
    from sqlalchemy import inspect
    with app.app_context():
        if inspector is None or table_names is None:
            try:
                inspector = inspect(db.engine)
                table_names = set(inspector.get_table_names())
            except Exception as e:
                print(f'  ⚠ Không thể kiểm tra bảng khởi động: {e}')
                return
        columns_cache = {}
        for table, column, definition in (
            ('products', 'contact_admin', 'BOOLEAN DEFAULT FALSE NOT NULL'),
            ('categories', 'check_oauth2_enabled', 'BOOLEAN DEFAULT FALSE NOT NULL'),
            ('categories', 'check_oauth2_daily_enabled', 'BOOLEAN DEFAULT FALSE NOT NULL'),
            ('categories', 'check_oauth2_daily_next_at', 'TIMESTAMP'),
            ('products', 'original_price', 'FLOAT'),
            ('products', 'sale_duration_hours', 'INTEGER'),
            ('products', 'sale_repeat', 'BOOLEAN DEFAULT FALSE NOT NULL'),
            ('products', 'sale_started_at', 'TIMESTAMP'),
            ('users', 'session_version', 'INTEGER DEFAULT 1 NOT NULL'),
            ('email_verifications', 'attempts', 'INTEGER DEFAULT 0 NOT NULL'),
            ('email_verifications', 'otp_hash', 'VARCHAR(128)'),
            ('email_verifications', 'reset_token_hash', 'VARCHAR(128)'),
            ('api_keys', 'expires_at', 'TIMESTAMP'),
            ('api_keys', 'scopes', 'VARCHAR(255)'),
            ('product_quantity_discounts', 'category_id', 'INTEGER'),
        ):
            try:
                if table not in table_names:
                    continue  # DB mới: create_all sẽ tạo đủ cột
                if table not in columns_cache:
                    columns_cache[table] = {c['name'] for c in inspector.get_columns(table)}
                if column in columns_cache[table]:
                    continue
                with db.engine.begin() as conn:
                    conn.execute(db.text(f'ALTER TABLE {table} ADD COLUMN {column} {definition}'))
                columns_cache[table].add(column)
                print(f'  ✓ Đã thêm cột {table}.{column}')
            except Exception as e:
                print(f'  ⚠ Không thể thêm cột {table}.{column}: {e}')

        if 'product_quantity_discounts' in table_names and db.engine.dialect.name == 'postgresql':
            try:
                pqd_cols = {c['name']: c for c in inspector.get_columns('product_quantity_discounts')}
                if pqd_cols.get('product_id') and not pqd_cols['product_id'].get('nullable', True):
                    with db.engine.begin() as conn:
                        conn.execute(db.text(
                            'ALTER TABLE product_quantity_discounts ALTER COLUMN product_id DROP NOT NULL'
                        ))
                    print('  ✓ Đã cho phép NULL ở product_quantity_discounts.product_id')
            except Exception as e:
                print(f'  ⚠ Không thể cập nhật product_quantity_discounts.product_id: {e}')


def ensure_startup_indexes(app):
    """Index cho query tồn kho realtime và chống cộng tiền trùng (idempotent, mỗi index 1 transaction riêng)."""
    with app.app_context():
        dialect = db.engine.dialect.name
        ref_where = (
            'credited IS TRUE AND transaction_ref IS NOT NULL'
            if dialect == 'postgresql'
            else 'credited = 1 AND transaction_ref IS NOT NULL'
        )
        statements = [
            'CREATE INDEX IF NOT EXISTS ix_account_items_product_stock ON account_items (product_id, is_deleted, is_sold)',
            'CREATE INDEX IF NOT EXISTS ix_private_delivery_product_account ON private_account_deliveries (product_id, account_item_id)',
            'CREATE INDEX IF NOT EXISTS ix_orders_created_id ON orders (created_at DESC, id DESC)',
            'CREATE INDEX IF NOT EXISTS ix_wallet_status_updated_id ON wallet_transactions (status, updated_at DESC, id DESC)',
            f'CREATE UNIQUE INDEX IF NOT EXISTS uq_wallet_tx_credited_ref ON wallet_transactions (transaction_ref) WHERE {ref_where}',
            'CREATE INDEX IF NOT EXISTS ix_wallet_user_created ON wallet_transactions (user_id, created_at DESC)',
            'CREATE INDEX IF NOT EXISTS ix_wallet_status_credited_created ON wallet_transactions (status, credited, created_at DESC)',
            'CREATE INDEX IF NOT EXISTS ix_wallet_description ON wallet_transactions (description)',
            'CREATE INDEX IF NOT EXISTS ix_order_items_order ON order_items (order_id)',
            'CREATE INDEX IF NOT EXISTS ix_pqd_category_active ON product_quantity_discounts (category_id, is_active)',
        ]
        for sql in statements:
            try:
                with db.engine.begin() as conn:
                    conn.execute(db.text(sql))
            except Exception as e:
                print(f'  ⚠ Không thể tạo index ({sql.split()[5] if len(sql.split()) > 5 else "unknown"}): {e}')


def migrate_db(app):
    """Migrate database - thêm cột mới nếu chưa có"""
    with app.app_context():
        from sqlalchemy import inspect
        inspector = inspect(db.engine)
        table_names = inspector.get_table_names()

        if 'wallet_transactions' in table_names:
            columns = [c['name'] for c in inspector.get_columns('wallet_transactions')]
            if 'expired_at' not in columns:
                print('  → Đang thêm cột expired_at vào wallet_transactions...')
                try:
                    db.session.execute(db.text(
                        'ALTER TABLE wallet_transactions ADD COLUMN expired_at TIMESTAMP'
                    ))
                    db.session.commit()
                    print('  ✓ Thêm cột expired_at thành công')
                except Exception as e:
                    db.session.rollback()
                    print(f'  ⚠ Không thể thêm cột: {e}')

            if 'source' not in columns:
                print('  → Đang thêm cột source vào wallet_transactions...')
                try:
                    db.session.execute(db.text(
                        'ALTER TABLE wallet_transactions ADD COLUMN source VARCHAR(20)'
                    ))
                    db.session.commit()
                    print('  ✓ Thêm cột source thành công')
                except Exception as e:
                    db.session.rollback()
                    print(f'  ⚠ Không thể thêm cột source: {e}')

            if 'credited' not in columns:
                print('  → Đang thêm cột credited vào wallet_transactions...')
                try:
                    db.session.execute(db.text(
                        'ALTER TABLE wallet_transactions ADD COLUMN credited BOOLEAN DEFAULT FALSE'
                    ))
                    db.session.execute(db.text(
                        "UPDATE wallet_transactions SET credited = TRUE WHERE status = 'completed'"
                    ))
                    db.session.execute(db.text(
                        'UPDATE wallet_transactions SET credited = FALSE WHERE credited IS NULL'
                    ))
                    db.session.commit()
                    print('  ✓ Thêm cột credited thành công')
                except Exception as e:
                    db.session.rollback()
                    print(f'  ⚠ Không thể thêm cột credited: {e}')
            else:
                try:
                    db.session.execute(db.text(
                        'UPDATE wallet_transactions SET credited = FALSE WHERE credited IS NULL'
                    ))
                    db.session.execute(db.text(
                        "UPDATE wallet_transactions SET credited = TRUE WHERE status = 'completed' AND credited = FALSE"
                    ))
                    db.session.commit()
                except Exception:
                    db.session.rollback()

            try:
                db.session.execute(db.text(
                    "UPDATE wallet_transactions SET source = 'auto' WHERE status = 'completed' AND source IS NULL"
                ))
                db.session.commit()
            except Exception:
                db.session.rollback()

        if 'api_keys' not in table_names or 'login_history' not in table_names or 'account_items' not in table_names or 'private_account_deliveries' not in table_names or 'categories' not in table_names or 'settings' not in table_names or 'discount_codes' not in table_names or 'product_quantity_discounts' not in table_names or 'comment_console_runs' not in table_names or 'comment_console_run_items' not in table_names or 'creation_machine_stats' not in table_names or 'ip_quality_records' not in table_names or 'user_tool_vips' not in table_names:
            try:
                db.create_all()
                print('  ✓ Đã kiểm tra và tạo bảng mới (bao gồm account_items, private_account_deliveries, categories, settings, discount_codes, product_quantity_discounts, comment_console_runs, comment_console_run_items, creation_machine_stats, ip_quality_records, user_tool_vips)')
            except Exception as e:
                db.session.rollback()
                print(f'  ⚠ Không thể tạo bảng: {e}')

        if 'creation_machine_stats' in table_names:
            creation_stat_columns = [c['name'] for c in inspector.get_columns('creation_machine_stats')]
            if 'machine_id' not in creation_stat_columns:
                print('  → Đang thêm cột machine_id vào creation_machine_stats...')
                try:
                    db.session.execute(db.text(
                        "ALTER TABLE creation_machine_stats ADD COLUMN machine_id VARCHAR(64) DEFAULT '' NOT NULL"
                    ))
                    db.session.execute(db.text(
                        "UPDATE creation_machine_stats SET machine_id = machine_name WHERE machine_id IS NULL OR machine_id = ''"
                    ))
                    db.session.commit()
                    print('  ✓ Thêm cột machine_id thành công')
                except Exception as e:
                    db.session.rollback()
                    print(f'  ⚠ Không thể thêm cột machine_id: {e}')

        if 'ip_quality_records' not in table_names:
            try:
                db.create_all()
                print('  ✓ Đã tạo bảng ip_quality_records')
            except Exception as e:
                db.session.rollback()
                print(f'  ⚠ Không thể tạo bảng ip_quality_records: {e}')

        if 'users' in table_names:
            user_columns = [c['name'] for c in inspector.get_columns('users')]
            if 'comment_token_concurrency_limit' not in user_columns:
                print('  → Đang thêm cột comment_token_concurrency_limit vào users...')
                try:
                    db.session.execute(db.text(
                        'ALTER TABLE users ADD COLUMN comment_token_concurrency_limit INTEGER DEFAULT 3 NOT NULL'
                    ))
                    db.session.execute(db.text(
                        'UPDATE users SET comment_token_concurrency_limit = 3 WHERE comment_token_concurrency_limit IS NULL'
                    ))
                    db.session.commit()
                    print('  ✓ Thêm cột comment_token_concurrency_limit thành công')
                except Exception as e:
                    db.session.rollback()
                    print(f'  ⚠ Không thể thêm cột comment_token_concurrency_limit: {e}')

            if 'discount_percent' not in user_columns:
                print('  → Đang thêm cột discount_percent vào users...')
                try:
                    db.session.execute(db.text(
                        'ALTER TABLE users ADD COLUMN discount_percent FLOAT DEFAULT 0 NOT NULL'
                    ))
                    db.session.execute(db.text(
                        'UPDATE users SET discount_percent = 0 WHERE discount_percent IS NULL'
                    ))
                    db.session.commit()
                    print('  ✓ Thêm cột discount_percent thành công')
                except Exception as e:
                    db.session.rollback()
                    print(f'  ⚠ Không thể thêm cột discount_percent: {e}')

        if 'categories' in table_names:
            category_columns = [c['name'] for c in inspector.get_columns('categories')]
            if 'check_live_enabled' not in category_columns:
                print('  → Đang thêm cột check_live_enabled vào categories...')
                try:
                    db.session.execute(db.text(
                        'ALTER TABLE categories ADD COLUMN check_live_enabled BOOLEAN DEFAULT FALSE NOT NULL'
                    ))
                    db.session.execute(db.text(
                        'UPDATE categories SET check_live_enabled = FALSE WHERE check_live_enabled IS NULL'
                    ))
                    db.session.commit()
                    print('  ✓ Thêm cột check_live_enabled thành công')
                except Exception as e:
                    db.session.rollback()
                    print(f'  ⚠ Không thể thêm cột check_live_enabled: {e}')

            if 'private_user_enabled' not in category_columns:
                print('  → Đang thêm cột private_user_enabled vào categories...')
                try:
                    db.session.execute(db.text(
                        'ALTER TABLE categories ADD COLUMN private_user_enabled BOOLEAN DEFAULT FALSE NOT NULL'
                    ))
                    db.session.execute(db.text(
                        'UPDATE categories SET private_user_enabled = FALSE WHERE private_user_enabled IS NULL'
                    ))
                    db.session.commit()
                    print('  ✓ Thêm cột private_user_enabled thành công')
                except Exception as e:
                    db.session.rollback()
                    print(f'  ⚠ Không thể thêm cột private_user_enabled: {e}')

        if 'comment_console_run_items' in table_names:
            comment_console_run_item_columns = [c['name'] for c in inspector.get_columns('comment_console_run_items')]
            if 'token_comment' not in comment_console_run_item_columns:
                print('  → Đang thêm cột token_comment vào comment_console_run_items...')
                try:
                    db.session.execute(db.text(
                        'ALTER TABLE comment_console_run_items ADD COLUMN token_comment TEXT'
                    ))
                    db.session.commit()
                    print('  ✓ Thêm cột token_comment thành công')
                except Exception as e:
                    db.session.rollback()
                    print(f'  ⚠ Không thể thêm cột token_comment: {e}')

        # Thêm cột discount vào orders nếu chưa có
        if 'orders' in table_names:
            order_columns = [c['name'] for c in inspector.get_columns('orders')]
            if 'discount_code' not in order_columns:
                print('  → Đang thêm cột discount vào orders...')
                try:
                    db.session.execute(db.text('ALTER TABLE orders ADD COLUMN discount_code VARCHAR(50)'))
                    db.session.execute(db.text('ALTER TABLE orders ADD COLUMN discount_amount FLOAT DEFAULT 0'))
                    db.session.execute(db.text('ALTER TABLE orders ADD COLUMN total_before_discount FLOAT'))
                    db.session.commit()
                    print('  ✓ Thêm cột discount vào orders thành công')
                except Exception as e:
                    db.session.rollback()
                    print(f'  ⚠ Không thể thêm cột discount: {e}')

            if 'is_preorder' not in order_columns:
                print('  → Đang thêm cột is_preorder vào orders...')
                try:
                    db.session.execute(db.text(
                        'ALTER TABLE orders ADD COLUMN is_preorder BOOLEAN DEFAULT FALSE NOT NULL'
                    ))
                    db.session.execute(db.text(
                        'UPDATE orders SET is_preorder = FALSE WHERE is_preorder IS NULL'
                    ))
                    db.session.commit()
                    print('  ✓ Thêm cột is_preorder thành công')
                except Exception as e:
                    db.session.rollback()
                    print(f'  ⚠ Không thể thêm cột is_preorder: {e}')

            if 'preorder_status' not in order_columns:
                print('  → Đang thêm cột preorder_status vào orders...')
                try:
                    db.session.execute(db.text(
                        'ALTER TABLE orders ADD COLUMN preorder_status VARCHAR(20)'
                    ))
                    db.session.commit()
                    print('  ✓ Thêm cột preorder_status thành công')
                except Exception as e:
                    db.session.rollback()
                    print(f'  ⚠ Không thể thêm cột preorder_status: {e}')

        # Thêm cột category_id vào products nếu chưa có
        if 'products' in table_names:
            columns = [c['name'] for c in inspector.get_columns('products')]
            if 'category_id' not in columns:
                print('  → Đang thêm cột category_id vào products...')
                try:
                    db.session.execute(db.text(
                        'ALTER TABLE products ADD COLUMN category_id INTEGER REFERENCES categories(id)'
                    ))
                    db.session.commit()
                    print('  ✓ Thêm cột category_id thành công')
                except Exception as e:
                    db.session.rollback()
                    print(f'  ⚠ Không thể thêm cột category_id: {e}')

            # Thêm cột cost_price vào products nếu chưa có
            if 'cost_price' not in columns:
                print('  → Đang thêm cột cost_price vào products...')
                try:
                    db.session.execute(db.text(
                        'ALTER TABLE products ADD COLUMN cost_price FLOAT DEFAULT 0 NOT NULL'
                    ))
                    db.session.commit()
                    print('  ✓ Thêm cột cost_price thành công')
                except Exception as e:
                    db.session.rollback()
                    print(f'  ⚠ Không thể thêm cột cost_price: {e}')

            if 'check_live_when_selling' not in columns:
                print('  → Đang thêm cột check_live_when_selling vào products...')
                try:
                    db.session.execute(db.text(
                        'ALTER TABLE products ADD COLUMN check_live_when_selling BOOLEAN DEFAULT FALSE NOT NULL'
                    ))
                    db.session.execute(db.text(
                        'UPDATE products SET check_live_when_selling = FALSE WHERE check_live_when_selling IS NULL'
                    ))
                    db.session.commit()
                    print('  ✓ Thêm cột check_live_when_selling thành công')
                except Exception as e:
                    db.session.rollback()
                    print(f'  ⚠ Không thể thêm cột check_live_when_selling: {e}')

            if 'vip_tool_key' not in columns:
                print('  → Đang thêm cột vip_tool_key vào products...')
                try:
                    db.session.execute(db.text(
                        'ALTER TABLE products ADD COLUMN vip_tool_key VARCHAR(64)'
                    ))
                    db.session.commit()
                    print('  ✓ Thêm cột vip_tool_key thành công')
                except Exception as e:
                    db.session.rollback()
                    print(f'  ⚠ Không thể thêm cột vip_tool_key: {e}')

            if 'vip_duration_days' not in columns:
                print('  → Đang thêm cột vip_duration_days vào products...')
                try:
                    db.session.execute(db.text(
                        'ALTER TABLE products ADD COLUMN vip_duration_days INTEGER DEFAULT 7'
                    ))
                    db.session.commit()
                    print('  ✓ Thêm cột vip_duration_days thành công')
                except Exception as e:
                    db.session.rollback()
                    print(f'  ⚠ Không thể thêm cột vip_duration_days: {e}')

        # Thêm cột cost_price vào order_items nếu chưa có
        if 'order_items' in table_names:
            order_items_columns = [c['name'] for c in inspector.get_columns('order_items')]
            if 'cost_price' not in order_items_columns:
                print('  → Đang thêm cột cost_price vào order_items...')
                try:
                    db.session.execute(db.text(
                        'ALTER TABLE order_items ADD COLUMN cost_price FLOAT DEFAULT 0 NOT NULL'
                    ))
                    db.session.commit()
                    print('  ✓ Thêm cột cost_price vào order_items thành công')
                except Exception as e:
                    db.session.rollback()
                    print(f'  ⚠ Không thể thêm cột cost_price vào order_items: {e}')

        # Thêm cột live_status vào account_items nếu chưa có
        if 'account_items' in table_names:
            account_items_columns = [c['name'] for c in inspector.get_columns('account_items')]
            if 'cost_price' not in account_items_columns:
                print('  → Đang thêm cột cost_price vào account_items...')
                try:
                    db.session.execute(db.text(
                        'ALTER TABLE account_items ADD COLUMN cost_price FLOAT DEFAULT 0 NOT NULL'
                    ))
                    db.session.execute(db.text(
                        'UPDATE account_items SET cost_price = COALESCE((SELECT products.cost_price FROM products WHERE products.id = account_items.product_id), 0) WHERE cost_price IS NULL OR cost_price = 0'
                    ))
                    db.session.commit()
                    print('  ✓ Thêm cột cost_price vào account_items thành công')
                except Exception as e:
                    db.session.rollback()
                    print(f'  ⚠ Không thể thêm cột cost_price vào account_items: {e}')

            if 'live_status' not in account_items_columns:
                print('  → Đang thêm cột live_status vào account_items...')
                try:
                    db.session.execute(db.text(
                        "ALTER TABLE account_items ADD COLUMN live_status VARCHAR(20) DEFAULT 'pending'"
                    ))
                    db.session.commit()
                    print('  ✓ Thêm cột live_status thành công')
                except Exception as e:
                    db.session.rollback()
                    print(f'  ⚠ Không thể thêm cột live_status: {e}')

            if 'live_checked_at' not in account_items_columns:
                print('  → Đang thêm cột live_checked_at vào account_items...')
                try:
                    db.session.execute(db.text(
                        'ALTER TABLE account_items ADD COLUMN live_checked_at TIMESTAMP'
                    ))
                    db.session.commit()
                    print('  ✓ Thêm cột live_checked_at thành công')
                except Exception as e:
                    db.session.rollback()
                    print(f'  ⚠ Không thể thêm cột live_checked_at: {e}')

            if 'is_deleted' not in account_items_columns:
                print('  → Đang thêm cột is_deleted vào account_items...')
                try:
                    db.session.execute(db.text(
                        'ALTER TABLE account_items ADD COLUMN is_deleted BOOLEAN DEFAULT FALSE'
                    ))
                    db.session.commit()
                    print('  ✓ Thêm cột is_deleted thành công')
                except Exception as e:
                    db.session.rollback()
                    print(f'  ⚠ Không thể thêm cột is_deleted: {e}')

            if 'deleted_at' not in account_items_columns:
                print('  → Đang thêm cột deleted_at vào account_items...')
                try:
                    db.session.execute(db.text(
                        'ALTER TABLE account_items ADD COLUMN deleted_at TIMESTAMP'
                    ))
                    db.session.commit()
                    print('  ✓ Thêm cột deleted_at thành công')
                except Exception as e:
                    db.session.rollback()
                    print(f'  ⚠ Không thể thêm cột deleted_at: {e}')

        if 'user_tool_vips' in table_names:
            vip_columns = [c['name'] for c in inspector.get_columns('user_tool_vips')]
            if 'expires_at' not in vip_columns:
                print('  → Đang thêm cột expires_at vào user_tool_vips...')
                try:
                    db.session.execute(db.text(
                        'ALTER TABLE user_tool_vips ADD COLUMN expires_at TIMESTAMP'
                    ))
                    db.session.commit()
                    print('  ✓ Thêm cột expires_at thành công')
                except Exception as e:
                    db.session.rollback()
                    print(f'  ⚠ Không thể thêm cột expires_at: {e}')


def init_db(app):
    """Khởi tạo database và tạo dữ liệu mẫu"""
    with app.app_context():
        # Tạo bảng
        db.create_all()

        # Migrate database nếu cần
        migrate_db(app)

        # Danh mục bán riêng dùng toàn bộ kho gốc cho từng user, kể cả các
        # account đã bán theo cơ chế kho chung trước đây.
        try:
            from models import Product, Category
            private_products = Product.query.join(
                Category, Product.category_id == Category.id
            ).filter(Category.private_user_enabled.is_(True)).all()
            stock_changed = False
            for product in private_products:
                expected_stock = product.available_stock
                if product.stock != expected_stock:
                    product.stock = expected_stock
                    stock_changed = True
            if stock_changed:
                db.session.commit()
        except Exception as e:
            db.session.rollback()
            print(f'  ⚠ Không thể đồng bộ kho riêng theo user: {e}')

        if Setting.get_value('mb_bank_history_token') is None and os.environ.get('MB_BANK_HISTORY_TOKEN', '').strip():
            Setting.set_value('mb_bank_history_token', os.environ['MB_BANK_HISTORY_TOKEN'].strip())
            db.session.commit()

        # Điều kiện dùng tools: đơn hàng trên X đồng trong N ngày gần nhất
        if Setting.get_value('tool_min_order_enabled_get_cookie_token') is None:
            Setting.set_value('tool_min_order_enabled_get_cookie_token', '1')
            db.session.commit()

        if Setting.get_value('tool_min_order_enabled_check_cmt') is None:
            Setting.set_value('tool_min_order_enabled_check_cmt', '1')
            db.session.commit()

        if Setting.get_value('tool_min_order_enabled_binh_luan') is None:
            Setting.set_value('tool_min_order_enabled_binh_luan', '1')
            db.session.commit()

        if Setting.get_value('tools_min_order_amount_vnd') is None:
            Setting.set_value('tools_min_order_amount_vnd', '50000')
            db.session.commit()

        if Setting.get_value('tools_order_window_days') is None:
            Setting.set_value('tools_order_window_days', '3')
            db.session.commit()

        # Cấu hình đặt trước (pre-order) - áp dụng chung toàn hệ thống
        if Setting.get_value('preorder_enabled') is None:
            Setting.set_value('preorder_enabled', '1')
            db.session.commit()

        if Setting.get_value('preorder_min_qty') is None:
            Setting.set_value('preorder_min_qty', '1')
            db.session.commit()
        if Setting.get_value('preorder_min_qty_v2_default_1') is None:
            if Setting.get_value('preorder_min_qty') == '10':
                Setting.set_value('preorder_min_qty', '1')
            Setting.set_value('preorder_min_qty_v2_default_1', '1')
            db.session.commit()

        if Setting.get_value('preorder_max_qty') is None:
            Setting.set_value('preorder_max_qty', '50')
            db.session.commit()

        if Setting.get_value('preorder_max_per_user') is None:
            Setting.set_value('preorder_max_per_user', '1')
            db.session.commit()

        # Giới hạn TỔNG đơn đặt trước đang chờ: 2 chế độ độc lập (theo số đơn /
        # theo số acc). Mặc định bật chế độ theo số đơn, ngưỡng 5 đơn.
        if Setting.get_value('preorder_limit_orders_enabled') is None:
            Setting.set_value('preorder_limit_orders_enabled', '1')
            db.session.commit()

        if Setting.get_value('preorder_limit_accounts_enabled') is None:
            Setting.set_value('preorder_limit_accounts_enabled', '0')
            db.session.commit()

        if Setting.get_value('preorder_max_waiting_orders') is None:
            Setting.set_value('preorder_max_waiting_orders', '5')
            db.session.commit()

        if Setting.get_value('preorder_max_waiting_accounts') is None:
            Setting.set_value('preorder_max_waiting_accounts', '100')
            db.session.commit()

        # Sản phẩm VIP tool (50.000đ / tuần) - seed idempotent, chạy cả trên DB cũ
        seed_vip_tool_products()

        # Chỉ seed tài khoản mẫu khi bật rõ ràng ENABLE_DEV_SEED=1
        if os.environ.get('ENABLE_DEV_SEED') == '1' and User.query.first() is None:
            print('Đang tạo dữ liệu mẫu...')
            seed_data()
            print('Hoàn tất tạo dữ liệu mẫu!')


VIP_TOOL_CATEGORY_NAME = 'Tool VIP'
VIP_TOOL_PRICE = 50000


def seed_vip_tool_products():
    """Tạo danh mục 'Tool VIP' + DUY NHẤT 1 sản phẩm 'VIP Tất cả tools'.

    Chỉ bán gói tất cả tools, không bán VIP lẻ theo từng tool. Các sản phẩm VIP
    lẻ còn sót từ bản cũ sẽ bị soft-delete để không hiện ngoài shop.
    Idempotent (guard bằng vip_tool_key) nên an toàn khi gọi mỗi lần khởi động.
    """
    from models import Product, Category, VIP_TOOL_ALL_KEY, VIP_TOOL_DEFAULT_DAYS

    try:
        category = Category.query.filter_by(name=VIP_TOOL_CATEGORY_NAME).first()
        category_created = category is None
        if category is None:
            category = Category(
                name=VIP_TOOL_CATEGORY_NAME,
                description='Mua quyền dùng tools theo tuần. Kích hoạt tự động ngay sau khi mua.',
                check_live_enabled=False,
                check_oauth2_enabled=False,
                private_user_enabled=False,
            )
            db.session.add(category)
            db.session.flush()

        targets = [(
            VIP_TOOL_ALL_KEY,
            'VIP Tất cả tools - 1 tuần',
            'Mở quyền dùng toàn bộ tools trong 7 ngày. Số lượng = số tuần, kích hoạt ngay sau khi mua.',
        )]

        # Ẩn các sản phẩm VIP lẻ theo từng tool (bản cũ) - chỉ còn gói tất cả tools.
        legacy_removed = 0
        legacy_products = Product.query.filter(
            Product.vip_tool_key.isnot(None),
            Product.vip_tool_key != VIP_TOOL_ALL_KEY,
            Product.is_deleted == False,  # noqa: E712
        ).all()
        for legacy in legacy_products:
            legacy.is_deleted = True
            legacy.deleted_at = utc_now()
            legacy.stock = 0
            legacy_removed += 1

        created = 0
        for tool_key, name, description in targets:
            if Product.query.filter_by(vip_tool_key=tool_key, is_deleted=False).first() is not None:
                continue
            product = Product(
                name=name,
                description=description,
                price=VIP_TOOL_PRICE,
                cost_price=0,
                stock=0,
                category_id=category.id,
                category=category.name,
                vip_tool_key=tool_key,
                vip_duration_days=VIP_TOOL_DEFAULT_DAYS,
            )
            product.sync_stock()
            db.session.add(product)
            created += 1

        if created or category_created or legacy_removed:
            db.session.commit()
            if created:
                print(f'  ✓ Đã tạo {created} sản phẩm VIP tool ({VIP_TOOL_PRICE:,}đ / tuần)')
            if legacy_removed:
                print(f'  ✓ Đã ẩn {legacy_removed} sản phẩm VIP lẻ (chỉ bán gói Tất cả tools)')
        else:
            db.session.rollback()
    except Exception as e:
        db.session.rollback()
        print(f'  ⚠ Không thể seed sản phẩm VIP tool: {e}')


def seed_data():
    """Tạo dữ liệu mẫu - tài khoản mạng xã hội (chỉ dùng khi ENABLE_DEV_SEED=1)"""
    if os.environ.get('ENABLE_DEV_SEED') != '1':
        raise RuntimeError('seed_data() requires ENABLE_DEV_SEED=1')
    from models import Product, AccountItem, Category

    admin_password = os.environ.get('ADMIN_SEED_PASSWORD', '').strip() or secrets.token_urlsafe(18)
    user_password = os.environ.get('USER_SEED_PASSWORD', '').strip() or secrets.token_urlsafe(18)

    # Tạo tài khoản admin
    admin = User(
        username='admin',
        email='admin@shop.com',
        role='admin',
        is_active=True,
        comment_token_concurrency_limit=3,
        balance=0
    )
    admin.set_password(admin_password)
    db.session.add(admin)

    # Tạo vài user mẫu
    users_data = [
        {'username': 'user1', 'email': 'user1@example.com', 'password': user_password},
        {'username': 'user2', 'email': 'user2@example.com', 'password': user_password},
        {'username': 'nguyenvana', 'email': 'nva@example.com', 'password': user_password},
    ]

    for udata in users_data:
        user = User(
            username=udata['username'],
            email=udata['email'],
            role='user',
            is_active=True,
            comment_token_concurrency_limit=3,
            balance=0
        )
        user.set_password(udata['password'])
        db.session.add(user)

    # Tạo danh mục
    categories_data = {
        'Facebook': {
            'icon': 'https://upload.wikimedia.org/wikipedia/commons/thumb/0/05/Facebook_Logo_%282019%29.png/600px-Facebook_Logo_%282019%29.png',
            'description': 'Tài khoản Facebook các loại: clone, via, BM...'
        },
        'TikTok': {
            'icon': 'https://upload.wikimedia.org/wikipedia/en/thumb/a/a9/TikTok_logo.svg/800px-TikTok_logo.svg.png',
            'description': 'Tài khoản TikTok: reg new, ads, aged...'
        },
        'Google': {
            'icon': 'https://upload.wikimedia.org/wikipedia/commons/thumb/c/c1/Google_%22G%22_logo.svg/800px-Google_%22G%22_logo.svg.png',
            'description': 'Tài khoản Google/Gmail, Google Ads...'
        },
    }

    cat_objects = {}
    for cat_name, cat_info in categories_data.items():
        cat = Category(name=cat_name, icon=cat_info['icon'], description=cat_info['description'])
        db.session.add(cat)
        cat_objects[cat_name] = cat

    db.session.flush()  # Lấy ID cho categories

    # Tạo sản phẩm mẫu - tài khoản mạng xã hội
    products_data = [
        {
            'name': 'Clone Facebook LIVE 30P',
            'description': 'Clone Facebook đã live 30 phút, zin ads, checkpoint mail.',
            'price': 506,
            'category': 'Facebook',
            'image': 'https://upload.wikimedia.org/wikipedia/commons/thumb/0/05/Facebook_Logo_%282019%29.png/600px-Facebook_Logo_%282019%29.png',
            'accounts': [
                '100085123456|matkhau123',
                '100085234567|passabc456',
                '100085345678|mypass789',
                '100085456789|xyzpass000',
                '100085567890|hello1234',
            ]
        },
        {
            'name': 'Clone Zin Ads - Reg New',
            'description': 'Clone Facebook zin ads, đăng ký mới, chưa chạy quảng cáo.',
            'price': 658,
            'category': 'Facebook',
            'image': 'https://upload.wikimedia.org/wikipedia/commons/thumb/0/05/Facebook_Logo_%282019%29.png/600px-Facebook_Logo_%282019%29.png',
            'accounts': [
                '100086111111|pass111aaa',
                '100086222222|pass222bbb',
                '100086333333|pass333ccc',
                '100086444444|pass444ddd',
                '100086555555|pass555eee',
                '100086666666|pass666fff',
                '100086777777|pass777ggg',
            ]
        },
        {
            'name': 'Clone New Very Mail - New Zin ADS',
            'description': 'Clone Facebook mới tạo, xác minh mail, zin quảng cáo.',
            'price': 658,
            'category': 'Facebook',
            'image': 'https://upload.wikimedia.org/wikipedia/commons/thumb/0/05/Facebook_Logo_%282019%29.png/600px-Facebook_Logo_%282019%29.png',
            'accounts': [
                '100087111111|newpass111|mail111@gmail.com',
                '100087222222|newpass222|mail222@gmail.com',
                '100087333333|newpass333|mail333@gmail.com',
                '100087444444|newpass444|mail444@gmail.com',
            ]
        },
        {
            'name': 'Clone Reg New LIVE 30P',
            'description': 'Clone đăng ký mới đã live 30 phút.',
            'price': 733,
            'category': 'Facebook',
            'image': 'https://upload.wikimedia.org/wikipedia/commons/thumb/0/05/Facebook_Logo_%282019%29.png/600px-Facebook_Logo_%282019%29.png',
            'accounts': [
                '100088111111|livepass01',
                '100088222222|livepass02',
                '100088333333|livepass03',
            ]
        },
        {
            'name': 'TikTok Reg New - 0 Following',
            'description': 'Tài khoản TikTok mới tạo, 0 following, sẵn sàng dùng.',
            'price': 350,
            'category': 'TikTok',
            'image': 'https://upload.wikimedia.org/wikipedia/en/thumb/a/a9/TikTok_logo.svg/800px-TikTok_logo.svg.png',
            'accounts': [
                'tiktok_user01|tiktokpass01',
                'tiktok_user02|tiktokpass02',
                'tiktok_user03|tiktokpass03',
                'tiktok_user04|tiktokpass04',
                'tiktok_user05|tiktokpass05',
                'tiktok_user06|tiktokpass06',
            ]
        },
        {
            'name': 'TikTok Ads - Sẵn TKQC',
            'description': 'Tài khoản TikTok có sẵn tài khoản quảng cáo, xác minh mail.',
            'price': 1200,
            'category': 'TikTok',
            'image': 'https://upload.wikimedia.org/wikipedia/en/thumb/a/a9/TikTok_logo.svg/800px-TikTok_logo.svg.png',
            'accounts': [
                'ttads_user01|adspass01|ads01@gmail.com',
                'ttads_user02|adspass02|ads02@gmail.com',
                'ttads_user03|adspass03|ads03@gmail.com',
            ]
        },
        {
            'name': 'Google Account - Gmail New',
            'description': 'Tài khoản Google/Gmail mới tạo, xác minh SĐT.',
            'price': 450,
            'category': 'Google',
            'image': 'https://upload.wikimedia.org/wikipedia/commons/thumb/c/c1/Google_%22G%22_logo.svg/800px-Google_%22G%22_logo.svg.png',
            'accounts': [
                'newgmail001@gmail.com|gmailpass001',
                'newgmail002@gmail.com|gmailpass002',
                'newgmail003@gmail.com|gmailpass003',
                'newgmail004@gmail.com|gmailpass004',
                'newgmail005@gmail.com|gmailpass005',
                'newgmail006@gmail.com|gmailpass006',
                'newgmail007@gmail.com|gmailpass007',
                'newgmail008@gmail.com|gmailpass008',
            ]
        },
        {
            'name': 'Google Ads - Sẵn TKQC',
            'description': 'Tài khoản Google có sẵn Google Ads, ngưỡng thanh toán.',
            'price': 2500,
            'category': 'Google',
            'image': 'https://upload.wikimedia.org/wikipedia/commons/thumb/c/c1/Google_%22G%22_logo.svg/800px-Google_%22G%22_logo.svg.png',
            'accounts': [
                'gads_user01@gmail.com|gadspass01|ADS-ID-001',
                'gads_user02@gmail.com|gadspass02|ADS-ID-002',
            ]
        },
    ]

    for pdata in products_data:
        accounts_list = pdata.pop('accounts')
        cat_name = pdata.pop('category')
        cat_obj = cat_objects.get(cat_name)
        product = Product(
            stock=0,
            category=cat_name,
            category_id=cat_obj.id if cat_obj else None,
            **pdata
        )
        db.session.add(product)
        db.session.flush()

        for acc_data in accounts_list:
            account = AccountItem(product_id=product.id, account_data=acc_data, cost_price=product.cost_price or 0)
            db.session.add(account)

        product.stock = len(accounts_list)

    db.session.commit()
    print('  ✓ Tạo 3 user mẫu (số dư 0đ)')
    print('  ✓ Tạo 3 danh mục (Facebook, TikTok, Google)')
    print('  ✓ Tạo 8 sản phẩm mẫu với tài khoản')


def _free_port_before_start(port):
    """Dọn tiến trình cũ còn chiếm cổng trên Windows trước khi bind server mới."""
    if os.name != 'nt':
        return
    current_pid = os.getpid()
    try:
        out = subprocess.check_output(
            ['netstat', '-ano', '-p', 'tcp'],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
    except Exception:
        return

    pids = set()
    target_suffix = f':{int(port)}'
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        proto, local_addr, _foreign_addr, state, pid_str = (
            parts[0], parts[1], parts[2], parts[3], parts[4]
        )
        if proto.upper() != 'TCP' or state.upper() != 'LISTENING':
            continue
        if not local_addr.endswith(target_suffix):
            continue
        try:
            pid = int(pid_str)
        except ValueError:
            continue
        if pid > 0 and pid != current_pid:
            pids.add(pid)

    for pid in pids:
        print(f'  [startup] Phát hiện tiến trình cũ PID {pid} đang giữ cổng {port}, đang dừng...')
        subprocess.run(
            ['taskkill', '/PID', str(pid), '/T', '/F'],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
    if pids:
        time.sleep(0.5)


# Khởi chạy ứng dụng
if __name__ == '__main__':
    load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), '.env'), override=False)
    from pathlib import Path
    from setup_local import start_local_postgres
    start_local_postgres(Path(os.path.dirname(os.path.abspath(__file__))))
    if not os.environ.get('DATABASE_URL', '').strip():
        raise RuntimeError('DATABASE_URL must be configured with the Neon PostgreSQL connection string.')
    postgres_config(os.environ['DATABASE_URL'])
    print('[startup] Checking port 5000...', flush=True)
    _free_port_before_start(5000)
    try:
        from werkzeug.serving import BaseWSGIServer
        BaseWSGIServer.allow_reuse_address = False
    except Exception:
        pass

    print('[startup] Loading configuration and checking database schema...', flush=True)
    app = create_app()

    # Khởi tạo database và migrate nếu cần
    if os.environ.get('DATABASE_URL', '').strip().startswith(('postgres:', 'postgresql:', 'postgresql+pg8000:')) or (
        os.environ.get('FAILOVER_ENABLED') == '1' and os.environ.get('RUN_BACKGROUND_JOBS', '1') != '1'
    ):
        print('[startup] Using shared database; skipping full initialization and seed on local.', flush=True)
    else:
        print('[startup] Initializing database...', flush=True)
        init_db(app)
    print('[startup] Starting Cloudflare Tunnel...', flush=True)
    tunnel_process = start_cloudflare_tunnel()
    start_deposit_reconcile_scheduler(app)
    from services.email_inventory_checks import start_email_inventory_scheduler
    start_email_inventory_scheduler(app)
    from api import start_oauth2_pool_warmer
    start_oauth2_pool_warmer()

    # Chạy server
    print('\n' + '='*50)
    print('  FLASK SHOP - Ứng dụng bán hàng trực tuyến')
    print('='*50)
    print('  Truy cập: http://127.0.0.1:5000')
    print('  Domain: https://nguyenmmo.store')
    print('  Admin: http://127.0.0.1:5000/admin')
    if tunnel_process:
        print('  Cloudflare Tunnel: đã tự khởi động (tự động kết nối lại nếu ngắt)')
    elif os.environ.get('CLOUDFLARE_TUNNEL_ENABLED', '1') == '0':
        print('  Cloudflare Tunnel: đã tắt trong cấu hình (chỉ chạy local)')
    else:
        print('  Cloudflare Tunnel: chưa khởi động được')
    if os.environ.get('RUN_BACKGROUND_JOBS', '1') == '1':
        print('  Đối soát nạp tiền + tự giao đơn đặt trước: bật trên máy này')
    else:
        print('  Đối soát nạp tiền + tự giao đơn đặt trước: tắt trên máy này')
    print('='*50 + '\n')

    use_werkzeug_debug = os.environ.get('FLASK_DEBUG', '').strip().lower() in ('1', 'true', 'yes')
    if not use_werkzeug_debug:
        try:
            from waitress import serve
            print('  [server] Đang chạy bằng Waitress WSGI Server (threads=64)...\n', flush=True)
            serve(
                app,
                host='127.0.0.1',
                port=5000,
                threads=64,
                channel_timeout=120,
                connection_limit=1000,
                 backlog=1024,
            )
        except ImportError:
            app.run(debug=False, use_reloader=False, threaded=True, host='127.0.0.1', port=5000)
    else:
        app.run(debug=True, use_reloader=False, threaded=True, host='127.0.0.1', port=5000)
