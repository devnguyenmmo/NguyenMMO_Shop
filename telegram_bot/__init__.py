"""Bot Telegram bán hàng tích hợp vào NguyenMMO Shop (cùng DB, cùng tiến trình).

Cấu hình (biến môi trường):
    TELEGRAM_BOT_TOKEN      token mặc định từ @BotFather. Token đặt qua /settoken hoặc trang
                            /telegram/admin được lưu trong DB (Setting) và ƯU TIÊN hơn biến này.
    TELEGRAM_ADMIN_IDS      Telegram ID admin, cách nhau bởi dấu phẩy (ngoài user có role admin của web)
    TELEGRAM_WEBHOOK_BASE   URL công khai của shop (vd https://nguyenmmo.store) -> webhook (nhanh nhất);
                            để trống -> long-polling (dùng khi chạy local)
    TELEGRAM_MODE           auto (mặc định) | webhook | polling | off
    TELEGRAM_WEBHOOK_SECRET tuỳ chọn; mặc định suy ra từ token

Đổi bot nhanh: admin gửi /settoken <token> trong bot, hoặc mở /telegram/admin trên web.
Không cần restart; dữ liệu shop giữ nguyên.
"""

from collections import OrderedDict
import hashlib
import hmac
import logging
import os
import re
import sys
import threading
import time

from flask import Blueprint, Response, abort, jsonify, request

log = logging.getLogger('telegram_bot')
ALLOWED_UPDATES = ['message', 'callback_query']
TOKEN_KEY = 'telegram_bot_token'
_TOKEN_RE = re.compile(r'^\d{5,}:[A-Za-z0-9_-]{30,}$')
_state = {'bot': None, 'app': None, 'registered': False}
_lock = threading.RLock()
_LOGIN_WIDGET_MAX_AGE = 300
_MAX_LOGIN_NONCES = 10_000
_consumed_login_nonces = OrderedDict()
_login_nonce_lock = threading.Lock()


def reset_login_nonces():
    with _login_nonce_lock:
        _consumed_login_nonces.clear()


def _consume_login_nonce(token, data, max_age=_LOGIN_WIDGET_MAX_AGE):
    """Đánh dấu payload Telegram Login Widget đã dùng (1 lần duy nhất, chặn replay)."""
    now = time.time()
    token_tag = hashlib.sha256(str(token or '').encode()).hexdigest()[:16]
    nonce_key = (
        token_tag,
        str(data.get('id', '')),
        str(data.get('auth_date', '')),
        str(data.get('hash', '')),
    )
    with _login_nonce_lock:
        while _consumed_login_nonces:
            oldest_key, oldest_exp = next(iter(_consumed_login_nonces.items()))
            if oldest_exp <= now:
                _consumed_login_nonces.popitem(last=False)
            else:
                break
        existing_exp = _consumed_login_nonces.get(nonce_key)
        if existing_exp is not None and existing_exp > now:
            return False
        while len(_consumed_login_nonces) >= _MAX_LOGIN_NONCES:
            _consumed_login_nonces.popitem(last=False)
        _consumed_login_nonces[nonce_key] = now + max_age + 60
        return True


def mask_token(token):
    token = token or ''
    return f'{token[:6]}…{token[-4:]}' if len(token) > 12 else '***'


def _secret(token):
    explicit = os.environ.get('TELEGRAM_WEBHOOK_SECRET', '').strip()
    return explicit or hashlib.sha256((token + ':shop-webhook').encode()).hexdigest()[:40]


def get_bot():
    return _state['bot']


def login_bot_username():
    """Username bot cho nút đăng nhập web. KHÔNG gọi mạng khi render trang: nếu chưa có thì hỏi getMe ở nền."""
    bot = _state['bot']
    if bot is None:
        return ''
    if not bot.username and not _state.get('username_fetching'):
        _state['username_fetching'] = True

        def fetch():
            from .client import TelegramError
            try:
                bot.username = bot.client.call('getMe', timeout=10).get('username', '')
            except TelegramError as exc:
                log.warning('Chưa lấy được username bot: %s', exc)
            finally:
                _state['username_fetching'] = False
        threading.Thread(target=fetch, name='tg-getme', daemon=True).start()
    return bot.username or os.environ.get('TELEGRAM_BOT_USERNAME', '').strip().lstrip('@')


def verify_login(token, data, max_age=_LOGIN_WIDGET_MAX_AGE):
    """Kiểm tra chữ ký Telegram Login Widget (HMAC-SHA256, khóa = SHA256(token))."""
    received = data.get('hash', '')
    check = '\n'.join(f'{k}={v}' for k, v in sorted(data.items()) if k != 'hash')
    expected = hmac.new(hashlib.sha256(token.encode()).digest(), check.encode(), hashlib.sha256).hexdigest()
    if not received or not hmac.compare_digest(expected, received):
        return False
    try:
        return 0 <= time.time() - int(data.get('auth_date', 0)) <= max_age and int(data['id']) > 0
    except (KeyError, ValueError):
        return False


def _saved_token(app):
    try:
        with app.app_context():
            from models import Setting
            return (Setting.get_value(TOKEN_KEY) or '').strip()
    except Exception:
        return ''


def _launch(app, token):
    """Tạo Bot mới cho `token`, đặt webhook/polling ở luồng nền."""
    from .bot import Bot
    bot = Bot(app, token)
    _state['bot'] = bot
    if os.environ.get('RUN_BACKGROUND_JOBS', '1') != '1':
        return bot  # Web login stays available; only Render starts polling/notifiers.
    mode = os.environ.get('TELEGRAM_MODE', 'auto').strip().lower()
    base = os.environ.get('TELEGRAM_WEBHOOK_BASE', '').strip().rstrip('/')
    use_webhook = mode == 'webhook' or (mode == 'auto' and bool(base))
    if use_webhook and not base:
        log.error('TELEGRAM_MODE=webhook cần TELEGRAM_WEBHOOK_BASE')
        return bot
    secret = _secret(token)

    def boot():
        import time
        from .client import TelegramError
        for attempt in range(6):  # mạng chập chờn lúc deploy: thử lại 2,4,8,16,32s
            if bot._stop:
                return
            try:
                bot.username = bot.client.call('getMe').get('username', '')
                if use_webhook:
                    bot.client.call('setWebhook', url=f'{base}/telegram/webhook/{secret}', secret_token=secret,
                                    allowed_updates=ALLOWED_UPDATES, max_connections=40)
                print(f'  [telegram] @{bot.username}: {"webhook" if use_webhook else "polling"}', flush=True)
                break
            except TelegramError as exc:
                log.error('Khởi động bot thất bại (lần %d): %s', attempt + 1, exc)
                time.sleep(2 ** (attempt + 1))
        else:
            return
        if not bot._stop:
            bot.start_background(polling=not use_webhook)

    threading.Thread(target=boot, name='tg-boot', daemon=True).start()
    return bot


def apply_token(app, token):
    """Đổi bot nóng. Trả (ok, username_hoặc_lỗi). Lưu token vào DB, dừng bot cũ, chạy bot mới."""
    from .client import TelegramClient, TelegramError
    token = (token or '').strip()
    if not _TOKEN_RE.match(token):
        return False, 'Token không đúng định dạng (dạng 123456789:AA...).'
    try:
        username = TelegramClient(token).call('getMe', timeout=10).get('username', '')
    except TelegramError:
        return False, 'Token không hợp lệ hoặc Telegram không phản hồi.'
    with _lock:
        old = _state['bot']
        if old is not None and old.token == token:
            return True, username
        with app.app_context():
            from models import db, Setting
            Setting.set_value(TOKEN_KEY, token)
            db.session.commit()
        if old is not None:
            old.stop()
            try:
                old.client.call('deleteWebhook', timeout=8)
            except TelegramError:
                pass
        _launch(app, token)
    log.info('Đã đổi bot Telegram sang @%s (%s)', username, mask_token(token))
    return True, username


def init_telegram(app):
    """Gắn bot vào Flask app; chỉ chạy bot khi có token (DB hoặc env)."""
    from models import Product, Category, AccountItem, Setting, DiscountCode, ProductQuantityDiscount, UserProductPrice, Order
    from . import models as _models  # noqa: F401  (đăng ký bảng vào db.metadata)
    from . import cache

    mode = os.environ.get('TELEGRAM_MODE', 'auto').strip().lower()
    if mode == 'off':
        return
    # Blueprint phải gắn cho MỖI app (mỗi file test tạo 1 Flask app riêng).
    # Chỉ phần toàn cục (cache/engine listener) chạy 1 lần; blueprint + bot
    # launch chạy lại cho app mới để suite full không mất route /telegram/*.
    if _state['registered'] and _state.get('app') is app and _state.get('bot') is not None:
        return
    first_init = not _state['registered']
    _state['registered'] = True
    _state['app'] = app

    if first_init:
        cache.install_invalidation([
            ((Product, Category, AccountItem, Setting), ['catalog'], None),
            ((DiscountCode, ProductQuantityDiscount, UserProductPrice), ['has_discounts', 'custom_price_users', 'qty_discounts'], None),
            ((Order,), ['has_preorders'], lambda o: bool(o.is_preorder)),
        ])

    with app.app_context():
        from models import db
        from sqlalchemy import event as sa_event

        if id(db.engine) not in _state.setdefault('listener_engines', set()):
            _state['listener_engines'].add(id(db.engine))

            @sa_event.listens_for(db.engine, 'after_cursor_execute')
            def _mark_wallet_tx_updated(conn, cursor, statement, params, context, executemany):
                # Đánh dấu chỉ khi UPDATE wallet_transactions thực sự đổi ít nhất 1 dòng.
                stmt_head = statement.lstrip()[:60].upper()
                if stmt_head.startswith('UPDATE ') and 'WALLET_TRANSACTIONS' in stmt_head:
                    rc = getattr(cursor, 'rowcount', -1)
                    if rc != 0:
                        conn.info['wallet_tx_updated'] = True

            @sa_event.listens_for(db.engine, 'commit')
            def _wake_topup_notifier_on_commit(conn):
                if conn.info.pop('wallet_tx_updated', False):
                    bot = _state['bot']
                    if bot is not None:
                        bot.notifier_wake()

            @sa_event.listens_for(db.engine, 'rollback')
            def _clear_wallet_tx_updated_on_rollback(conn):
                conn.info.pop('wallet_tx_updated', None)
        try:
            db.metadata.create_all(bind=db.engine, tables=[
                t for n, t in db.metadata.tables.items() if n.startswith('telegram_')], checkfirst=True)
        except Exception:
            log.exception('Không tạo được bảng telegram_*')
        try:  # cột thêm sau khi bảng đã có trên production (create_all không thêm cột)
            from sqlalchemy import inspect as sa_inspect
            cols = {c['name'] for c in sa_inspect(db.engine).get_columns('telegram_topups')}
            if 'qr_message_id' not in cols:
                with db.engine.begin() as conn:
                    conn.execute(db.text('ALTER TABLE telegram_topups ADD COLUMN qr_message_id BIGINT'))
            if 'notified_status' not in cols:
                with db.engine.begin() as conn:
                    conn.execute(db.text('ALTER TABLE telegram_topups ADD COLUMN notified_status VARCHAR(20)'))
        except Exception:
            log.exception('Không thêm được cột bổ sung cho telegram_topups')

    bp = Blueprint('telegram', __name__)

    @bp.route('/telegram/webhook/<path_secret>', methods=['POST'])
    def webhook(path_secret):
        from utils.ip_helper import get_real_ip
        from utils.rate_limit import hit as rl_hit
        ok_rl, retry_rl = rl_hit(f'tg_webhook:{get_real_ip()}', bucket='telegram_webhook')
        if not ok_rl:
            retry_sec = max(1, int(retry_rl or 1))
            resp = jsonify({'success': False, 'message': 'Quá nhiều yêu cầu webhook.', 'retry_after': retry_sec})
            resp.status_code = 429
            resp.headers['Retry-After'] = str(retry_sec)
            return resp
        bot = _state['bot']
        if bot is None:
            abort(404)
        secret = _secret(bot.token)
        if not hmac.compare_digest(path_secret, secret):
            abort(404)
        if not hmac.compare_digest(request.headers.get('X-Telegram-Bot-Api-Secret-Token', ''), secret):
            abort(403)
        update = request.get_json(silent=True)
        if not isinstance(update, dict):
            return Response('', status=200)
        body = bot.handle_update(update, inline=True)
        return jsonify(body) if body else Response('', status=200)

    def _require_admin():
        from flask_login import current_user
        if not (current_user.is_authenticated and current_user.is_admin()):
            abort(403)

    @bp.route('/telegram/login')
    def web_login():
        """Telegram Login Widget -> đăng nhập web (cùng tài khoản với bot)."""
        from flask import flash, redirect, session, url_for
        from flask_login import login_user
        from utils.ip_helper import get_real_ip
        from utils.rate_limit import hit as rl_hit
        ok_rl, retry_rl = rl_hit(f'tg_login:{get_real_ip()}', bucket='telegram_login')
        if not ok_rl:
            resp = Response('Quá nhiều lần đăng nhập Telegram. Vui lòng thử lại sau.', status=429)
            resp.headers['Retry-After'] = str(max(1, int(retry_rl or 1)))
            return resp
        bot = _state['bot']
        data = request.args.to_dict()
        if bot is None or not verify_login(bot.token, data) or not _consume_login_nonce(bot.token, data):
            flash('Đăng nhập Telegram không hợp lệ hoặc đã hết hạn.', 'danger')
            return redirect(url_for('auth.login'))
        from models import db, LoginHistory
        from utils.audit import write_audit_log
        from . import services as S
        tg = {'id': int(data['id']), 'username': data.get('username', ''), 'first_name': data.get('first_name', '')}
        user = S.get_user(tg, touch=True)
        if not user.is_active:
            flash('Tài khoản của bạn đã bị khóa. Liên hệ admin.', 'warning')
            return redirect(url_for('auth.login'))
        login_user(user, remember=True)
        session.permanent = True
        db.session.add(LoginHistory(user_id=user.id, ip_address=get_real_ip(),
                                    user_agent=request.headers.get('User-Agent')))
        db.session.commit()
        write_audit_log(action='auth.login', action_label='Đăng nhập bằng Telegram', target_type='user',
                        target_id=user.id, target_label=user.username, status='success', actor=user)
        flash(f'Chào mừng {user.username}!', 'success')
        return redirect(url_for('main.home'))

    @bp.route('/telegram/api/stats')
    def stats_api():
        _require_admin()
        from . import services as S
        period = request.args.get('period', 'today')
        return jsonify(S.stats(period if period in ('today', '7d', '30d', 'all') else 'today'))

    @bp.route('/telegram/admin', methods=['GET', 'POST'])
    def admin_page():
        _require_admin()
        from flask import render_template
        from flask_wtf.csrf import validate_csrf
        from wtforms.validators import ValidationError
        from . import services as S
        message, ok = '', False
        if request.method == 'POST':
            if app.config.get('WTF_CSRF_ENABLED', True):
                try:
                    validate_csrf(request.form.get('csrf_token') or request.headers.get('X-CSRFToken', ''))
                except ValidationError:
                    abort(400)
            if request.form.get('form') == 'daily':
                pids = [x for x in request.form.getlist('pids') if str(x).strip().isdigit()]
                if request.form.get('daily_action') == 'test_admin':
                    ok, message = S.send_daily_broadcast_test_to_admins(request.form.get('daily_text', ''), pids)
                else:
                    send_time, clean = S.save_daily_broadcast(
                        request.form.get('daily_enabled') == '1',
                        request.form.get('send_time', ''), request.form.get('daily_text', ''), pids)
                    ok, message = True, f'Đã lưu lịch gửi hằng ngày lúc {send_time} ({len(clean)} sản phẩm).'
            elif request.form.get('form') == 'restock_test':
                from models import Product, db
                raw_pid = (request.form.get('test_product_id') or '').strip()
                raw_qty = (request.form.get('test_added_count') or '').strip()
                if not raw_pid.isdigit() or not raw_qty.isdigit() or int(raw_qty) <= 0:
                    ok, message = False, 'Chọn sản phẩm và số lượng test hợp lệ (> 0).'
                else:
                    prod = db.session.get(Product, int(raw_pid))
                    admin_targets = S.admin_notify_targets()
                    if not prod or prod.is_deleted or prod.is_vip_tool_product:
                        ok, message = False, 'Sản phẩm không hợp lệ để gửi thông báo kho.'
                    elif _state['bot'] is None:
                        ok, message = False, 'Bot Telegram chưa chạy hoặc chưa cấu hình token.'
                    elif not admin_targets:
                        ok, message = False, 'Chưa có Telegram ID admin nào để gửi thử.'
                    else:
                        fut = S.notify_product_restocked(prod, int(raw_qty), admin_only=True)
                        if fut is not None:
                            ok = True
                            message = f'Đã gửi thử "Vừa thêm {int(raw_qty)} sản phẩm {prod.name}" tới {len(admin_targets)} admin (không gửi cho khách).'
                        else:
                            ok, message = False, 'Sản phẩm hiện chưa có trong danh mục bán trên bot.'
            else:
                ok, res = apply_token(app, request.form.get('token', ''))
                message = f'Đã chuyển sang @{res}' if ok else res
        f = S.dash_filters(request.args)
        bot = _state['bot']
        base = os.environ.get('TELEGRAM_WEBHOOK_BASE', '').strip()
        mode = os.environ.get('TELEGRAM_MODE', 'auto').strip().lower()
        mode = 'webhook' if mode == 'webhook' or (mode == 'auto' and base) else 'polling'
        args = {k: v for k, v in request.args.items()
                if k in ('date_from', 'date_to', 'channel', 'cat', 'product', 'status', 'q') and v}
        if f['preset'] or 'date_from' not in args:  # giữ khoảng ngày khi chuyển trang / đổi bộ lọc
            args.update(date_from=f['date_from'].isoformat() if f['date_from'] else '',
                        date_to=f['date_to'].isoformat() if f['date_to'] else '')
        return render_template(
            'admin/telegram.html', bot=bot, token_masked=mask_token(bot.token) if bot else '',
            mode=mode, speed=bot.speed_report() if bot else None,
            f=f, d=S.dashboard(f), args=args, message=message, ok=ok,
            daily=S.get_daily_broadcast())

    @bp.route('/telegram/admin/export.csv')
    def admin_export():
        _require_admin()
        from . import services as S
        f = S.dash_filters(request.args)
        name = f"orders_{f['channel']}_{f['date_from'] or 'all'}_{f['date_to'] or 'now'}.csv"
        return Response(S.dash_export_csv(f), mimetype='text/csv',
                        headers={'Content-Disposition': f'attachment; filename={name}'})

    app.register_blueprint(bp)
    app.jinja_env.globals['telegram_admin_enabled'] = True
    app.jinja_env.globals['telegram_login_bot'] = login_bot_username
    csrf = app.extensions.get('csrf')
    if csrf is not None:
        csrf.exempt(bp)  # webhook không có CSRF; trang admin tự validate_csrf ở trên

    # Không bao giờ để test/script chạy bot thật bằng token trong .env (sẽ nhận update của khách thật).
    if ("unittest" in sys.modules or "pytest" in sys.modules) and not os.environ.get("TELEGRAM_ALLOW_IN_TESTS"):
        return
    token = _saved_token(app) or os.environ.get('TELEGRAM_BOT_TOKEN', '').strip()
    if token:
        _launch(app, token)
