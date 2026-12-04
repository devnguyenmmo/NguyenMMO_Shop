"""Bộ điều phối + handler bot Telegram (khách + admin)."""

import html
import io
import logging
import os
import re
import secrets
import threading
import time
from collections import OrderedDict, deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from sqlalchemy.exc import DBAPIError, OperationalError

from models import db, User, Product, Category, Order, WalletTransaction, DiscountCode, ADMIN_CONTACT_URL
from app.utils.datetime_utils import format_vn_datetime, VN_TZ
from . import services as S
from .client import TelegramClient, TelegramError
from .models import TelegramTopup, TelegramTicket

log = logging.getLogger('telegram_bot')
esc = html.escape
money = S.money
balance_text = S.balance_text

CB = {}     # prefix -> fn(ctx, *args)
CMD = {}    # command -> fn(ctx, arg)
TEXT = {}   # state -> fn(ctx, text)


def cb(prefix):
    def deco(fn):
        CB[prefix] = fn
        return fn
    return deco


def cmd(*names):
    def deco(fn):
        for n in names:
            CMD[n] = fn
        return fn
    return deco


def state(name):
    def deco(fn):
        TEXT[name] = fn
        return fn
    return deco


def _send_photo_or_text(client, p):
    """Gửi ảnh; lỗi thì gửi bản chữ để khách vẫn có thông tin chuyển khoản."""
    if p['content']:
        err, msg_id = client.send_photo(p['chat_id'], p['filename'], p['content'], p['caption'], p['markup'])
    else:
        err, msg_id = 'Không tạo được QR: thiếu thư viện segno', None
    if err:
        log.warning('sendPhoto lỗi (%s), gửi bản chữ', err)
        try:
            msg_id = (client.call('sendMessage', chat_id=p['chat_id'], parse_mode='HTML',
                                  text=p['fallback'] or p['caption'], reply_markup=p['markup']) or {}).get('message_id')
        except TelegramError as exc:
            log.warning('Gửi bản chữ cũng lỗi: %s', exc)
            return
    if msg_id and p.get('on_sent'):
        p['on_sent'](msg_id)


def site_url():
    return os.environ.get('TELEGRAM_WEBHOOK_BASE', '').strip().rstrip('/') or 'https://nguyenmmo.store'


def kb(*rows):
    out = []
    for row in rows:
        r = []
        for t, d, *style in row:
            b = {'text': t, 'url': d[4:]} if d.startswith('url:') else {'text': t, 'callback_data': d}
            if style and style[0]:
                b['style'] = style[0]  # Bot API: 'danger' = nền đỏ, 'success' = xanh lá, 'primary' = xanh dương
            r.append(b)
        if r:
            out.append(r)
    return {'inline_keyboard': out}


def pager(prefix, page, total, per):
    row = []
    if page > 0:
        row.append(('⬅️', f'{prefix}:{page - 1}'))
    row.append((f'{page + 1}/{max(1, -(-total // per))}', 'noop'))
    if (page + 1) * per < total:
        row.append(('➡️', f'{prefix}:{page + 1}'))
    return row


class Ctx:
    def __init__(self, bot, tg, chat_id, msg_id=None, cb_id=None, from_photo=False, message=None):
        self.bot, self.tg, self.chat_id = bot, tg, chat_id
        self.msg_id, self.cb_id, self.from_photo, self.message = msg_id, cb_id, from_photo, message
        self.out, self.cb_answer = [], {}
        self.user = None
        self.sess = bot.session(chat_id)
        if self.sess.get('state') in (None, 'qty', 'coupon'):
            saved = S.load_checkout_session(chat_id)
            if saved:
                self.sess.update(saved)
            elif self.sess.get('state') in ('qty','coupon'):
                self.sess['state'],self.sess['data'] = None,{}

    # --- đầu ra
    def say(self, text, markup=None):
        p = dict(chat_id=self.chat_id, text=text[:4000], parse_mode='HTML', disable_web_page_preview=True)
        if markup:
            p['reply_markup'] = markup
        self.out.append(('sendMessage', p))

    def show(self, text, markup=None):
        if self.msg_id and not self.from_photo:
            p = dict(chat_id=self.chat_id, message_id=self.msg_id, text=text[:4000], parse_mode='HTML',
                     disable_web_page_preview=True)
            if markup:
                p['reply_markup'] = markup
            self.out.append(('editMessageText', p))
        else:
            self.say(text, markup)

    def toast(self, text='', alert=False):
        self.cb_answer = dict(text=text[:190], show_alert=alert)

    def photo(self, url, caption, markup=None):
        p = dict(chat_id=self.chat_id, photo=url, caption=caption[:1000], parse_mode='HTML')
        if markup:
            p['reply_markup'] = markup
        self.out.append(('sendPhoto', p))

    def photo_file(self, name, content, caption, markup=None, fallback=None, on_sent=None):
        self.out.append(('__photo__', dict(chat_id=self.chat_id, filename=name, content=content, caption=caption,
                                           markup=markup, fallback=fallback, on_sent=on_sent)))

    def document(self, name, content, caption=None):
        self.out.append(('__document__', dict(chat_id=self.chat_id, filename=name, content=content, caption=caption)))

    def direct(self, method, **params):
        self.out.append((method, params))

    # --- trạng thái
    def set_state(self, state_name, /, **data):
        if state_name in ('qty','coupon'):
            S.save_checkout_session(self.chat_id,state_name,data,self.sess.get('coupon'))
        else:
            S.clear_checkout_session(self.chat_id)
        self.sess['state'], self.sess['data'], self.sess['exp'] = state_name, data, time.time() + 900

    def clear_state(self):
        S.clear_checkout_session(self.chat_id)
        self.sess['state'], self.sess['data'] = None, {}

    @property
    def is_admin(self):
        return S.is_admin(self.tg, self.user)


MAX_SESSIONS = 10_000
MAX_LOCKS = 10_000


class Bot:
    def __init__(self, app, token):
        self.app = app
        self.client = TelegramClient(token)
        self.pool = ThreadPoolExecutor(max_workers=16, thread_name_prefix='tg-upd')
        self._sessions, self._locks = OrderedDict(), OrderedDict()
        self._glock = threading.Lock()
        self._wake = threading.Event()
        self._pending_topups = True
        self._stop = False
        self.username = ''
        self.token = token
        self.timings = deque(maxlen=1000)  # (nhãn thao tác, ms xử lý)

    # ------------------------------------------------------------ session
    def session(self, chat_id):
        now = time.time()
        with self._glock:
            s = self._sessions.get(chat_id)
            if s is None:
                if len(self._sessions) >= MAX_SESSIONS:
                    expired = [k for k, v in self._sessions.items() if v['exp'] and v['exp'] < now]
                    for k in expired:
                        self._sessions.pop(k, None)
                    while len(self._sessions) >= MAX_SESSIONS:
                        self._sessions.popitem(last=False)
                s = self._sessions[chat_id] = {'state': None, 'data': {}, 'exp': 0}
            else:
                self._sessions.move_to_end(chat_id)
            if s['state'] and s['exp'] < now:
                s['state'], s['data'] = None, {}
            return s

    def _lock(self, chat_id):
        with self._glock:
            lock = self._locks.get(chat_id)
            if lock is not None:
                self._locks.move_to_end(chat_id)
                return lock
            if len(self._locks) >= MAX_LOCKS:
                for k in list(self._locks.keys()):
                    if not self._locks[k].locked():
                        self._locks.pop(k, None)
                        if len(self._locks) < MAX_LOCKS:
                            break
            lock = self._locks[chat_id] = threading.Lock()
            return lock

    # ----------------------------------------------------------- dispatch
    def handle_update(self, update, inline=False):
        """Xử lý 1 update. Nếu inline=True trả về body để trả lời ngay trong response webhook."""
        obj = update.get('message') or update.get('callback_query')
        if not obj:
            return None
        chat = (obj.get('message') or obj).get('chat') or {}
        if chat.get('type') != 'private':
            return None
        chat_id = chat['id']
        started = time.perf_counter()
        with self._lock(chat_id):
            ctx = None
            with self.app.app_context():
                try:
                    ctx = self._build_ctx(update, chat_id)
                    if ctx is not None:
                        self._route(ctx, update)
                except Exception:
                    log.exception('handler lỗi')
                    db.session.rollback()
                    if ctx is not None:
                        ctx.out = []
                        ctx.say('⚠️ Có lỗi xảy ra, vui lòng thử lại. Gõ /menu để về trang chính.')
                finally:
                    db.session.remove()
            result = self._flush(ctx, inline) if ctx is not None else None
            self.timings.append((self._label(update), (time.perf_counter() - started) * 1000))
            return result

    @staticmethod
    def _label(update):
        q = update.get('callback_query')
        if q:
            return 'cb:' + (q.get('data') or '').split(':')[0]
        text = ((update.get('message') or {}).get('text') or '')
        return 'cmd:' + text.split()[0] if text.startswith('/') and text.split() else 'msg'

    def speed_report(self):
        data = list(self.timings)
        if not data:
            return None
        def pct(xs, p):
            xs = sorted(xs)
            return xs[min(len(xs) - 1, int(len(xs) * p))]
        allms = [m for _, m in data]
        by = {}
        for label, ms in data:
            by.setdefault(label, []).append(ms)
        worst = sorted(by.items(), key=lambda kv: -pct(kv[1], 0.95))[:6]
        return dict(n=len(allms), p50=pct(allms, 0.5), p95=pct(allms, 0.95), max=max(allms),
                    over100=sum(1 for m in allms if m >= 100),
                    worst=[(k, len(v), pct(v, 0.5), pct(v, 0.95)) for k, v in worst])

    def _build_ctx(self, update, chat_id):
        if 'callback_query' in update:
            q = update['callback_query']
            m = q.get('message') or {}
            return Ctx(self, q['from'], chat_id, msg_id=m.get('message_id'), cb_id=q['id'],
                       from_photo=bool(m.get('photo') or m.get('document')), message=q)
        m = update.get('message')
        if not m or 'from' not in m or m['from'].get('is_bot'):
            return None
        return Ctx(self, m['from'], chat_id, message=m)

    def _route(self, ctx, update):
        if 'callback_query' in update:
            data = update['callback_query'].get('data') or ''
            ctx.user = S.get_user(ctx.tg, ctx.chat_id)
            if not ctx.user.is_active:
                return ctx.toast('Tài khoản đã bị khóa.', True)
            prefix, *args = data.split(':')
            fn = CB.get(prefix)
            if fn:
                fn(ctx, *args)
            return
        m = ctx.message
        text = (m.get('text') or '').strip()
        st = ctx.sess.get('state')
        touch = text.startswith('/start') or st in ('tk_message', 'tk_reply')
        ctx.user = S.get_user(ctx.tg, ctx.chat_id, touch=touch)
        if not ctx.user.is_active:
            return ctx.say('🚫 Tài khoản của bạn đã bị khóa. Liên hệ hỗ trợ.')
        if text.startswith('/'):
            head, _, arg = text.partition(' ')
            name = head[1:].split('@')[0].lower()
            fn = CMD.get(name)
            if fn:
                ctx.clear_state()
                return fn(ctx, arg.strip())
            return ctx.say('Lệnh không tồn tại. Gõ /menu để mở menu.')
        if st and st in TEXT:
            return TEXT[st](ctx, text)
        if m.get('document') and st:
            return
        if S.parse_order_quantity(text) is not None:
            return ctx.say('Phiên chọn sản phẩm đã hết hạn. Bấm chọn lại sản phẩm rồi nhập số lượng.',
                           kb([('🛒 Chọn sản phẩm', 'nav:catalog')]))
        return home(ctx)

    def _flush(self, ctx, inline):
        c = self.client
        lane = ctx.chat_id
        if ctx.cb_id:
            c.call_async('answerCallbackQuery', lane_key=lane, callback_query_id=ctx.cb_id, **ctx.cb_answer)
        outs = ctx.out
        if inline and len(outs) == 1 and outs[0][0] in ('sendMessage', 'editMessageText', 'sendPhoto'):
            method, params = outs[0]
            return {'method': method, **params}
        for method, params in outs:
            if method == '__document__':
                c.submit(lane, lambda p=params: c.send_document(p['chat_id'], p['filename'], p['content'],
                                                                 p.get('caption')))
            elif method == '__photo__':
                c.submit(lane, lambda p=params: _send_photo_or_text(c, p))
            else:
                c.call_async(method, lane_key=lane, **params)
        return None

    # ----------------------------------------------------------- chạy nền
    def notifier_wake(self):
        self._pending_topups = True
        self._wake.set()

    def _notify_loop(self):
        from sqlalchemy import or_
        while not self._stop:
            if not self._pending_topups:
                self._wake.wait(timeout=300)  # lưới an toàn: lệnh nạp tạo ở tiến trình khác (lúc redeploy)
                self._wake.clear()
            with self.app.app_context():
                try:
                    # Quét cả lệnh chưa báo (notified=False) lẫn lệnh từng báo hết hạn (notified_status='expired')
                    # để tiền về trễ trong 48h vẫn báo "✅ Nạp tiền thành công".
                    rows = TelegramTopup.query.filter(
                        or_(
                            TelegramTopup.notified.is_(False),
                            TelegramTopup.notified_status == 'expired',
                        )
                    ).all()
                    if not any(not r.notified for r in rows):
                        self._pending_topups = False
                    for row in rows:
                        try:
                            self._notify_topup(row)
                        except DBAPIError:
                            raise
                        except Exception:
                            db.session.rollback()
                            log.exception('notifier lỗi ở topup #%s', getattr(row, 'id', '?'))
                except DBAPIError as exc:
                    # Neon đóng kết nối (suspend/redeploy): bỏ kết nối hỏng, vòng sau tự lấy kết nối mới.
                    log.warning('notifier: mất kết nối DB, thử lại (%s)', exc.__class__.__name__)
                except Exception:
                    log.exception('notifier lỗi')
                finally:
                    try:
                        db.session.rollback()
                        db.session.remove()
                    except DBAPIError:
                        pass
            time.sleep(2)

    def _notify_topup(self, row):
        tx = db.session.get(WalletTransaction, row.wallet_tx_id)
        if tx is None:
            db.session.execute(
                db.text("UPDATE telegram_topups SET notified = :yes, notified_status = 'missing' WHERE id = :id"),
                {'yes': True, 'id': row.id},
            )
            db.session.commit()
            return
        if tx.status not in ('completed', 'expired', 'cancelled'):
            return
        # Đã báo trạng thái hiện tại rồi (vd đã báo expired và vẫn đang expired) -> bỏ qua.
        if row.notified and row.notified_status == tx.status:
            return
        if row.notified and not (row.notified_status == 'expired' and tx.status == 'completed'):
            return

        # Chốt nguyên tử ở DB và commit TRƯỚC khi gửi Telegram để không gửi trùng khi đa tiến trình / lỗi commit.
        if tx.status == 'completed':
            claim = db.session.execute(
                db.text(
                    "UPDATE telegram_topups SET notified = :yes, notified_status = 'completed' "
                    "WHERE id = :id AND (notified = :no OR notified_status = 'expired')"
                ),
                {'yes': True, 'no': False, 'id': row.id},
            )
        else:
            claim = db.session.execute(
                db.text(
                    "UPDATE telegram_topups SET notified = :yes, notified_status = :st "
                    "WHERE id = :id AND notified = :no"
                ),
                {'yes': True, 'no': False, 'st': tx.status, 'id': row.id},
            )
        if claim.rowcount != 1:
            db.session.rollback()
            return

        qr_msg_id = db.session.execute(
            db.text("SELECT qr_message_id FROM telegram_topups WHERE id = :id"),
            {'id': row.id},
        ).scalar()
        chat_id = row.chat_id
        tx_code = tx.transaction_code
        tx_status = tx.status
        tx_user_id = tx.user_id
        db.session.commit()

        if qr_msg_id:
            # QR không còn dùng được: xóa để khách không chuyển nhầm lần nữa
            self.client.call_async('deleteMessage', lane_key=chat_id, chat_id=chat_id,
                                   message_id=qr_msg_id)
        if tx_status == 'completed':
            user = db.session.get(User, tx_user_id)
            if user is not None:
                db.session.refresh(user)
                bal_str = balance_text(user)
            else:
                bal_str = '0đ'
            self.client.call_async('sendMessage', lane_key=chat_id, chat_id=chat_id, parse_mode='HTML',
                                   text=f'✅ <b>Nạp tiền thành công</b>\nMã: <code>{tx_code}</code>\n'
                                        f'Số dư hiện tại: <b>{bal_str}</b>',
                                   reply_markup=kb([('🛒 Mua hàng', 'nav:catalog'), ('💰 Ví', 'wal')]))
        elif tx_status == 'expired':
            self.client.call_async('sendMessage', lane_key=chat_id, chat_id=chat_id, parse_mode='HTML',
                                   text=f'⌛ Lệnh nạp <code>{tx_code}</code> đã hết hạn. '
                                        'Nếu bạn đã chuyển khoản, hệ thống vẫn tự đối soát trong 48 giờ hoặc hãy liên hệ hỗ trợ.',
                                   reply_markup=kb([('🔄 Kiểm tra lại', f'tpchk:{tx.id}'), ('🆘 Hỗ trợ', 'sup')]))

    def stop(self):
        self._stop = True
        self._wake.set()

    def poll_forever(self):
        offset = None
        try:
            self.client.call('deleteWebhook')
        except TelegramError:
            pass
        log.info('Telegram bot: polling')
        while not self._stop:
            try:
                # Long-poll 50s phía Telegram; timeout HTTP dài hơn để không cắt ngang.
                updates = self.client.call('getUpdates', timeout=65, poll_timeout=50, offset=offset,
                                           allowed_updates=['message', 'callback_query'])
                if self._stop:
                    break
                for u in updates:
                    offset = u['update_id'] + 1
                    self.pool.submit(self._safe_handle, u)
            except TelegramError as exc:
                log.warning('getUpdates: %s', exc)
                time.sleep(3)

    def _safe_handle(self, update):
        try:
            body = self.handle_update(update, inline=False)
            if body:
                method = body.pop('method')
                self.client.call_async(method, lane_key=body.get('chat_id', 0), **body)
        except Exception:
            log.exception('update lỗi')

    def start_background(self, polling):
        threading.Thread(target=self._notify_loop, name='tg-notify', daemon=True).start()
        threading.Thread(target=self._daily_loop, name='tg-daily', daemon=True).start()
        if polling:
            threading.Thread(target=self.poll_forever, name='tg-poll', daemon=True).start()

    def _daily_loop(self):
        """Gửi thông báo hằng ngày đúng giờ VN (kiểm tra mỗi 30s, chống gửi trùng theo ngày)."""
        while not self._stop:
            try:
                self._maybe_send_daily()
            except (DBAPIError, OperationalError):
                pass  # DB chưa sẵn sàng (vd. test vừa khởi động, bảng settings chưa tạo)
            except Exception:
                log.exception('daily lỗi')
            finally:
                try:
                    db.session.rollback()
                    db.session.remove()
                except Exception:
                    pass
            for _ in range(30):
                if self._stop:
                    return
                time.sleep(1)

    def _maybe_send_daily(self, force=False):
        with self.app.app_context():
            cfg = S.get_daily_broadcast()
            now = datetime.now(VN_TZ)
            today, hhmm = now.strftime('%Y-%m-%d'), now.strftime('%H:%M')
            if not cfg['enabled'] and not force:
                return False
            if not (cfg['text'].strip() or cfg['pids']):
                return False
            if not force and not S.daily_due(today, hhmm, cfg['send_time'], cfg['last_sent']):
                return False
            snap = S.catalog()['prods']
            pids = [pid for pid in cfg['pids'] if pid in snap]
            targets = S.broadcast_targets()
            for cid in targets:
                try:
                    if cfg['text'].strip():
                        self.client.call('sendMessage', chat_id=cid, text=cfg['text'].strip()[:2000],
                                         parse_mode='HTML')
                    for pid in pids:
                        p = snap[pid]
                        self.client.call(
                            'sendMessage', chat_id=cid, parse_mode='HTML',
                            text=f'📦 <b>{esc(p["name"])}</b>\n💵 Giá: <b>{money(p["price"])}</b>',
                            reply_markup=broadcast_keyboard(pid))
                    time.sleep(0.05)  # ~20 tin/giây, dưới giới hạn Telegram
                except TelegramError:
                    pass
            from models import Setting
            Setting.set_value(S.DAILY_LAST_SENT_KEY, today)
            db.session.commit()
            try:
                admin_ids = S.admin_ids()
                note = (f'⏰ Đã gửi thông báo hằng ngày {today} tới {len(targets)} người.'
                        if targets else '⏰ Lịch hằng ngày: không có người nhận nào.')
                for aid in admin_ids:
                    try:
                        self.client.call_async('sendMessage', lane_key=aid, chat_id=aid, text=note)
                    except TelegramError:
                        pass
            except Exception:
                pass
            return True


# ====================================================================== KHÁCH

def main_menu(ctx):
    rows = [[('🛒 Sản phẩm', 'nav:catalog'), ('🔎 Tìm kiếm', 'search')],
            [('📦 Đơn hàng', 'ord:0'), ('💰 Ví', 'wal')],
            [('➕ Nạp tiền', 'topup'), ('🎟 Mã giảm giá', 'cpns')],
            [('👤 Tài khoản', 'me'), ('🆘 Hỗ trợ', 'sup')]]
    if ctx.is_admin:
        rows.append([('⚙️ Quản trị', 'adm')])
    return kb(*rows)


@cmd('start', 'menu')
def home(ctx, arg=''):
    u = ctx.user
    ctx.say(f'👋 Xin chào <b>{esc(ctx.tg.get("first_name") or u.username)}</b>!\n'
            f'💰 Số dư: <b>{balance_text(u)}</b>\n\nChọn chức năng bên dưới:', main_menu(ctx))


@cb('home')
def cb_home(ctx):
    ctx.clear_state()
    ctx.show(f'🏠 <b>Menu chính</b>\n💰 Số dư: <b>{balance_text(ctx.user)}</b>', main_menu(ctx))


@cb('noop')
def cb_noop(ctx):
    pass


@cmd('speed')
def cmd_speed(ctx, arg):
    if not ctx.is_admin:
        return ctx.say('Bạn không có quyền.')
    r = ctx.bot.speed_report()
    if not r:
        return ctx.say('Chưa có dữ liệu. Hãy thao tác vài lần rồi gõ lại /speed.')
    lines = '\n'.join(f'• {esc(k)} ×{n}: p50 {a:.0f}ms · p95 {b:.0f}ms' for k, n, a, b in r['worst'])
    ctx.say(f'⚡ <b>Thời gian xử lý bot</b> ({r["n"]} thao tác gần nhất)\n'
            f'p50 <b>{r["p50"]:.0f}ms</b> · p95 <b>{r["p95"]:.0f}ms</b> · max {r["max"]:.0f}ms\n'
            f'Số thao tác ≥100ms: <b>{r["over100"]}</b>\n\nChậm nhất:\n{lines}\n\n'
            '(Đo từ lúc nhận update tới lúc có câu trả lời, trên chính DB đang chạy; '
            'chưa gồm mạng tới Telegram.)')


@cmd('cancel')
def cmd_cancel(ctx, arg):
    ctx.say('Đã hủy thao tác.', main_menu(ctx))


@cb('cancel')
def cb_cancel(ctx):
    ctx.clear_state()
    cb_home(ctx)


@cmd('id')
def cmd_id(ctx, arg):
    ctx.say(f'🆔 Telegram ID: <code>{ctx.tg["id"]}</code>')


@cmd('help')
def cmd_help(ctx, arg=''):
    ctx.say('<b>Hướng dẫn</b>\n/menu – menu chính\n/search &lt;từ khóa&gt; – tìm sản phẩm\n/orders – đơn hàng\n'
            '/wallet – ví\n/topup – nạp tiền\n/profile – tài khoản\n/login &lt;user&gt; &lt;mật khẩu&gt; – '
            'liên kết tài khoản web (dùng chung số dư & đơn)\n/unlink – hủy liên kết\n/support – hỗ trợ\n/cancel – hủy',
            kb([('🏠 Menu', 'home')]))


@cb('help')
def cb_help(ctx):
    cmd_help(ctx)


# ---- danh mục / sản phẩm
PER_CAT = 8


@cmd('shop', 'buy')
def cmd_shop(ctx, arg):
    cb_catalog(ctx)


@cb('nav')
def cb_catalog(ctx, which='catalog'):
    snap = S.catalog()
    if not snap['cats']:
        return ctx.show('Hiện chưa có sản phẩm nào.', kb([('🏠 Menu', 'home')]))
    rows = [[(f'🛠 {c["name"]}', f'url:{site_url()}/tools/', 'primary') if c['tools'] else
             (f'📁 {c["name"]} ({c["count"]})', f'cat:{c["id"]}:0', None if c['stock'] > 0 else 'danger')]
            for c in snap['cats']]
    rows.append([('🏠 Menu', 'home')])
    ctx.show('🛒 <b>Chọn danh mục</b>', kb(*rows))


@cb('cat')
def cb_cat(ctx, cid, page='0'):
    cid, page = int(cid), int(page)
    snap = S.catalog()
    ids = snap['by_cat'].get(cid, [])
    chunk = ids[page * PER_CAT:(page + 1) * PER_CAT]
    cat = next((c for c in snap['cats'] if c['id'] == cid), None)
    name = cat['name'] if cat else 'Danh mục'
    if cat and cat['tools']:  # nút cũ (trước khi đổi sang link) vẫn dẫn tới trang tools
        return ctx.show(f'🛠 <b>{esc(name)}</b>\nTools dùng trực tiếp trên web.',
                        kb([('🛠 Mở tools', f'url:{site_url()}/tools/', 'primary')],
                           [('⬅️ Danh mục', 'nav:catalog'), ('🏠 Menu', 'home')]))
    rows = []
    for pid in chunk:
        p = snap['prods'][pid]
        tag = f'còn {p["stock"]}' if p['stock'] > 0 else 'hết hàng'
        rows.append([(f'{p["name"][:34]} — {money(p["price"])} ({tag})', f'prod:{pid}',
                      None if p['stock'] > 0 else 'danger')])
    if len(ids) > PER_CAT:
        rows.append(pager(f'cat:{cid}', page, len(ids), PER_CAT))
    rows.append([('⬅️ Danh mục', 'nav:catalog'), ('🏠 Menu', 'home')])
    ctx.show(f'📁 <b>{esc(name)}</b>', kb(*rows))


def _product_text(ctx, p, stock):
    ok, _, q = S.price_quote(p, ctx.user, 1)
    price = q['total'] if ok else p['price']
    t = f'<b>{esc(p["name"])}</b>\n💵 Giá: <b>{money(price)}</b>'
    if ok and q['discount'] > 0:
        t += f' <s>{money(q["before"])}</s>'
    t += f'\n📦 Còn: <b>{stock}</b>'
    t += f'\n💰 Số dư của bạn: <b>{balance_text(ctx.user)}</b>'
    tiers = S.quantity_discounts_for_product(p['id'], p.get('cat'))
    if tiers:
        tier_lines = []
        for r in tiers:
            if r['max'] is None:
                rng = f"Từ {r['min']} SP trở lên"
            elif r['max'] == r['min']:
                rng = f"Đúng {r['min']} SP"
            else:
                rng = f"Từ {r['min']} – {r['max']} SP"
            if r['type'] == 'percentage':
                val = f"giảm {r['value']:g}%"
            else:
                val = f"giá {money(r['value'])}/SP"
            tier_lines.append(f'• {rng}: <b>{val}</b>')
        t += '\n\n🏷 <b>Ưu đãi theo số lượng (1 lần mua):</b>\n' + '\n'.join(tier_lines)
    if p['desc']:
        t += f'\n\n{esc(p["desc"][:600])}'
    return t


@cb('prod')
def cb_prod(ctx, pid):
    p = S.catalog()['prods'].get(int(pid))
    if not p:
        return ctx.toast('Sản phẩm không còn.', True)
    stock = S.live_stock(p, ctx.user)
    rows = []
    if stock > 0:
        qs = [q for q in (1, 2, 5, 10) if q <= stock]
        rows.append([(f'×{q}', f'buy:{pid}:{q}') for q in qs])
        rows.append([('🔢 Số lượng khác', f'qtyc:{pid}')])
    rows.append([('⬅️ Quay lại', f'cat:{p["cat"]}:0'), ('🏠 Menu', 'home')])
    note = '\n\n📩 <i>Liên hệ admin nhận đơn hàng: mua xong gửi mã đơn cho admin để nhận hàng.</i>' \
        if p.get('contact') else ''
    ctx.show(_product_text(ctx, p, stock) + note + ('' if stock else '\n\n❌ Hết hàng'), kb(*rows))


@cb('qtyc')
def cb_qtyc(ctx, pid):
    ctx.set_state('qty', pid=int(pid))
    ctx.say('🔢 Nhập số lượng muốn mua (tối đa 50.000 mỗi đơn):', kb([('❌ Hủy', 'cancel')]))


@state('qty')
def st_qty(ctx, text):
    pid = ctx.sess['data']['pid']
    quantity = S.parse_order_quantity(text)
    if quantity is None:
        return ctx.say('Số lượng không hợp lệ. Nhập số nguyên từ 1 đến 50.000:')
    ctx.clear_state()
    confirm_screen(ctx, pid, quantity, edit=False)


@cb('buy')
def cb_buy(ctx, pid, qty):
    ctx.sess.pop('coupon', None)
    confirm_screen(ctx, int(pid), qty)


def confirm_screen(ctx, pid, qty, edit=True):
    show = ctx.show if edit else ctx.say
    qty = S.parse_order_quantity(qty)
    if qty is None:
        return show('Số lượng phải là số nguyên từ 1 đến 50.000.', kb([('🏠 Menu', 'home')]))
    prod = S.catalog()['prods'].get(pid)
    if not prod:
        return show('Sản phẩm không còn bán trên bot.', kb([('🏠 Menu', 'home')]))
    ok, msg, q = S.price_quote(prod, ctx.user, qty, ctx.sess.get('coupon'))
    if not ok:
        ctx.sess.pop('coupon', None)
        ok, _, q = S.price_quote(prod, ctx.user, qty)
        msg = f'⚠️ {msg}\n\n'
    else:
        msg = ''
    stock = S.live_stock(prod, ctx.user)
    if stock < qty:
        return show(f'❌ Chỉ còn {stock} sản phẩm.', kb([('⬅️ Quay lại', f'prod:{pid}')]))
    ctx.set_state('qty',pid=pid)
    t = (f'{msg}🧾 <b>Xác nhận đơn</b>\n{esc(prod['name'])} × {qty}\n'
         f'Tạm tính: {money(q["before"])}\n')
    if q['discount'] > 0:
        t += f'Giảm ({esc(q["code"] or "")}): -{money(q["discount"])}\n'
    t += f'<b>Thanh toán: {money(q["total"])}</b>\n💰 Số dư: {balance_text(ctx.user)}'
    rows = [[('✅ Xác nhận mua', f'pay:{pid}:{qty}')], [('🎟 Nhập mã giảm giá', f'cpn:{pid}:{qty}')]]
    if not ctx.user.is_admin() and ctx.user.balance < q['total']:
        rows.insert(0, [('➕ Nạp tiền', 'topup')])
    rows.append([('❌ Hủy', f'prod:{pid}')])
    show(t, kb(*rows))


@cb('cpn')
def cb_cpn(ctx, pid, qty):
    ctx.set_state('coupon', pid=int(pid), qty=int(qty))
    ctx.say('🎟 Nhập mã giảm giá:', kb([('❌ Hủy', 'cancel')]))


@state('coupon')
def st_coupon(ctx, text):
    d = ctx.sess['data']
    ctx.sess['coupon'] = text.strip().upper()
    ctx.clear_state()
    confirm_screen(ctx, d['pid'], d['qty'], edit=False)


@cb('pay')
def cb_pay(ctx, pid, qty):
    ctx.toast('Đang xử lý...')
    res = S.purchase(ctx.user, int(pid), qty, ctx.sess.pop('coupon', None), telegram_id=ctx.tg['id'])
    if not res['ok']:
        rows = [[('➕ Nạp tiền', 'topup')]] if res.get('need_topup') else []
        return ctx.show(f'❌ {esc(res["msg"])}', kb(*rows, [('🏠 Menu', 'home')]))
    try:
        ctx.clear_state()
    except Exception:
        log.warning('Could not clear completed checkout context')
    code, lines = res['order_code'], res['lines']
    name = (S.catalog()['prods'].get(int(pid)) or {}).get('name', '')
    name = name if len(name) <= 60 else name[:57] + '...'
    head = f'✅ <b>Mua thành công</b> • <code>{code}</code>\n📦 {esc(name)} × {qty}\nThanh toán: {money(res["total"])}\n' \
           f'💰 Số dư: {balance_text(ctx.user, res["balance"])}\n'
    if res.get('contact_admin'):
        return ctx.show(head + f'\n📩 <b>Liên hệ admin để nhận hàng</b>: gửi mã đơn <code>{code}</code> cho admin.',
                        kb([('📩 Liên hệ admin', f'url:{ADMIN_CONTACT_URL}', 'primary')],
                           [('📦 Đơn hàng', 'ord:0'), ('🛒 Mua tiếp', 'nav:catalog')]))
    markup = kb([('📦 Đơn hàng', 'ord:0'), ('🛒 Mua tiếp', 'nav:catalog')])
    body = '\n'.join(f'<code>{esc(x)}</code>' for x in lines)
    if len(lines) <= 10 and len(head) + len(body) < 3500:
        ctx.show(head + '\n' + body, markup)
    else:
        ctx.show(head + '\n📎 Hàng được gửi kèm file .txt bên dưới.', markup)
        ctx.document(f'{code}.txt', '\n'.join(lines).encode('utf-8'), code)


# ---- tìm kiếm
@cmd('search')
def cmd_search(ctx, arg):
    if arg:
        return do_search(ctx, arg)
    cb_search(ctx)


@cb('search')
def cb_search(ctx):
    ctx.set_state('search')
    ctx.say('🔎 Nhập từ khóa sản phẩm:', kb([('❌ Hủy', 'cancel')]))


@state('search')
def st_search(ctx, text):
    ctx.clear_state()
    do_search(ctx, text)


def do_search(ctx, text):
    found = S.search_products(text)
    if not found:
        return ctx.say('Không tìm thấy sản phẩm phù hợp.', kb([('🛒 Danh mục', 'nav:catalog')]))
    rows = [[(f'{p["name"][:34]} • {money(p["price"])}', f'prod:{p["id"]}')] for p in found]
    rows.append([('🏠 Menu', 'home')])
    ctx.say(f'🔎 Kết quả cho "<b>{esc(text[:40])}</b>":', kb(*rows))


# ---- đơn hàng
@cmd('orders', 'history')
def cmd_orders(ctx, arg):
    cb_orders(ctx, '0')


@cb('ord')
def cb_orders(ctx, page='0'):
    page = int(page)
    rows_, total = S.user_orders(ctx.user, page)
    if not rows_:
        return ctx.show('Bạn chưa có đơn hàng nào.', kb([('🛒 Mua ngay', 'nav:catalog')]))
    rows = [[(f'{o.order_code} • {money(o.total_amount)} • {format_vn_datetime(o.created_at, False)}',
              f'ordv:{o.id}')] for o in rows_]
    if total > 6:
        rows.append(pager('ord', page, total, 6))
    rows.append([('🏠 Menu', 'home')])
    ctx.show('📦 <b>Đơn hàng của bạn</b>', kb(*rows))


@cb('ordv')
def cb_order_view(ctx, oid):
    o = db.session.get(Order, int(oid))
    if not o or o.user_id != ctx.user.id:
        return ctx.toast('Không tìm thấy đơn.', True)
    lines = S.delivered_lines(o)
    names = ', '.join(f'{esc(i.product_name)} ×{i.quantity}' for i in o.items)
    t = f'📦 <b>{o.order_code}</b>\n{names}\nTổng: <b>{money(o.total_amount)}</b>\nTrạng thái: {esc(o.status)}\n' \
        f'Ngày: {format_vn_datetime(o.created_at, False)}'
    if lines and len(lines) <= 10 and sum(map(len, lines)) < 2500:
        t += '\n\n' + '\n'.join(f'<code>{esc(x)}</code>' for x in lines)
    ctx.show(t, kb([('📎 Nhận file .txt', f'ordt:{o.id}')], [('⬅️ Đơn hàng', 'ord:0')]))


@cb('ordt')
def cb_order_txt(ctx, oid):
    o = db.session.get(Order, int(oid))
    if not o or o.user_id != ctx.user.id:
        return ctx.toast('Không tìm thấy đơn.', True)
    lines = S.delivered_lines(o)
    if not lines:
        return ctx.toast('Đơn không có dữ liệu giao.', True)
    ctx.toast('Đang gửi file...')
    ctx.document(f'{o.order_code}.txt', '\n'.join(lines).encode('utf-8'), o.order_code)


# ---- ví / nạp tiền
@cmd('wallet')
def cmd_wallet(ctx, arg):
    cb_wallet(ctx)


@cb('wal')
def cb_wallet(ctx):
    ctx.show(f'💰 <b>Ví của bạn</b>\nSố dư: <b>{balance_text(ctx.user)}</b>',
             kb([('➕ Nạp tiền', 'topup'), ('📜 Lịch sử', 'txh:0')],
                [('🏠 Menu', 'home')]))


def _clean_topup_input(text):
    """Chuẩn hóa chuỗi tiền nạp từ chat: chỉ bỏ dấu phân tách hàng nghìn (100.000 / 100,000), không biến 50000.5 thành 500005."""
    raw = str(text or '').strip().lower().replace('vnd', '').replace('vnđ', '').replace('đ', '').replace(' ', '')
    if not raw:
        return ''
    if re.fullmatch(r'\d{1,3}(?:[.,]\d{3})+', raw):
        return re.sub(r'[.,]', '', raw)
    return raw


@cmd('topup', 'nap')
def cmd_topup(ctx, arg):
    cleaned = _clean_topup_input(arg)
    if cleaned and re.fullmatch(r'[0-9]+', cleaned):
        return start_topup(ctx, int(cleaned))
    cb_topup(ctx)


@cb('topup')
def cb_topup(ctx):
    amounts = [20000, 50000, 100000, 200000, 500000, 1000000]
    rows = [[(money(a), f'tpa:{a}') for a in amounts[i:i + 3]] for i in range(0, 6, 3)]
    rows.append([('✏️ Nhập số khác', 'tpc')])
    rows.append([('🏠 Menu', 'home')])
    ctx.show('➕ <b>Nạp tiền qua VietQR</b>\nChọn số tiền:', kb(*rows))


@cb('tpc')
def cb_tpc(ctx):
    ctx.set_state('topup_amt')
    ctx.say('✏️ Nhập số tiền muốn nạp (VND):', kb([('❌ Hủy', 'cancel')]))


@state('topup_amt')
def st_topup(ctx, text):
    ctx.clear_state()
    start_topup(ctx, _clean_topup_input(text))


@cb('tpa')
def cb_tpa(ctx, amount):
    ctx.toast('Đang tạo mã QR...')
    start_topup(ctx, int(amount))


def start_topup(ctx, amount):
    res, err = S.create_topup(ctx.user, amount, ctx.chat_id)
    if not res:
        return ctx.say(f'❌ {esc(err)}', kb([('➕ Nạp tiền', 'topup')]))
    tx = res['tx']
    cap = (f'🏦 <b>Chuyển khoản MB Bank</b>\nSố tiền: <b>{money(tx.amount)}</b>\n'
           f'Nội dung: <code>{tx.description}</code>\n'
           f'⏱ Hiệu lực {res["minutes"]} phút. Chuyển ĐÚNG số tiền và nội dung, tiền vào ví tự động.')
    if res['bonus']:
        cap += f'\n🎁 Thưởng +{res["bonus_pct"]}%: {money(res["bonus"])}'
    from .qr import vietqr_png
    from routes.wallet import MB_ACCOUNT_NO, MB_ACCOUNT_NAME
    cap = cap.replace('\nSố tiền', f'\nSTK: <code>{MB_ACCOUNT_NO}</code> ({esc(MB_ACCOUNT_NAME)})\nSố tiền', 1)
    bot, tx_id = ctx.bot, tx.id

    def remember_qr(msg_id):  # để xóa tin QR khi nạp xong / hết hạn / hủy
        done = False
        with bot.app.app_context():
            try:
                db.session.execute(db.text('UPDATE telegram_topups SET qr_message_id = :m WHERE wallet_tx_id = :t'),
                                   {'m': msg_id, 't': tx_id})
                done = db.session.execute(db.text('SELECT notified FROM telegram_topups WHERE wallet_tx_id = :t'),
                                          {'t': tx_id}).scalar()
                db.session.commit()
            except Exception:
                db.session.rollback()
                log.exception('remember_qr lỗi cho tx #%s', tx_id)
            finally:
                db.session.remove()
        if done:  # tiền về trước khi kịp lưu id: notifier đã xử lý xong -> tự xóa QR
            bot.client.call_async('deleteMessage', lane_key=chat_id, chat_id=chat_id, message_id=msg_id)
    chat_id = ctx.chat_id
    ctx.photo_file(f'qr_{tx.description}.png', vietqr_png(tx.amount, tx.description), cap,
                   kb([('🔄 Kiểm tra', f'tpchk:{tx.id}'), ('❌ Hủy lệnh', f'tpx:{tx.id}')]), on_sent=remember_qr)


@cb('tpchk')
def cb_tpchk(ctx, tx_id):
    tx = db.session.get(WalletTransaction, int(tx_id))
    if not tx or tx.user_id != ctx.user.id:
        return ctx.toast('Không thấy giao dịch.', True)
    if tx.status == 'completed':
        return ctx.toast('✅ Đã cộng tiền vào ví.', True)
    if tx.status not in ('pending', 'expired'):
        return ctx.toast(f'Lệnh nạp đã {tx.status}.', True)
    ctx.bot.pool.submit(_reconcile_bg, ctx.bot, tx.id)
    ctx.toast('Đang đối soát, bot sẽ báo ngay khi nhận được tiền.', True)


def _reconcile_bg(bot, tx_id):
    with bot.app.app_context():
        try:
            S.reconcile_topup(tx_id)
        except Exception:
            log.exception('reconcile lỗi')
        finally:
            db.session.remove()
    bot.notifier_wake()


@cb('tpx')
def cb_tpx(ctx, tx_id):
    ok = S.cancel_topup(ctx.user, int(tx_id))
    ctx.toast('Đã hủy lệnh nạp.' if ok else 'Không thể hủy lệnh này.', True)


@cb('txh')
def cb_txh(ctx, page='0'):
    page = int(page)
    rows_, total = S.wallet_history(ctx.user, page)
    if not rows_:
        return ctx.show('Chưa có giao dịch nạp.', kb([('⬅️ Ví', 'wal')]))
    icon = {'completed': '✅', 'pending': '⏳', 'cancelled': '🚫', 'expired': '⌛'}
    t = '📜 <b>Lịch sử nạp tiền</b>\n' + '\n'.join(
        f'{icon.get(x.status, "•")} {money(x.amount)} • {x.transaction_code} • {format_vn_datetime(x.created_at, False)}'
        for x in rows_)
    rows = [pager('txh', page, total, 8)] if total > 8 else []
    ctx.show(t, kb(*rows, [('⬅️ Ví', 'wal')]))


# ---- tài khoản / mã giảm giá / liên kết
@cmd('profile', 'me')
def cmd_profile(ctx, arg):
    cb_me(ctx)


@cb('me')
def cb_me(ctx):
    u = ctx.user
    linked = not u.email.endswith('@telegram.local')
    t = (f'👤 <b>Tài khoản</b>\nTên: <b>{esc(u.username)}</b>\nSố dư: <b>{balance_text(u)}</b>\n'
         f'Telegram ID: <code>{ctx.tg["id"]}</code>\n'
         + ('🔗 Đã liên kết tài khoản web: dùng chung số dư & đơn hàng.' if linked else
            '💡 Đã có tài khoản trên web? Bấm <b>Đăng nhập tài khoản web</b> để dùng chung số dư & đơn hàng.\n'
            'Chưa có thì cứ dùng bot bình thường, tài khoản đã được tạo tự động.'))
    rows = [[('🔓 Hủy liên kết web', 'unlnk')] if linked else [('🔑 Đăng nhập tài khoản web', 'lnk', 'primary')],
            [('🌐 Mở web', f'url:{site_url()}/'), ('🏠 Menu', 'home')]]
    ctx.show(t, kb(*rows))


@cb('lnk')
def cb_link(ctx):
    ctx.set_state('lnk_user')
    ctx.say('🔑 Nhập <b>tên đăng nhập hoặc email</b> tài khoản web:', kb([('❌ Hủy', 'cancel')]))


@state('lnk_user')
def st_link_user(ctx, text):
    ctx.set_state('lnk_pass', ident=text.strip())
    ctx.say('🔒 Nhập <b>mật khẩu</b> (tin nhắn sẽ được xóa ngay):', kb([('❌ Hủy', 'cancel')]))


@state('lnk_pass')
def st_link_pass(ctx, text):
    ident = ctx.sess['data'].get('ident', '')
    ctx.clear_state()
    ctx.direct('deleteMessage', chat_id=ctx.chat_id, message_id=ctx.message.get('message_id'))
    ok, msg = S.login_web_account(ctx.tg, ident, text)
    ctx.say(('✅ ' if ok else '❌ ') + msg,
            kb([('🏠 Menu', 'home')] if ok else [('🔁 Thử lại', 'lnk'), ('🏠 Menu', 'home')]))


@cb('unlnk')
def cb_unlink(ctx):
    old = S.unlink_account(ctx.tg)
    if old is None:
        return ctx.show('Tài khoản hiện tại chưa liên kết với tài khoản web nào.', kb([('🏠 Menu', 'home')]))
    ctx.show('Đã hủy liên kết. Bot sẽ dùng tài khoản Telegram tự tạo.', kb([('🏠 Menu', 'home')]))


@cmd('login')
def cmd_login(ctx, arg):
    parts = arg.split(None, 1)
    mid = ctx.message.get('message_id')
    if len(parts) != 2:
        return ctx.say('Cú pháp: <code>/login tên_đăng_nhập mật_khẩu</code>')
    ctx.direct('deleteMessage', chat_id=ctx.chat_id, message_id=mid)  # xóa tin chứa mật khẩu
    ok, msg = S.login_web_account(ctx.tg, parts[0], parts[1])
    ctx.say(('✅ ' if ok else '❌ ') + msg, kb([('🏠 Menu', 'home')]))


@cmd('unlink')
def cmd_unlink(ctx, arg):
    old = S.unlink_account(ctx.tg)
    if old is None:
        return ctx.say('Bạn đang dùng tài khoản Telegram mặc định, chưa liên kết tài khoản web nào.')
    ctx.say('Đã hủy liên kết. Gõ /start để tiếp tục hoặc /login để liên kết lại.')


@cmd('coupons', 'promo')
def cmd_coupons(ctx, arg):
    cb_coupons(ctx)


@cb('cpns')
def cb_coupons(ctx):
    codes = S.active_coupons()
    if not codes:
        return ctx.show('Hiện chưa có mã giảm giá nào.', kb([('🏠 Menu', 'home')]))
    lines = []
    for c in codes:
        val = f'{int(c.discount_value)}%' if c.discount_type == 'percentage' else money(c.discount_value)
        lines.append(f'🎟 <code>{esc(c.code)}</code> – giảm {val}'
                     + (f' (đơn từ {money(c.min_order_value)})' if c.min_order_value else ''))
    ctx.show('<b>Mã giảm giá đang có</b>\n' + '\n'.join(lines) + '\n\nNhập mã ở bước xác nhận đơn.',
             kb([('🏠 Menu', 'home')]))


# ---- hỗ trợ
def _ticket_customer(username, telegram_id):
    return f'@{esc(username)}' if username else f'Telegram ID: {telegram_id}'


@cmd('support')
def cmd_support(ctx, arg):
    cb_support(ctx)


@cb('sup')
def cb_support(ctx, action=None, tid=None):
    if action == 'new':
        ctx.set_state('tk_subject')
        return ctx.say('✍️ Nhập tiêu đề yêu cầu hỗ trợ:', kb([('❌ Hủy', 'cancel')]))
    if action == 'list':
        ts = TelegramTicket.query.filter_by(user_id=ctx.user.id).order_by(TelegramTicket.id.desc()).limit(10).all()
        rows = [[(f'#{t.id} {t.subject[:30]} • {t.status}', f'sup:v:{t.id}')] for t in ts]
        return ctx.show('📋 <b>Yêu cầu của bạn</b>' if ts else 'Chưa có yêu cầu nào.',
                        kb(*rows, [('⬅️ Hỗ trợ', 'sup')]))
    if action in ('v', 'r', 'c'):
        t = db.session.get(TelegramTicket, int(tid))
        if not t or t.user_id != ctx.user.id:
            return ctx.toast('Không tìm thấy.', True)
        if action == 'r':
            ctx.set_state('tk_reply', tid=t.id)
            return ctx.say('✍️ Nhập nội dung trả lời:', kb([('❌ Hủy', 'cancel')]))
        if action == 'c':
            t.status = 'closed'
            db.session.commit()
        body = '\n'.join(f'{"🧑" if m.sender == "user" else "🛠"} {esc(m.text)}' for m in t.messages[-8:])
        rows = [] if t.status == 'closed' else [[('💬 Trả lời', f'sup:r:{t.id}'), ('✔️ Đóng', f'sup:c:{t.id}')]]
        return ctx.show(f'<b>#{t.id} {esc(t.subject)}</b> ({t.status})\n\n{body}', kb(*rows, [('⬅️', 'sup:list')]))
    ctx.show('🆘 <b>Hỗ trợ</b>\nGửi yêu cầu, admin sẽ phản hồi ngay tại đây.',
             kb([('✍️ Tạo yêu cầu', 'sup:new'), ('📋 Yêu cầu của tôi', 'sup:list')], [('🏠 Menu', 'home')]))


@state('tk_subject')
def st_tk_subject(ctx, text):
    ctx.set_state('tk_message', subject=text[:200])
    ctx.say('Nhập nội dung chi tiết:')


@state('tk_message')
def st_tk_message(ctx, text):
    subject = ctx.sess['data']['subject']
    ctx.clear_state()
    t = S.create_ticket(ctx.user, ctx.chat_id, subject, text)
    admin_username = ADMIN_CONTACT_URL.rsplit('/', 1)[-1]
    ctx.say(f'✅ Đã gửi yêu cầu #{t.id}. Admin sẽ phản hồi sớm.',
            kb([('🏠 Menu', 'home')], [(f'📩 Liên hệ @{admin_username}', f'url:{ADMIN_CONTACT_URL}', 'primary')]))
    customer = _ticket_customer(ctx.tg.get('username'), ctx.tg['id'])
    for aid in S.admin_ids():
        ctx.direct('sendMessage', chat_id=aid, parse_mode='HTML',
                   text=f'🆘 Yêu cầu mới #{t.id} từ <b>{esc(ctx.user.username)}</b> ({customer})\n'
                        f'{esc(subject)}\n\n{esc(text[:500])}',
                   reply_markup=kb([('Xem & trả lời', f'adm:tkv:{t.id}')]))


@state('tk_reply')
def st_tk_reply(ctx, text):
    tid = ctx.sess['data']['tid']
    ctx.clear_state()
    t = db.session.get(TelegramTicket, tid)
    if not t or t.user_id != ctx.user.id:
        return
    S.add_ticket_message(t, 'user', text)
    ctx.say('✅ Đã gửi trả lời.', kb([('⬅️', f'sup:v:{t.id}')]))
    customer = _ticket_customer(ctx.tg.get('username'), ctx.tg['id'])
    for aid in S.admin_ids():
        ctx.direct('sendMessage', chat_id=aid, parse_mode='HTML',
                   text=f'💬 #{t.id} khách {customer} trả lời:\n{esc(text[:500])}',
                   reply_markup=kb([('Xem & trả lời', f'adm:tkv:{t.id}')]))


# ====================================================================== ADMIN

def guard(fn):
    def wrapper(ctx, *a):
        if not ctx.is_admin:
            return ctx.toast('Bạn không có quyền.', True)
        return fn(ctx, *a)
    return wrapper


ADM_BACK = [('⬅️ Quản trị', 'adm'), ('🏠 Menu', 'home')]


@cb('adm')
@guard
def cb_adm(ctx, action=None, *a):
    handler = ADM.get(action)
    if handler:
        return handler(ctx, *a)
    ctx.clear_state()
    ctx.show('⚙️ <b>Quản trị</b>', kb(
        [('📊 Thống kê', 'adm:st:today'), ('📦 Đơn hàng', 'adm:ords:0')],
        [('🛍 Sản phẩm', 'adm:prods:0'), ('📁 Danh mục', 'adm:cats')],
        [('👥 Người dùng', 'adm:users'), ('💳 Duyệt nạp', 'adm:tp:0')],
        [('🎟 Mã giảm giá', 'adm:cp'), ('🆘 Ticket', 'adm:tk')],
        [('📣 Thông báo', 'adm:bc'), ('📤 Xuất CSV', 'adm:ex')],
        [('🤖 Đổi token bot', 'adm:tok')],
        [('🏠 Menu', 'home')]))


@cmd('admin')
def cmd_admin(ctx, arg):
    if not ctx.is_admin:
        return ctx.say('Bạn không có quyền.')
    ctx.msg_id = None
    cb_adm(ctx)


def adm_stats(ctx, period='today'):
    s = S.stats(period)
    names = {'today': 'Hôm nay', '7d': '7 ngày', '30d': '30 ngày', 'all': 'Tất cả'}
    top = '\n'.join(f'  {i + 1}. {esc(n[:28])} ×{q} – {money(r)}' for i, (n, q, r) in enumerate(s['top'])) or '  –'
    dead = f' + acc die {money(s["dead_cost"])} ({s["dead_n"]})' if s['dead_cost'] else ''
    t = (f'📊 <b>Thống kê – {names.get(period, period)}</b>\n'
         f'💵 Doanh thu: <b>{money(s["revenue"])}</b>\n'
         f'💸 Chi phí: <b>{money(s["cost"])}</b>  (vốn hàng {money(s["goods_cost"])}{dead})\n'
         f'📈 Lợi nhuận: <b>{money(s["profit"])}</b>\n'
         f'🧾 Đơn: <b>{s["orders"]}</b>  (Telegram: {s["tg_orders"]} • {money(s["tg_revenue"])})\n'
         f'💳 Tiền nạp: {money(s["deposits"])}\n👤 User mới: {s["new_users"]} / tổng {s["users"]}\n'
         f'📦 Tồn kho: {s["stock"]}\n⏳ Nạp chờ: {s["pending_topups"]} • 🆘 Ticket mở: {s["open_tickets"]}\n\n'
         f'🏆 <b>Top sản phẩm</b>\n{top}')
    ctx.show(t, kb([(v if k != period else f'• {v}', f'adm:st:{k}') for k, v in names.items()], ADM_BACK))


@cmd('today', 'homnay', 'doanhthu')
def cmd_today(ctx, arg):
    """Admin: doanh thu / chi phí / lợi nhuận hôm nay (giờ VN), cùng công thức web admin."""
    if not ctx.is_admin:
        return ctx.say('Bạn không có quyền.')
    ctx.msg_id = None
    adm_stats(ctx, 'today')


def adm_cats(ctx):
    cats = Category.catalog_order()
    rows = [[(f'{"👁" if c.catalog_visible else "🚫"} {c.name}', f'adm:ct:{c.id}')] for c in cats]
    rows.append([('➕ Thêm danh mục', 'adm:ca')])
    rows.append(ADM_BACK)
    ctx.show('📁 <b>Danh mục</b> (bấm để ẩn/hiện)', kb(*rows))


def adm_cat_toggle(ctx, cid):
    c = S.toggle_category(ctx.user, int(cid))
    ctx.toast(f'{c.name}: {"hiện" if c.is_visible else "ẩn"}' if c else 'Không thấy')
    adm_cats(ctx)


def adm_cat_add(ctx):
    ctx.set_state('adm_cat')
    ctx.say('Nhập tên danh mục mới:', kb([('❌ Hủy', 'cancel')]))


@state('adm_cat')
def st_adm_cat(ctx, text):
    ctx.clear_state()
    c, err = S.add_category(ctx.user, text) if ctx.is_admin else (None, 'Không có quyền')
    ctx.say(f'✅ Đã tạo danh mục <b>{esc(c.name)}</b>' if c else f'❌ {err}', kb(ADM_BACK))


def adm_prods(ctx, page='0'):
    page = int(page)
    q = Product.query.filter_by(is_deleted=False).order_by(Product.id.desc())
    total = q.count()
    rows = [[(f'#{p.id} {p.name[:26]} • {money(p.price)} • {p.stock}', f'adm:p:{p.id}')]
            for p in q.offset(page * 8).limit(8).all()]
    if total > 8:
        rows.append(pager('adm:prods', page, total, 8))
    rows.append([('➕ Thêm sản phẩm', 'adm:pa'), ('🗑 Thùng rác', 'adm:trash')])
    rows.append(ADM_BACK)
    ctx.show(f'🛍 <b>Sản phẩm</b> ({total})', kb(*rows))


def adm_trash(ctx):
    ps = Product.query.filter_by(is_deleted=True).order_by(Product.deleted_at.desc()).limit(10).all()
    rows = [[(f'♻️ #{p.id} {p.name[:30]}', f'adm:pd:{p.id}:0')] for p in ps]
    ctx.show('🗑 <b>Thùng rác</b> (bấm để khôi phục)' if ps else 'Thùng rác trống.', kb(*rows, ADM_BACK))


def adm_prod(ctx, pid):
    p = db.session.get(Product, int(pid))
    if not p:
        return ctx.toast('Không thấy.', True)
    p.sync_stock()
    db.session.commit()
    cat = p.cat.name if p.cat else '—'
    ctx.show(f'🛍 <b>#{p.id} {esc(p.name)}</b>\nDanh mục: {esc(cat)}\nGiá bán: <b>{money(p.price)}</b> • Vốn: '
             f'{money(p.cost_price)}\nTồn kho: <b>{p.stock}</b>\n{esc((p.description or "")[:300])}',
             kb([('📥 Nhập kho', f'adm:ps:{p.id}')],
                [('✏️ Tên', f'adm:pe:{p.id}:name'), ('💵 Giá', f'adm:pe:{p.id}:price')],
                [('💰 Vốn', f'adm:pe:{p.id}:cost'), ('📝 Mô tả', f'adm:pe:{p.id}:desc')],
                [('🗑 Xóa', f'adm:pd:{p.id}:1')], [('⬅️ Sản phẩm', 'adm:prods:0')]))


def adm_prod_del(ctx, pid, flag):
    p = S.set_product_deleted(ctx.user, int(pid), flag == '1')
    ctx.toast('Đã chuyển vào thùng rác.' if flag == '1' else 'Đã khôi phục.')
    adm_prods(ctx, '0')


def adm_prod_edit(ctx, pid, field):
    ctx.set_state('adm_pedit', pid=int(pid), field=field)
    ctx.say({'name': 'Nhập tên mới:', 'price': 'Nhập giá bán mới (VND):', 'cost': 'Nhập giá vốn mới (VND):',
             'desc': 'Nhập mô tả mới:'}[field], kb([('❌ Hủy', 'cancel')]))


@state('adm_pedit')
def st_pedit(ctx, text):
    d = ctx.sess['data']
    ctx.clear_state()
    if not ctx.is_admin:
        return
    try:
        if d['field'] in ('price', 'cost'):
            text = str(float(text.replace('.', '').replace(',', '')))
        p = S.update_product(ctx.user, d['pid'], d['field'], text)
    except ValueError:
        return ctx.say('❌ Giá trị không hợp lệ.', kb(ADM_BACK))
    ctx.say('✅ Đã cập nhật.' if p else '❌ Không thấy sản phẩm.', kb([('⬅️ Sản phẩm', f'adm:p:{d["pid"]}')]))


def adm_prod_stock(ctx, pid):
    ctx.set_state('adm_stock', pid=int(pid))
    ctx.say('📥 Gửi danh sách tài khoản (mỗi dòng 1 tài khoản) hoặc gửi file .txt:', kb([('❌ Hủy', 'cancel')]))


def _run_import(bot, chat_id, pid, text):
    with bot.app.app_context():
        try:
            added, dead, dup = S.import_accounts(pid, text)
            msg = f'✅ Nhập kho xong: +{added} live'
            if dead:
                msg += f' • loại {dead} die'
            if dup:
                msg += f' • bỏ {dup} UID trùng'
        except Exception:
            log.exception('import lỗi')
            db.session.rollback()
            msg = '❌ Nhập kho thất bại.'
        finally:
            db.session.remove()
    bot.client.call_async('sendMessage', lane_key=chat_id, chat_id=chat_id, text=msg,
                          reply_markup=kb([('⬅️ Sản phẩm', f'adm:p:{pid}')]))


def _text_or_file(ctx, text):
    doc = ctx.message.get('document') if ctx.message else None
    if doc:
        return ctx.bot.client.download_file(doc['file_id']).decode('utf-8', 'ignore')
    return text


@state('adm_stock')
def st_stock(ctx, text):
    if not ctx.is_admin:
        return
    pid = ctx.sess['data']['pid']
    ctx.clear_state()
    ctx.say('⏳ Đang nhập kho, sẽ báo kết quả ngay khi xong...')
    ctx.bot.pool.submit(_run_import, ctx.bot, ctx.chat_id, pid, text)


def adm_prod_add(ctx, cid=None):
    if cid is None:
        cats = Category.query.order_by(Category.name).all()
        rows = [[(c.name, f'adm:pa:{c.id}')] for c in cats]
        return ctx.show('➕ <b>Thêm sản phẩm</b>\nChọn danh mục:', kb(*rows, ADM_BACK))
    ctx.set_state('adm_pa_name', cid=int(cid))
    ctx.say('Nhập tên sản phẩm:', kb([('❌ Hủy', 'cancel')]))


@state('adm_pa_name')
def st_pa_name(ctx, text):
    ctx.set_state('adm_pa_price', **ctx.sess['data'], name=text[:200])
    ctx.say('Nhập giá bán (VND):')


def _num(text):
    import math
    val = float(text.replace('.', '').replace(',', '').strip())
    if not math.isfinite(val):
        raise ValueError('Non-finite number')
    return val


@state('adm_pa_price')
def st_pa_price(ctx, text):
    try:
        price = _num(text)
    except ValueError:
        return ctx.say('Giá không hợp lệ, nhập lại:')
    ctx.set_state('adm_pa_cost', **ctx.sess['data'], price=price)
    ctx.say('Nhập giá vốn (VND, nhập 0 nếu không có):')


@state('adm_pa_cost')
def st_pa_cost(ctx, text):
    try:
        cost = _num(text)
    except ValueError:
        return ctx.say('Giá không hợp lệ, nhập lại:')
    ctx.set_state('adm_pa_acc', **ctx.sess['data'], cost=cost)
    ctx.say('Gửi danh sách tài khoản (mỗi dòng 1 tài khoản) hoặc file .txt. Gõ <code>-</code> để tạo trước, nhập kho sau:')


@state('adm_pa_acc')
def st_pa_acc(ctx, text):
    if not ctx.is_admin:
        return
    d = ctx.sess['data']
    ctx.clear_state()
    text = _text_or_file(ctx, text)
    is_skip = text.strip() in ('-', '')
    p, added, dead, dup = S.add_product(ctx.user, d['cid'], d['name'], d['price'], d['cost'],
                                        '' if is_skip else text.strip())
    if is_skip:
        ctx.say(f'✅ Đã tạo <b>{esc(p.name)}</b> (#{p.id}) – hiển thị ngay trên web & bot.',
                kb([('⬅️ Sản phẩm', f'adm:p:{p.id}')]))
    else:
        msg = f'✅ Đã tạo <b>{esc(p.name)}</b> (#{p.id}) – nhập kho xong: +{added} live'
        if dead:
            msg += f' • loại {dead} die'
        if dup:
            msg += f' • bỏ {dup} UID trùng'
        ctx.say(msg, kb([('⬅️ Sản phẩm', f'adm:p:{p.id}')]))


def adm_orders(ctx, page='0'):
    page = int(page)
    q = Order.query.order_by(Order.id.desc())
    total = q.count()
    rows = [[(f'{o.order_code} • {money(o.total_amount)} • {o.user.username if o.user else "?"}', f'adm:ov:{o.id}')]
            for o in q.offset(page * 8).limit(8).all()]
    if total > 8:
        rows.append(pager('adm:ords', page, total, 8))
    rows.append(ADM_BACK)
    ctx.show('📦 <b>Đơn hàng mới nhất</b>', kb(*rows))


def adm_order_view(ctx, oid):
    o = db.session.get(Order, int(oid))
    if not o:
        return ctx.toast('Không thấy đơn.', True)
    items = ', '.join(f'{esc(i.product_name)} ×{i.quantity}' for i in o.items)
    rows = [] if o.status == 'cancelled' else [[('💸 Hoàn tiền về ví', f'adm:orf:{o.id}')]]
    ctx.show(f'📦 <b>{o.order_code}</b>\nKhách: {esc(o.user.username)}\n{items}\nTổng: <b>{money(o.total_amount)}</b>\n'
             f'Trạng thái: {esc(o.status)}\nNgày: {format_vn_datetime(o.created_at, False)}',
             kb(*rows, [('⬅️ Đơn hàng', 'adm:ords:0')]))


def adm_order_refund(ctx, oid, confirm=None):
    if confirm != '1':
        return ctx.show('⚠️ Hoàn tiền toàn bộ đơn về ví khách và hủy đơn?',
                        kb([('✅ Xác nhận hoàn', f'adm:orf:{oid}:1')], [('❌ Hủy', f'adm:ov:{oid}')]))
    ok, msg = S.refund_order(ctx.user, int(oid))
    ctx.toast(f'Đã hoàn {msg}' if ok else msg, True)
    adm_order_view(ctx, oid)


def adm_users(ctx):
    ctx.set_state('adm_usearch')
    ctx.say('🔎 Nhập username / email / ID / Telegram ID:', kb([('❌ Hủy', 'cancel')]))


@state('adm_usearch')
def st_usearch(ctx, text):
    ctx.clear_state()
    if not ctx.is_admin:
        return
    us = S.find_users(text)
    if not us:
        return ctx.say('Không tìm thấy.', kb(ADM_BACK))
    rows = [[(f'#{u.id} {u.username} • {balance_text(u)}', f'adm:u:{u.id}')] for u in us]
    ctx.say('Kết quả:', kb(*rows, ADM_BACK))


def adm_user(ctx, uid):
    u = db.session.get(User, int(uid))
    if not u:
        return ctx.toast('Không thấy.', True)
    n = Order.query.filter_by(user_id=u.id).count()
    ctx.show(f'👤 <b>#{u.id} {esc(u.username)}</b>\n{esc(u.email)}\nVai trò: {u.role} • '
             f'{"hoạt động" if u.is_active else "BỊ KHÓA"}\nSố dư: <b>{balance_text(u)}</b> • Đơn: {n}',
             kb([('➕ Cộng/trừ số dư', f'adm:ub:{u.id}')],
                [('🔓 Mở khóa' if not u.is_active else '🔒 Khóa', f'adm:ul:{u.id}')], ADM_BACK))


def adm_user_lock(ctx, uid):
    u = db.session.get(User, int(uid))
    if u and u.id != ctx.user.id:
        u.is_active = not u.is_active
        db.session.commit()
        S.admin_audit(ctx.user, 'user.toggle_status', 'Khóa/mở user', 'user', u.id, u.username,
                      is_active=u.is_active)
    adm_user(ctx, uid)


def adm_user_balance(ctx, uid):
    ctx.set_state('adm_bal', uid=int(uid))
    ctx.say('Nhập số tiền cộng (vd <code>50000</code>) hoặc trừ (vd <code>-20000</code>):',
            kb([('❌ Hủy', 'cancel')]))


@state('adm_bal')
def st_bal(ctx, text):
    uid = ctx.sess['data']['uid']
    ctx.clear_state()
    if not ctx.is_admin:
        return
    try:
        delta = _num(text)
    except (ValueError, OverflowError):
        return ctx.say('❌ Số tiền không hợp lệ.', kb(ADM_BACK))
    bal = S.adjust_balance(ctx.user, uid, delta)
    if bal is None:
        return ctx.say('❌ Không thể điều chỉnh số dư (số tiền vượt giới hạn hoặc không thấy user).', kb(ADM_BACK))
    ctx.say(f'✅ Số dư mới: <b>{money(bal)}</b>', kb([('👤 Người dùng', f'adm:u:{uid}')]))
    link = S.TelegramLink.query.filter_by(user_id=uid).first()
    if link and link.chat_id:
        ctx.direct('sendMessage', chat_id=link.chat_id, parse_mode='HTML',
                   text=f'💰 Số dư của bạn được điều chỉnh {"+" if delta >= 0 else ""}{money(delta)}. '
                        f'Hiện tại: <b>{money(bal)}</b>')


def adm_topups(ctx, page='0'):
    page = int(page)
    q = WalletTransaction.query.filter(WalletTransaction.status == 'pending').order_by(WalletTransaction.id.desc())
    total = q.count()
    rows = [[(f'{t.transaction_code} • {money(t.amount)} • {t.user.username}', f'adm:tpv:{t.id}')]
            for t in q.offset(page * 8).limit(8).all()]
    if total > 8:
        rows.append(pager('adm:tp', page, total, 8))
    ctx.show(f'💳 <b>Nạp chờ xử lý</b> ({total})', kb(*rows, ADM_BACK))


def adm_topup_view(ctx, tid):
    t = db.session.get(WalletTransaction, int(tid))
    if not t:
        return ctx.toast('Không thấy.', True)
    ctx.show(f'💳 <b>{t.transaction_code}</b>\nKhách: {esc(t.user.username)}\nSố tiền: <b>{money(t.amount)}</b>\n'
             f'Nội dung CK: <code>{t.description}</code>\nTrạng thái: {t.status}',
             kb([('✅ Duyệt cộng tiền', f'adm:tpa:{t.id}'), ('🚫 Hủy', f'adm:tpr:{t.id}')],
                [('⬅️', 'adm:tp:0')]))


def adm_topup_approve(ctx, tid):
    done, err = S.approve_topup(ctx.user, int(tid))
    if not done:
        ctx.toast(err, True)
    else:
        ctx.toast(f'Đã cộng {money(done["total_credited"])}', True)
    S_notify = ctx.bot.notifier_wake
    S_notify()
    adm_topups(ctx)


def adm_topup_reject(ctx, tid):
    from routes.wallet import set_uncredited_transaction_status
    t = db.session.get(WalletTransaction, int(tid))
    if t and t.status in ('pending', 'expired'):
        if set_uncredited_transaction_status(t, 'cancelled'):
            db.session.commit()
            S.admin_audit(ctx.user, 'wallet.deposit_reject', 'Hủy nạp tiền', 'wallet', t.id, t.transaction_code)
            ctx.toast('Đã hủy lệnh nạp.', True)
        else:
            db.session.rollback()
            ctx.toast('Giao dịch đã được xử lý trước đó.', True)
    adm_topups(ctx)


def adm_coupons(ctx):
    cs = DiscountCode.query.filter(DiscountCode.deleted_at.is_(None)).order_by(DiscountCode.id.desc()).limit(10).all()
    rows = [[(f'{"✅" if c.is_active else "🚫"} {c.code} • {int(c.discount_value)}{"%" if c.discount_type == "percentage" else "đ"}'
              f' • dùng {c.used_count or 0}', f'adm:cpt:{c.id}')] for c in cs]
    rows.append([('➕ Tạo mã', 'adm:cpn')])
    ctx.show('🎟 <b>Mã giảm giá</b> (bấm để bật/tắt)', kb(*rows, ADM_BACK))


def adm_coupon_toggle(ctx, cid):
    S.toggle_coupon(ctx.user, int(cid))
    adm_coupons(ctx)


def adm_coupon_new(ctx):
    ctx.set_state('adm_cpn')
    ctx.say('Nhập: <code>MÃ loại giá_trị [số_lượt]</code>\nVí dụ: <code>SALE10 percent 10 100</code> hoặc '
            '<code>GIAM20K fixed 20000</code>', kb([('❌ Hủy', 'cancel')]))


@state('adm_cpn')
def st_cpn(ctx, text):
    ctx.clear_state()
    if not ctx.is_admin:
        return
    p = text.split()
    try:
        kind = 'percentage' if p[1].lower().startswith('p') else 'fixed'
        c, err = S.create_coupon(ctx.user, p[0], kind, p[2], int(p[3]) if len(p) > 3 else None)
    except (IndexError, ValueError):
        return ctx.say('❌ Sai cú pháp.', kb(ADM_BACK))
    ctx.say(f'✅ Đã tạo mã <code>{esc(c.code)}</code>' if c else f'❌ {err}', kb([('🎟 Mã giảm giá', 'adm:cp')]))


def adm_tickets(ctx):
    ts = TelegramTicket.query.filter(TelegramTicket.status != 'closed').order_by(TelegramTicket.id.desc()).limit(10).all()
    rows = [[(f'#{t.id} {t.subject[:28]} • {t.status}', f'adm:tkv:{t.id}')] for t in ts]
    ctx.show('🆘 <b>Ticket đang mở</b>' if ts else 'Không có ticket mở.', kb(*rows, ADM_BACK))


def adm_ticket_view(ctx, tid):
    t = db.session.get(TelegramTicket, int(tid))
    if not t:
        return ctx.toast('Không thấy.', True)
    link = S.TelegramLink.query.filter_by(telegram_id=t.chat_id).first()
    customer = _ticket_customer(link.tg_username if link else None, t.chat_id)
    body = '\n'.join(f'{"🧑" if m.sender == "user" else "🛠"} {esc(m.text)}' for m in t.messages[-8:])
    ctx.show(f'<b>#{t.id} {esc(t.subject)}</b> ({t.status})\n🧑 {customer}\n\n{body}',
             kb([('💬 Trả lời', f'adm:tkr:{t.id}'), ('✔️ Đóng', f'adm:tkc:{t.id}')], [('⬅️', 'adm:tk')]))


def adm_ticket_reply(ctx, tid):
    ctx.set_state('adm_tkreply', tid=int(tid))
    ctx.say('Nhập nội dung trả lời:', kb([('❌ Hủy', 'cancel')]))


@state('adm_tkreply')
def st_tkreply(ctx, text):
    tid = ctx.sess['data']['tid']
    ctx.clear_state()
    t = db.session.get(TelegramTicket, tid)
    if not t or not ctx.is_admin:
        return
    S.add_ticket_message(t, 'admin', text)
    ctx.say('✅ Đã gửi.', kb([('⬅️', 'adm:tk')]))
    ctx.direct('sendMessage', chat_id=t.chat_id, parse_mode='HTML',
               text=f'🛠 Phản hồi yêu cầu #{t.id}:\n{esc(text)}',
               reply_markup=kb([('💬 Trả lời', f'sup:r:{t.id}'), ('✔️ Đóng', f'sup:c:{t.id}')]))


def adm_ticket_close(ctx, tid):
    t = db.session.get(TelegramTicket, int(tid))
    if t:
        t.status = 'closed'
        db.session.commit()
    adm_tickets(ctx)


def adm_broadcast(ctx):
    ctx.set_state('adm_bc')
    ctx.say('📣 Nhập nội dung thông báo gửi cho TẤT CẢ khách (HTML đơn giản được hỗ trợ):', kb([('❌ Hủy', 'cancel')]))


@state('adm_bc')
def st_bc(ctx, text):
    draft = secrets.token_hex(4)
    ctx.set_state('adm_bc_pick', text=text, draft=draft)
    adm_bc_products(ctx, draft)


def adm_bc_products(ctx, draft, page='0'):
    if ctx.sess['state'] != 'adm_bc_pick' or ctx.sess['data'].get('draft') != draft:
        return ctx.toast('Bản nháp đã hết hạn.', True)
    products = list(S.catalog()['prods'].values())
    start = int(page) * PER_CAT
    rows = [[(p['name'][:60], f'adm:bcsel:{draft}:{p["id"]}')] for p in products[start:start + PER_CAT]]
    if len(products) > PER_CAT:
        rows.append(pager(f'adm:bcpage:{draft}', int(page), len(products), PER_CAT))
    rows.extend([[('Gửi không kèm sản phẩm', f'adm:bcsel:{draft}:0')], [('❌ Hủy', 'cancel')]])
    ctx.show('Chọn sản phẩm cho nút 🛒 Mua ngay:', kb(*rows))


def adm_bc_select(ctx, draft, pid):
    if ctx.sess['state'] != 'adm_bc_pick' or ctx.sess['data'].get('draft') != draft:
        return ctx.toast('Bản nháp đã hết hạn.', True)
    pid = int(pid)
    product = S.catalog()['prods'].get(pid)
    if pid and not product:
        return ctx.toast('Sản phẩm không còn bán trên bot.', True)
    text = ctx.sess['data']['text']
    ctx.set_state('adm_bc_ok', text=text, draft=draft, pid=pid)
    ctx.say(text, broadcast_keyboard(pid))
    n = len(S.broadcast_targets())
    label = f'\nSản phẩm: <b>{esc(product["name"])}</b>' if product else ''
    ctx.say(f'Gửi thông báo trên tới <b>{n}</b> người?{label}',
            kb([('✅ Gửi tất cả', f'adm:bcok:{draft}'), ('🧪 Gửi thử (Admin)', f'adm:bctest:{draft}')],
               [('❌ Hủy', 'cancel')]))


def broadcast_keyboard(pid):
    if pid:
        return kb([('🛒 Mua ngay', f'prod:{pid}')])


def _broadcast(bot, text, admin_chat, pid=0, admin_only=False):
    with bot.app.app_context():
        targets = S.admin_notify_targets() if admin_only else S.broadcast_targets()
        db.session.remove()
    ok = 0
    extra = {'reply_markup': broadcast_keyboard(pid)} if pid else {}
    for cid in targets:
        try:
            bot.client.call('sendMessage', chat_id=cid, text=text, parse_mode='HTML', **extra)
            ok += 1
        except TelegramError:
            pass
        time.sleep(0.05)  # ~20 tin/giây, dưới giới hạn Telegram
    tag = 'admin (test)' if admin_only else 'người'
    bot.client.call_async('sendMessage', lane_key=admin_chat, chat_id=admin_chat,
                          text=f'📣 Đã gửi {ok}/{len(targets)} {tag}.')


def adm_broadcast_test(ctx, draft=None):
    data = ctx.sess['data']
    if not draft or ctx.sess['state'] != 'adm_bc_ok' or data.get('draft') != draft:
        return ctx.toast('Bản nháp đã hết hạn.', True)
    pid = data['pid']
    if pid and pid not in S.catalog()['prods']:
        ctx.set_state('adm_bc_pick', text=data['text'], draft=draft)
        return adm_bc_products(ctx, draft)
    ctx.toast('Đang gửi thử cho admin...')
    ctx.bot.pool.submit(_broadcast, ctx.bot, data['text'], ctx.chat_id, pid, True)


def adm_broadcast_ok(ctx, draft=None):
    data = ctx.sess['data']
    if not draft or ctx.sess['state'] != 'adm_bc_ok' or data.get('draft') != draft:
        return ctx.toast('Bản nháp đã hết hạn.', True)
    pid = data['pid']
    if pid and pid not in S.catalog()['prods']:
        ctx.set_state('adm_bc_pick', text=data['text'], draft=draft)
        return adm_bc_products(ctx, draft)
    ctx.clear_state()
    ctx.toast('Đang gửi...')
    ctx.bot.pool.submit(_broadcast, ctx.bot, data['text'], ctx.chat_id, pid)


def _swap_token(ctx, token):
    from . import apply_token, mask_token
    ok, msg = apply_token(ctx.bot.app, token)
    if ok:
        return ctx.say(f'✅ Đã chuyển sang bot <b>@{esc(msg)}</b> ({mask_token(token)}).\n'
                       'Mở bot mới và gõ /start để tiếp tục. Bot cũ ngừng hoạt động.')
    ctx.say(f'❌ {esc(msg)}', kb(ADM_BACK))


def adm_token(ctx):
    ctx.set_state('adm_token')
    ctx.say('🤖 Gửi token bot mới (từ @BotFather). Tin nhắn chứa token sẽ được xóa ngay.\n'
            'Dữ liệu shop giữ nguyên, chỉ đổi bot.', kb([('❌ Hủy', 'cancel')]))


@state('adm_token')
def st_token(ctx, text):
    ctx.clear_state()
    if not ctx.is_admin:
        return
    ctx.direct('deleteMessage', chat_id=ctx.chat_id, message_id=ctx.message.get('message_id'))
    _swap_token(ctx, text.strip())


@cmd('settoken')
def cmd_settoken(ctx, arg):
    if not ctx.is_admin:
        return ctx.say('Bạn không có quyền.')
    ctx.direct('deleteMessage', chat_id=ctx.chat_id, message_id=ctx.message.get('message_id'))
    if not arg:
        return ctx.say('Cú pháp: <code>/settoken 123456:ABC...</code>')
    _swap_token(ctx, arg.strip())


def adm_export(ctx, kind=None):
    if kind is None:
        return ctx.show('📤 <b>Xuất CSV</b>', kb([('Đơn hàng', 'adm:ex:orders'), ('Kho/Sản phẩm', 'adm:ex:stock')],
                                                ADM_BACK))
    ctx.toast('Đang gửi file...')
    ctx.document(f'{kind}.csv', S.export_csv(kind), f'Xuất {kind}')


ADM = {
    'st': adm_stats, 'cats': adm_cats, 'ct': adm_cat_toggle, 'ca': adm_cat_add,
    'prods': adm_prods, 'trash': adm_trash, 'p': adm_prod, 'pd': adm_prod_del, 'pe': adm_prod_edit,
    'ps': adm_prod_stock, 'pa': adm_prod_add, 'ords': adm_orders, 'ov': adm_order_view, 'orf': adm_order_refund,
    'users': adm_users, 'u': adm_user, 'ul': adm_user_lock, 'ub': adm_user_balance,
    'tp': adm_topups, 'tpv': adm_topup_view, 'tpa': adm_topup_approve, 'tpr': adm_topup_reject,
    'cp': adm_coupons, 'cpt': adm_coupon_toggle, 'cpn': adm_coupon_new,
    'tk': adm_tickets, 'tkv': adm_ticket_view, 'tkr': adm_ticket_reply, 'tkc': adm_ticket_close,
    'bc': adm_broadcast, 'bcpage': adm_bc_products, 'bcsel': adm_bc_select,
    'bctest': adm_broadcast_test, 'bcok': adm_broadcast_ok, 'ex': adm_export, 'tok': adm_token,
}


# tin nhắn có file (nhập kho bằng .txt) -> đi qua state tương ứng với text rỗng
_orig_route = Bot._route


def _route_with_files(self, ctx, update):
    m = ctx.message
    if m and m.get('document') and ctx.sess.get('state') in ('adm_stock', 'adm_pa_acc'):
        ctx.user = S.get_user(ctx.tg, ctx.chat_id)
        if not ctx.is_admin:
            return
        try:
            text = _text_or_file(ctx, '')
        except Exception:
            return ctx.say('❌ Không đọc được file.')
        return TEXT[ctx.sess['state']](ctx, text)
    return _orig_route(self, ctx, update)


Bot._route = _route_with_files
