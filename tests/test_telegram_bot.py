"""Tests bot Telegram tích hợp: đồng bộ 2 chiều với web, mua hàng, nạp tiền, admin, độ trễ."""
import gc
import json
import os
import statistics
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

SENT = []  # (method, params) mọi lệnh gọi ra Telegram
PHOTO_ERROR = ['']  # đặt mô tả lỗi để giả lập sendPhoto thất bại


def _patch_client():
    from telegram_bot import client as C
    orig = {
        'send_photo': C.TelegramClient.send_photo,
        'call': C.TelegramClient.call,
        'call_async': C.TelegramClient.call_async,
        'submit': C.TelegramClient.submit,
        'send_document': C.TelegramClient.send_document,
    }

    def call(self, method, timeout=15, **params):
        SENT.append((method, params))
        return {'username': 'test_bot'} if method == 'getMe' else {}

    def call_async(self, method, lane_key=0, **params):
        SENT.append((method, params))

    def submit(self, lane_key, fn):
        fn()

    def send_document(self, chat_id, filename, content, caption=None):
        SENT.append(('__document__', dict(chat_id=chat_id, filename=filename, content=content)))
        return True

    def send_photo(self, chat_id, filename, content, caption=None, reply_markup=None):
        SENT.append(('sendPhoto', dict(chat_id=chat_id, filename=filename, content=content, caption=caption,
                                       reply_markup=reply_markup)))
        return (PHOTO_ERROR[0], None) if PHOTO_ERROR[0] else ('', 4242)

    C.TelegramClient.send_photo = send_photo
    C.TelegramClient.call = call
    C.TelegramClient.call_async = call_async
    C.TelegramClient.submit = submit
    C.TelegramClient.send_document = send_document
    return orig


class TelegramBotTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._saved_env = os.environ.copy()
        db_fd, cls._db_path = tempfile.mkstemp(suffix='.db')
        os.close(db_fd)
        os.environ['DATABASE_URL'] = f'sqlite:///{cls._db_path}'
        os.environ.setdefault('SECRET_KEY', 'test-secret')
        os.environ['TELEGRAM_BOT_TOKEN'] = '123456:TEST-TOKEN'
        os.environ['TELEGRAM_MODE'] = 'webhook'
        os.environ['TELEGRAM_ALLOW_IN_TESTS'] = '1'
        os.environ['TELEGRAM_WEBHOOK_BASE'] = 'https://example.test'
        os.environ['TELEGRAM_ADMIN_IDS'] = '9001'
        os.environ['RUN_BACKGROUND_JOBS'] = '1'

        import telegram_bot
        cls._saved_tg_state = (
            telegram_bot._state.get('bot'),
            telegram_bot._state.get('app'),
            telegram_bot._state.get('registered'),
        )
        telegram_bot.reset_login_nonces()
        cls._orig_client_methods = _patch_client()

        import importlib.util
        spec = importlib.util.spec_from_file_location('shop_tg_test', os.path.join(ROOT, 'app.py'))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        from models import db
        cls.app = module.create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        with cls.app.app_context():
            db.create_all()
        cls.bot = telegram_bot.get_bot()
        cls.secret = telegram_bot._secret(os.environ['TELEGRAM_BOT_TOKEN'])
        cls.client = cls.app.test_client()
        cls.n = 0
        # Không gọi mạng khi nhập kho
        import api
        cls._orig_check_uids_live = api.check_uids_live
        api.check_uids_live = lambda uids: {str(u).strip(): 'live' for u in uids}

    @classmethod
    def tearDownClass(cls):
        try:
            if getattr(cls, 'bot', None) is not None:
                cls.bot.stop()
        except Exception:
            pass
        try:
            import telegram_bot
            telegram_bot._state['bot'] = cls._saved_tg_state[0]
            telegram_bot._state['app'] = cls._saved_tg_state[1]
            telegram_bot._state['registered'] = cls._saved_tg_state[2]
            telegram_bot.reset_login_nonces()
        except Exception:
            pass
        try:
            from telegram_bot import client as C
            for name, fn in cls._orig_client_methods.items():
                setattr(C.TelegramClient, name, fn)
        except Exception:
            pass
        try:
            import api
            api.check_uids_live = cls._orig_check_uids_live
        except Exception:
            pass
        try:
            from telegram_bot import services as S
            S._link_cache.clear()
            S._login_attempts.clear()
        except Exception:
            pass
        try:
            from utils.rate_limit import limiter
            limiter.reset()
        except Exception:
            pass
        try:
            from models import db
            with cls.app.app_context():
                db.session.remove()
                db.engine.dispose()
        except Exception:
            pass
        os.environ.clear()
        os.environ.update(cls._saved_env)
        gc.collect()
        try:
            if os.path.exists(cls._db_path):
                os.remove(cls._db_path)
        except OSError:
            pass

    def setUp(self):
        from utils.rate_limit import limiter
        limiter.reset()
        SENT.clear()
        import telegram_bot
        if telegram_bot.get_bot() is not None:
            self.bot = telegram_bot.get_bot()
            self.secret = telegram_bot._secret(self.bot.token)

    # ------------------------------------------------------------ helpers
    def _from(self, uid):
        return {'id': uid, 'is_bot': False, 'first_name': f'U{uid}', 'username': f'u{uid}'}

    def post(self, update, uid=None):
        type(self).n += 1
        update['update_id'] = self.n
        import telegram_bot
        self.secret = telegram_bot._secret(telegram_bot.get_bot().token)
        r = self.client.post(f'/telegram/webhook/{self.secret}', json=update,
                             headers={'X-Telegram-Bot-Api-Secret-Token': self.secret})
        self.assertEqual(r.status_code, 200)
        return r.get_json(silent=True)

    def say(self, text, uid=1001):
        return self.post({'message': {'message_id': 1, 'from': self._from(uid), 'chat': {'id': uid, 'type': 'private'},
                                      'text': text}})

    def tap(self, data, uid=1001):
        return self.post({'callback_query': {'id': 'cb', 'from': self._from(uid), 'data': data, 'message': {
            'message_id': 7, 'chat': {'id': uid, 'type': 'private'}}}})

    def out_text(self, body):
        """Gom toàn bộ text bot trả (inline + gửi nền)."""
        parts = []
        if body:
            parts.append(body.get('text') or body.get('caption') or '')
        for m, p in SENT:
            parts.append(p.get('text') or p.get('caption') or '')
        return '\n'.join(parts)

    def mk_product(self, cat_name, name, price, accounts):
        from models import db, Category, Product, AccountItem
        with self.app.app_context():
            cat = Category.query.filter_by(name=cat_name).first() or Category(name=cat_name)
            db.session.add(cat)
            db.session.flush()
            p = Product(name=name, price=price, cost_price=price / 2, stock=0, category_id=cat.id, category=cat.name)
            db.session.add(p)
            db.session.flush()
            for a in accounts:
                db.session.add(AccountItem(product_id=p.id, account_data=a, cost_price=p.cost_price))
            db.session.flush()
            p.sync_stock()
            db.session.commit()
            return p.id, cat.id

    def balance_of(self, tg_id):
        from models import db, User
        from telegram_bot.models import TelegramLink
        with self.app.app_context():
            link = TelegramLink.query.filter_by(telegram_id=tg_id).first()
            return db.session.get(User, link.user_id).balance

    def set_balance(self, tg_id, value):
        from models import db
        from telegram_bot.models import TelegramLink
        with self.app.app_context():
            link = TelegramLink.query.filter_by(telegram_id=tg_id).first()
            db.session.execute(db.text('UPDATE users SET balance = :b WHERE id = :u'),
                               {'b': value, 'u': link.user_id})
            db.session.commit()

    # -------------------------------------------------------------- tests
    def test_01_webhook_security(self):
        r = self.client.post('/telegram/webhook/wrong', json={})
        self.assertEqual(r.status_code, 404)
        r = self.client.post(f'/telegram/webhook/{self.secret}', json={})
        self.assertEqual(r.status_code, 403)

    def test_01b_webhook_not_blocked_by_csrf(self):
        """Production bật CSRF: webhook (blueprint exempt) phải vẫn trả 200, không 400."""
        self.app.config['WTF_CSRF_ENABLED'] = True
        try:
            body = self.say('/start', uid=2099)
            self.assertEqual(body['method'], 'sendMessage')
        finally:
            self.app.config['WTF_CSRF_ENABLED'] = False

    def test_02_start_creates_web_user_and_replies_inline(self):
        body = self.say('/start', uid=2001)
        self.assertEqual(body['method'], 'sendMessage')
        self.assertIn('Số dư', body['text'])
        from models import User
        with self.app.app_context():
            self.assertIsNotNone(User.query.filter_by(email='tg2001@telegram.local').first())

    def test_03_web_product_visible_in_bot_immediately_and_back(self):
        self.say('/start', uid=2002)
        body = self.tap('nav:catalog', uid=2002)
        before = json.dumps(body, ensure_ascii=False)
        pid, cid = self.mk_product('Cat Web', 'Acc Web Moi', 10000, ['a|1', 'b|2', 'c|3'])
        body = self.tap('nav:catalog', uid=2002)
        self.assertIn('Cat Web', json.dumps(body, ensure_ascii=False))
        self.assertNotIn('Cat Web', before)
        body = self.tap(f'cat:{cid}:0', uid=2002)
        self.assertIn('Acc Web Moi', json.dumps(body, ensure_ascii=False))
        self.assertIn('còn 3', json.dumps(body, ensure_ascii=False))
        self.set_balance(2002, 80)
        body = self.tap(f'prod:{pid}', uid=2002)
        self.assertIn('📦 Còn: <b>3</b>\n💰 Số dư của bạn: <b>80đ</b>', body['text'])

    def test_04_purchase_flow_and_two_way_sync(self):
        pid, _ = self.mk_product('Cat Buy', 'Acc Buy', 20000, ['u1|p1', 'u2|p2', 'u3|p3'])
        self.say('/start', uid=3001)
        body = self.tap(f'buy:{pid}:2', uid=3001)
        self.assertIn('Xác nhận đơn', body['text'])
        # thiếu tiền
        body = self.tap(f'pay:{pid}:2', uid=3001)
        self.assertIn('Số dư không đủ', self.out_text(body))
        self.set_balance(3001, 100000)
        SENT.clear()
        body = self.tap(f'pay:{pid}:2', uid=3001)
        text = self.out_text(body)
        self.assertIn('Mua thành công', text)
        self.assertIn('u1|p1', text)
        self.assertIn('u2|p2', text)
        self.assertEqual(self.balance_of(3001), 60000)
        from models import db, Product, Order
        from telegram_bot.models import TelegramOrder
        with self.app.app_context():
            self.assertEqual(db.session.get(Product, pid).stock, 1)
            self.assertEqual(TelegramOrder.query.count() >= 1, True)
            o = Order.query.order_by(Order.id.desc()).first()
            self.assertEqual(o.total_amount, 40000)
        # cache phải phản ánh kho mới
        body = self.tap('cat:%d:0' % db_cat(self, pid), uid=3001)
        self.assertIn('còn 1', json.dumps(body, ensure_ascii=False))
        # không bán quá kho
        self.set_balance(3001, 500000)
        body = self.tap(f'buy:{pid}:5', uid=3001)
        self.assertIn('Chỉ còn 1', body['text'])
        # đơn hiện trong lịch sử
        body = self.tap('ord:0', uid=3001)
        self.assertIn('ORD-', json.dumps(body))

    def test_05_coupon_applied(self):
        from models import db, DiscountCode
        pid, _ = self.mk_product('Cat Cp', 'Acc Cp', 10000, ['x|1', 'y|2'])
        with self.app.app_context():
            db.session.add(DiscountCode(code='SALE50', discount_type='percentage', discount_value=50, per_user_limit=0,
                                        is_active=True, scope_type='all'))
            db.session.commit()
        self.say('/start', uid=3002)
        self.set_balance(3002, 50000)
        self.tap(f'buy:{pid}:1', uid=3002)
        self.tap(f'cpn:{pid}:1', uid=3002)
        body = self.say('sale50', uid=3002)
        self.assertIn('5.000đ', body['text'])
        self.tap(f'pay:{pid}:1', uid=3002)
        self.assertEqual(self.balance_of(3002), 45000)
        with self.app.app_context():
            DiscountCode.query.filter_by(code='SALE50').update({'is_active': False})
            db.session.commit()
            from telegram_bot import cache
            cache.clear()

    def test_06_topup_and_notification(self):
        self.say('/start', uid=3003)
        SENT.clear()
        self.tap('tpa:50000', uid=3003)
        photo = next(p for m, p in SENT if m == 'sendPhoto')
        self.assertTrue(photo['content'].startswith(b'\x89PNG'))  # ảnh PNG thật, không phải URL SVG của vietqr
        self.assertIn('NDA', photo['caption'])
        self.assertIn('tpchk:', str(photo['reply_markup']))
        # sendPhoto lỗi -> khách vẫn nhận bản chữ có STK + nội dung
        PHOTO_ERROR[0] = 'Bad Request: test'
        SENT.clear()
        try:
            self.tap('tpa:20000', uid=3003)
        finally:
            PHOTO_ERROR[0] = ''
        self.assertIn('STK', self.out_text(None))
        for screen in ('wal', 'topup'):  # đã bỏ nạp bằng Stars
            self.assertNotIn('Stars', str(self.tap(screen, uid=3003)))
        from models import db, WalletTransaction
        from routes.wallet import complete_wallet_transaction
        from telegram_bot.models import TelegramTopup
        with self.app.app_context():
            tx = WalletTransaction.query.filter_by(amount=50000, status='pending').order_by(
                WalletTransaction.id.desc()).first()
            self.assertIsNotNone(tx)
            self.assertIsNotNone(TelegramTopup.query.filter_by(wallet_tx_id=tx.id).first())
            self.bot._pending_topups = False
            complete_wallet_transaction(tx, source='auto', transaction_ref='REF-TEST-1')
            db.session.commit()
            self.assertTrue(self.bot._pending_topups)  # đối soát (SQL thô) đánh thức notifier của bot
            row = TelegramTopup.query.filter_by(wallet_tx_id=tx.id).first()
            self.assertEqual(row.qr_message_id, 4242)  # đã lưu id tin QR
            SENT.clear()
            self.bot._notify_topup(row)
            db.session.commit()
        self.assertIn('Nạp tiền thành công', self.out_text(None))
        self.assertIn(('deleteMessage', {'chat_id': 3003, 'message_id': 4242}), SENT)  # nạp xong -> xóa QR
        self.assertGreaterEqual(self.balance_of(3003), 50000)

    def test_07_link_existing_web_account(self):
        from models import db, User
        with self.app.app_context():
            u = User(username='webuser', email='webuser@example.com', balance=77000, role='user')
            u.set_password('Pass12345')
            db.session.add(u)
            db.session.commit()
        self.say('/start', uid=3004)
        self.say('/login webuser wrong', uid=3004)
        self.assertIn('Sai tên', self.out_text(None))
        SENT.clear()
        self.say('/login webuser Pass12345', uid=3004)
        self.assertIn('Đã liên kết', self.out_text(None))
        self.assertEqual(self.balance_of(3004), 77000)

    def test_08_admin_stats_and_non_admin_denied(self):
        self.say('/start', uid=3005)
        body = self.tap('adm:st:today', uid=3005)
        self.assertEqual(SENT[-1][0], 'answerCallbackQuery') if SENT else None
        self.say('/start', uid=9001)
        body = self.tap('adm:st:all', uid=9001)
        self.assertIn('Thống kê', body['text'])
        self.assertIn('Doanh thu', body['text'])

    def test_09_admin_add_product_in_bot_visible_on_web(self):
        from models import db, Product, Category
        with self.app.app_context():
            c = Category(name='Cat Admin')
            db.session.add(c)
            db.session.commit()
            cid = c.id
        self.say('/start', uid=9001)
        self.tap(f'adm:pa:{cid}', uid=9001)
        self.say('Prod Bot', uid=9001)
        self.say('15000', uid=9001)
        self.say('5000', uid=9001)
        self.say('acc1|x\nacc2|y', uid=9001)
        with self.app.app_context():
            p = Product.query.filter_by(name='Prod Bot').first()
            self.assertIsNotNone(p)
            self.assertEqual(p.price, 15000)
            for _ in range(50):  # nhập kho chạy nền
                db.session.expire_all()
                if p.available_stock == 2:
                    break
                time.sleep(0.1)
            self.assertEqual(p.available_stock, 2)
        # khách thấy ngay
        body = self.tap(f'cat:{cid}:0', uid=2002)
        self.assertIn('Prod Bot', json.dumps(body, ensure_ascii=False))

    def test_10_admin_refund_balance_ticket_broadcast(self):
        pid, _ = self.mk_product('Cat Rf', 'Acc Rf', 10000, ['r1|1'])
        self.say('/start', uid=3006)
        self.set_balance(3006, 10000)
        self.tap(f'pay:{pid}:1', uid=3006)
        self.assertEqual(self.balance_of(3006), 0)
        from models import Order
        with self.app.app_context():
            oid = Order.query.order_by(Order.id.desc()).first().id
        self.say('/start', uid=9001)
        self.tap(f'adm:orf:{oid}:1', uid=9001)
        self.assertEqual(self.balance_of(3006), 10000)
        # hoàn lần 2 không cộng thêm
        self.tap(f'adm:orf:{oid}:1', uid=9001)
        self.assertEqual(self.balance_of(3006), 10000)
        # chỉnh số dư
        from telegram_bot.models import TelegramLink
        with self.app.app_context():
            uid_web = TelegramLink.query.filter_by(telegram_id=3006).first().user_id
        self.tap(f'adm:ub:{uid_web}', uid=9001)
        self.say('-4000', uid=9001)
        self.assertEqual(self.balance_of(3006), 6000)
        # ticket
        self.say('/support', uid=3006)
        self.tap('sup:new', uid=3006)
        self.say('Loi nap', uid=3006)
        self.say('Toi nap chua thay tien', uid=3006)
        from telegram_bot.models import TelegramTicket
        with self.app.app_context():
            t = TelegramTicket.query.order_by(TelegramTicket.id.desc()).first()
            self.assertEqual(t.subject, 'Loi nap')
            tid = t.id
        SENT.clear()
        self.tap(f'adm:tkr:{tid}', uid=9001)
        self.say('Da cong tien', uid=9001)
        self.assertTrue(any(p.get('chat_id') == 3006 and 'Da cong tien' in p.get('text', '') for m, p in SENT))
        from telegram_bot import services as S
        with self.app.app_context():
            self.assertIn(3006, S.broadcast_targets())

    def test_10_ticket_telegram_contacts(self):
        from models import ADMIN_CONTACT_URL
        from telegram_bot.models import TelegramTicket

        uid = 3105
        self.say('/support', uid=uid)
        self.tap('sup:new', uid=uid)
        self.say('Hỏi giá', uid=uid)
        SENT.clear()
        self.say('Giá cho 1 vạn acc', uid=uid)
        confirmation = next(p for m, p in SENT if m == 'sendMessage' and p['chat_id'] == uid)
        button = confirmation['reply_markup']['inline_keyboard'][-1][0]
        self.assertIn('@' + ADMIN_CONTACT_URL.rsplit('/', 1)[-1], button['text'])
        self.assertEqual(button['url'], ADMIN_CONTACT_URL)
        notices = [p['text'] for m, p in SENT if m == 'sendMessage' and p['chat_id'] == 9001]
        self.assertTrue(any(f'@u{uid}' in text for text in notices))
        with self.app.app_context():
            tid = TelegramTicket.query.filter_by(chat_id=uid).one().id
        self.assertIn(f'@u{uid}', self.tap(f'adm:tkv:{tid}', uid=9001)['text'])

        self.tap(f'sup:r:{tid}', uid=uid)
        SENT.clear()
        self.say('Có giá sỉ không?', uid=uid)
        notices = [p['text'] for m, p in SENT if m == 'sendMessage' and p['chat_id'] == 9001]
        self.assertTrue(any(f'@u{uid}' in text and 'Có giá sỉ không?' in text for text in notices))

        self.tap(f'sup:r:{tid}', uid=uid)
        sender = self._from(uid)
        del sender['username']
        SENT.clear()
        self.post({'message': {'message_id': 1, 'from': sender, 'chat': {'id': uid, 'type': 'private'},
                               'text': 'Cảm ơn'}})
        notices = [p['text'] for m, p in SENT if m == 'sendMessage' and p['chat_id'] == 9001]
        self.assertTrue(any(f'Telegram ID: {uid}' in text and 'Cảm ơn' in text for text in notices))
        detail = self.tap(f'adm:tkv:{tid}', uid=9001)['text']
        self.assertIn(f'Telegram ID: {uid}', detail)
        self.assertNotIn(f'@u{uid}', detail)

    def test_10b_daily_broadcast_schedule(self):
        from telegram_bot import services as S
        pid, _ = self.mk_product('Cat Daily', 'Acc Daily', 50000, ['d1|x'])
        for uid in (3110, 3111):
            self.say('/start', uid=uid)
        c, _ = self._web_client('dailyadmin', role='admin')
        r = c.post('/telegram/admin', data=dict(form='daily', daily_enabled='1', send_time='07:30',
                                                daily_text='Chúc bạn ngày mới tốt đẹp', pids=[str(pid)]))
        self.assertEqual(r.status_code, 200)
        html = r.get_data(as_text=True)
        self.assertIn('Đã lưu lịch gửi hằng ngày lúc 07:30', html)
        self.assertIn('Thông báo hằng ngày', html)
        with self.app.app_context():
            cfg = S.get_daily_broadcast()
            self.assertTrue(cfg['enabled'])
            self.assertEqual(cfg['send_time'], '07:30')
            self.assertEqual(cfg['text'], 'Chúc bạn ngày mới tốt đẹp')
            self.assertEqual(cfg['pids'], [pid])
            self.assertTrue(S.daily_due('2026-11-23', '07:30', cfg['send_time'], ''))
            self.assertFalse(S.daily_due('2026-11-23', '07:29', cfg['send_time'], ''))
            self.assertFalse(S.daily_due('2026-11-23', '07:30', cfg['send_time'], '2026-11-23'))
        SENT.clear()
        self.assertTrue(self.bot._maybe_send_daily(force=True))
        by_chat = {}
        for m, p in SENT:
            if m == 'sendMessage':
                by_chat.setdefault(p.get('chat_id'), []).append(p)
        for uid in (3110, 3111):
            texts = [p.get('text', '') for p in by_chat.get(uid, [])]
            self.assertTrue(any('Chúc bạn ngày mới tốt đẹp' in t for t in texts), texts)
            self.assertTrue(any(p.get('reply_markup', {}).get('inline_keyboard', [[{}]])[0][0]
                                .get('callback_data') == f'prod:{pid}' for p in by_chat.get(uid, [])))
        with self.app.app_context():
            self.assertTrue(S.get_daily_broadcast()['last_sent'])

    def test_11_non_admin_cannot_use_admin(self):
        self.say('/start', uid=3007)
        body = self.tap('adm:ub:1', uid=3007)
        self.assertIsNone(body)
        self.assertTrue(any(m == 'answerCallbackQuery' and p.get('show_alert') for m, p in SENT))

    def test_product_broadcast(self):
        from unittest.mock import patch
        pid, _ = self.mk_product('Broadcast', 'Sản phẩm thử', 1000, ['sample'])
        self.say('/start', uid=6001)
        self.tap('adm:bc', uid=9001)
        self.say('Vừa nhập thêm 10', uid=9001)
        draft = self.bot.session(9001)['data']['draft']
        self.tap(f'adm:bcsel:{draft}:{pid}', uid=9001)
        with patch.object(self.bot.pool, 'submit', side_effect=lambda fn, *args: fn(*args)) as submit:
            self.tap(f'adm:bcok:{draft}', uid=9001)
            self.tap(f'adm:bcok:{draft}', uid=9001)
            submit.assert_called_once()
        messages = [p for m, p in SENT if m == 'sendMessage' and p.get('chat_id') == 6001
                    and p.get('text') == 'Vừa nhập thêm 10']
        self.assertEqual(len(messages), 1)
        button = messages[0]['reply_markup']['inline_keyboard'][0][0]
        self.assertEqual(button, {'text': '🛒 Mua ngay', 'callback_data': f'prod:{pid}'})

    def test_12_latency_under_100ms(self):
        pid, cid = self.mk_product('Cat Fast', 'Acc Fast', 5000, [f'f{i}|p' for i in range(30)])
        self.say('/start', uid=4001)
        self.set_balance(4001, 10_000_000)
        flows = [lambda: self.tap('nav:catalog', uid=4001),
                 lambda: self.tap(f'cat:{cid}:0', uid=4001),
                 lambda: self.tap(f'prod:{pid}', uid=4001),
                 lambda: self.tap(f'buy:{pid}:1', uid=4001),
                 lambda: self.tap(f'pay:{pid}:1', uid=4001),
                 lambda: self.tap('wal', uid=4001),
                 lambda: self.tap('ord:0', uid=4001),
                 lambda: self.say('/menu', uid=4001)]
        for f in flows:  # làm nóng
            f()
        report = {}
        for name, f in zip(['catalog', 'category', 'product', 'confirm', 'PAY', 'wallet', 'orders', 'menu'], flows):
            times = []
            for _ in range(8):
                t0 = time.perf_counter()
                f()
                times.append((time.perf_counter() - t0) * 1000)
            report[name] = statistics.median(times)
        print('\n[latency ms, median qua webhook Flask test-client]', {k: round(v, 1) for k, v in report.items()})
        for name, ms in report.items():
            self.assertLess(ms, 100, f'{name} chậm: {ms:.1f}ms')

    def test_13_speed_report_admin_only(self):
        self.say('/start', uid=3010)
        self.tap('nav:catalog', uid=3010)
        body = self.say('/speed', uid=3010)
        self.assertIn('không có quyền', self.out_text(body))
        self.say('/start', uid=9001)
        self.tap('nav:catalog', uid=9001)
        body = self.say('/speed', uid=9001)
        self.assertIn('p50', body['text'])
        self.assertIn('p95', body['text'])

    def test_15_out_of_stock_buttons_red(self):
        empty_pid, empty_cid = self.mk_product('Hết sạch', 'SP hết hàng', 1000, [])
        full_pid, full_cid = self.mk_product('Còn hàng', 'SP còn hàng', 1000, ['a|b'])
        self.say('/start', uid=1501)

        def buttons(body):
            return {b['callback_data']: b.get('style') for row in body['reply_markup']['inline_keyboard'] for b in row
                    if 'callback_data' in b}
        cats = buttons(self.tap('nav:catalog', uid=1501))
        self.assertEqual(cats[f'cat:{empty_cid}:0'], 'danger')
        self.assertIsNone(cats[f'cat:{full_cid}:0'])
        self.assertIsNone(cats['home'])
        self.assertEqual(buttons(self.tap(f'cat:{empty_cid}:0', uid=1501))[f'prod:{empty_pid}'], 'danger')
        self.assertIsNone(buttons(self.tap(f'cat:{full_cid}:0', uid=1501))[f'prod:{full_pid}'])

    def test_16_tool_vip_category_opens_web_link(self):
        from models import db, Category, Product
        with self.app.app_context():
            cat = Category(name='Tool VIP test')
            db.session.add(cat)
            db.session.flush()
            db.session.add(Product(name='VIP all', price=50000, cost_price=0, stock=0, category_id=cat.id,
                                   category=cat.name, vip_tool_key='__all__', vip_duration_days=7))
            db.session.commit()
            cid = cat.id
        self.say('/start', uid=1601)
        body = self.tap('nav:catalog', uid=1601)
        btn = next(b for row in body['reply_markup']['inline_keyboard'] for b in row if 'Tool VIP test' in b['text'])
        self.assertTrue(btn['url'].endswith('/tools/'))
        self.assertNotIn('callback_data', btn)
        old = self.tap(f'cat:{cid}:0', uid=1601)  # nút cũ vẫn dẫn tới tools
        self.assertIn('/tools/', str(old['reply_markup']))

    def _signed(self, **fields):
        import hashlib, hmac, time
        fields.setdefault('auth_date', str(int(time.time())))
        check = '\n'.join(f'{k}={v}' for k, v in sorted(fields.items()))
        key = hashlib.sha256(self.bot.token.encode()).digest()
        fields['hash'] = hmac.new(key, check.encode(), hashlib.sha256).hexdigest()
        return fields

    def test_17_web_login_with_telegram(self):
        from urllib.parse import urlencode
        import time
        self.bot.username = ''  # khởi động chưa lấy được username -> trang vẫn trả ngay, getMe chạy nền
        self.assertEqual(self.app.test_client().get('/auth/login').status_code, 200)
        for _ in range(50):
            if self.bot.username:
                break
            time.sleep(0.02)
        self.assertIn('data-telegram-login="test_bot"', self.app.test_client().get('/auth/login').get_data(True))

        c = self.app.test_client()
        bad = self._signed(id='1701', first_name='A')
        bad['first_name'] = 'B'  # sửa dữ liệu sau khi ký
        c.get('/telegram/login?' + urlencode(bad))
        self.assertEqual(c.get('/account/').status_code, 302)  # chưa đăng nhập
        expired = self._signed(id='1701', first_name='A', auth_date='1000')
        c.get('/telegram/login?' + urlencode(expired))
        self.assertEqual(c.get('/account/').status_code, 302)

        r = c.get('/telegram/login?' + urlencode(self._signed(id='1701', first_name='A', username='u1701')))
        self.assertEqual(r.status_code, 302)
        self.assertEqual(c.get('/account/').status_code, 200)
        # Cùng tài khoản với bot: mua/nạp trên bot thấy ngay trên web
        self.say('/start', uid=1701)
        self.set_balance(1701, 12345)
        self.assertIn('12', c.get('/account/').get_data(True))

    def test_18_link_web_account_with_buttons(self):
        from models import db, User
        with self.app.app_context():
            u = User(username='btnweb', email='btnweb@x.local', role='user', is_active=True, balance=777)
            u.set_password('Pass12345')
            db.session.add(u)
            db.session.commit()
        self.say('/start', uid=1801)
        me = self.tap('me', uid=1801)
        self.assertIn("'lnk'", str(me['reply_markup']))
        self.tap('lnk', uid=1801)
        self.say('btnweb', uid=1801)
        self.say('sai-mat-khau', uid=1801)
        self.assertIn('Sai tên đăng nhập', self.out_text(None))
        SENT.clear()
        self.tap('lnk', uid=1801)
        self.say('btnweb', uid=1801)
        self.say('Pass12345', uid=1801)
        self.assertTrue(any(m == 'deleteMessage' for m, _ in SENT))  # tin chứa mật khẩu bị xóa
        self.assertIn('btnweb', self.out_text(None))
        self.assertEqual(self.balance_of(1801), 777)  # dùng chung số dư web
        self.assertIn("'unlnk'", str(self.tap('me', uid=1801)['reply_markup']))
        self.tap('unlnk', uid=1801)
        self.say('/start', uid=1802)  # chat mới, chưa có tài khoản -> tự tạo như cũ
        self.assertEqual(self.balance_of(1802), 0)

    def _web_client(self, username, role='user', balance=0):
        from models import db, User
        with self.app.app_context():
            u = User.query.filter_by(username=username).first()
            if u is None:
                u = User(username=username, email=f'{username}@x.local', role=role, is_active=True, balance=balance)
                u.set_password('Pass12345')
                db.session.add(u)
                db.session.commit()
            uid = u.id
        c = self.app.test_client()
        with c.session_transaction() as sess:
            sess['_user_id'] = str(uid)
            sess['_fresh'] = True
        return c, uid

    def test_19_contact_admin_product(self):
        from models import db, Category, Product, Order, User, ADMIN_CONTACT_URL
        with self.app.app_context():
            cat = Category(name='Liên hệ test')
            db.session.add(cat)
            db.session.commit()
            cid = cat.id
        admin, _ = self._web_client('ca_admin', role='admin')
        r = admin.post('/admin/products/add', data=dict(name='SP liên hệ', description='x', price='30000',
                                                        category_id=str(cid), image='', cost_price='10000',
                                                        contact_admin='1'))
        self.assertEqual(r.status_code, 302, r.get_data(True)[:300])
        with self.app.app_context():
            p = Product.query.filter_by(name='SP liên hệ').first()
            self.assertTrue(p.contact_admin)
            self.assertEqual(p.stock, 999)
            self.assertEqual(p.available_stock_for_user(None), 999)
            pid = p.id

        # Web: trừ ví, đơn chờ giao, trang đơn có link Telegram admin
        buyer, buyer_id = self._web_client('ca_buyer', balance=100000)
        self.assertIn('Liên hệ admin nhận đơn hàng', buyer.get(f'/products/{pid}').get_data(True))
        r = buyer.post(f'/products/{pid}/buy', data=dict(quantity='2'))
        self.assertEqual(r.status_code, 302)
        page = buyer.get(r.headers['Location']).get_data(True)
        self.assertIn(ADMIN_CONTACT_URL, page)
        with self.app.app_context():
            self.assertEqual(db.session.get(User, buyer_id).balance, 40000)
            order = Order.query.filter_by(user_id=buyer_id).order_by(Order.id.desc()).first()
            self.assertTrue(order.is_preorder)
            self.assertEqual(order.preorder_status, 'waiting')
            oid = order.id

        # Bot: mua xong có nút liên hệ admin, không gửi hàng
        self.say('/start', uid=1901)
        self.set_balance(1901, 50000)
        body = self.tap(f'prod:{pid}', uid=1901)
        self.assertIn('Liên hệ admin nhận đơn hàng', body['text'])
        self.tap(f'buy:{pid}:1', uid=1901)
        SENT.clear()
        out = self.tap(f'pay:{pid}:1', uid=1901)
        self.assertIn('Liên hệ admin để nhận hàng', str(out))
        self.assertIn(ADMIN_CONTACT_URL, str(out))
        self.assertEqual(self.balance_of(1901), 20000)

        # Admin bấm Hoàn thành: đánh dấu đã giao, KHÔNG hoàn tiền
        r = admin.post(f'/admin/orders/{oid}/preorder-complete')
        self.assertEqual(r.status_code, 302)
        with self.app.app_context():
            order = db.session.get(Order, oid)
            self.assertEqual(order.preorder_status, 'fulfilled')
            self.assertEqual(db.session.get(User, buyer_id).balance, 40000)
            self.assertTrue(all(it.cost_snapshot for it in order.items))

        # API bán sỉ không bán loại này (cần liên hệ admin)
        with self.app.app_context():
            self.assertEqual(db.session.get(Product, pid).available_stock, 999)

    def test_14_web_admin_tab(self):
        from models import db, User
        with self.app.app_context():
            admin = User(username='tgwebadmin', email='tgwebadmin@x.local', role='admin', is_active=True, balance=0)
            admin.set_password('Pass12345')
            db.session.add(admin)
            db.session.commit()
            admin_id = admin.id
        c = self.app.test_client()
        self.assertEqual(c.get('/telegram/admin').status_code, 403)
        with c.session_transaction() as sess:
            sess['_user_id'] = str(admin_id)
            sess['_fresh'] = True
        for period in ('today', 'all'):
            r = c.get(f'/telegram/admin?period={period}')
            self.assertEqual(r.status_code, 200, r.data[:500])
            html = r.get_data(as_text=True)
            self.assertIn('Bot Telegram', html)
            self.assertIn('admin-subnav', html)
            self.assertIn('Top sản phẩm', html)
        self.assertIn('/telegram/admin', c.get('/admin/').get_data(as_text=True))
        # Danh sách user hiện tên + @username Telegram
        from telegram_bot.models import TelegramLink
        with self.app.app_context():
            u = User(username='tg_777', email='tg777@telegram.local', role='user', password_hash='!')
            db.session.add(u)
            db.session.flush()
            db.session.add(TelegramLink(telegram_id=777, user_id=u.id, tg_username='tenTG', first_name='Nguyễn Văn A'))
            db.session.commit()
        html = c.get('/admin/users?q=tg_777').get_data(as_text=True)
        self.assertIn('Nguyễn Văn A', html)
        self.assertIn('https://t.me/tenTG', html)

    def test_20_web_admin_dashboard_filters(self):
        from datetime import timedelta
        from models import db, Order
        from app.utils.datetime_utils import utc_now
        pa, cat_a = self.mk_product('Cat Dash A', 'Dash Alpha', 10000, ['a1|x', 'a2|x', 'a3|x'])
        pb, _ = self.mk_product('Cat Dash B', 'Dash Beta', 30000, ['b1|x', 'b2|x'])
        for uid in (5101, 5102):
            self.say('/start', uid=uid)
            self.set_balance(uid, 500000)
        self.tap(f'pay:{pa}:2', uid=5101)  # 20.000
        self.tap(f'pay:{pb}:1', uid=5102)  # 30.000
        _, web_uid = self._web_client('dashweb')
        with self.app.app_context():  # 1 đơn web cũ 40 ngày (ngoài 30 ngày)
            from models import OrderItem
            o = Order(user_id=web_uid, total_amount=99000, status='delivered', created_at=utc_now() - timedelta(days=40))
            db.session.add(o)
            db.session.flush()
            db.session.add(OrderItem(order_id=o.id, product_id=pb, product_name='Dash Beta', quantity=1,
                                     price_at_purchase=99000, cost_price=0, cost_snapshot=True))
            db.session.commit()
        c, _ = self._web_client('dashadmin', role='admin')

        def page(**params):
            r = c.get('/telegram/admin', query_string=params)
            self.assertEqual(r.status_code, 200, r.data[:300])
            return r.get_data(as_text=True)

        html = page(period='today', product=pa)
        self.assertIn('20.000đ', html)
        self.assertIn('Dash Alpha', html)
        self.assertNotIn('30.000đ', html.split('Top sản phẩm')[1].split('Đơn hàng')[0])
        html = page(period='today', q='@u5102')  # lọc theo @username Telegram
        self.assertIn('30.000đ', html)
        self.assertIn('https://t.me/u5102', html)  # cột khách hiện tên + @username Telegram
        self.assertNotIn('Dash Alpha</a>', html.split('Top sản phẩm')[1])
        html = page(period='today', cat=cat_a)
        self.assertIn('Dash Alpha', html.split('Top sản phẩm')[1])
        self.assertIn('id="tgChart"', html)
        # kênh: đơn web 40 ngày trước chỉ có ở 'all' + 'web'
        self.assertNotIn('99.000đ', page(period='30d', channel='all'))
        self.assertIn('99.000đ', page(period='all', channel='all'))
        self.assertIn('99.000đ', page(period='all', channel='web'))
        self.assertNotIn('99.000đ', page(period='all', channel='tg'))
        # khoảng ngày tùy chọn + ngày đảo ngược + giá trị rác không làm vỡ trang
        page(date_from='2020-01-01', date_to='2019-01-01', channel='x', status='y', product='abc', page='-3')
        page(q='#99999999999999999999')
        page(date_from='0001-01-01', date_to='9999-12-31')
        # CSV theo bộ lọc
        r = c.get('/telegram/admin/export.csv', query_string={'period': 'today', 'product': pa})
        self.assertEqual(r.status_code, 200)
        body = r.get_data(as_text=True)
        self.assertIn('Dash Alpha', body)
        self.assertNotIn('Dash Beta', body)
        self.assertEqual(self.client.get('/telegram/admin/export.csv').status_code, 403)

    def test_21_admin_today_finance_matches_web_orders_formula(self):
        """/today: doanh thu, chi phí (vốn hàng + acc die xoá hôm nay), lợi nhuận - cùng công thức web."""
        from models import db, AccountItem, Order
        from telegram_bot import services as S
        from app.utils.datetime_utils import utc_now

        pid, _ = self.mk_product('Cat Fin', 'Acc Fin', 6000, [f'fin{i}|p' for i in range(5)])
        with self.app.app_context():
            before = S.finance('today')
        self.say('/start', uid=4101)
        self.set_balance(4101, 1_000_000)
        self.tap(f'pay:{pid}:2', uid=4101)  # 2 x 6000, vốn 3000/acc
        with self.app.app_context():
            dead = AccountItem(product_id=pid, account_data='dead|p', cost_price=1000,
                               is_deleted=True, live_status='die', deleted_at=utc_now())
            db.session.add(dead)
            db.session.commit()
            after = S.finance('today')
            # Đối chiếu trực tiếp với công thức trang web "Quản lý Đơn hàng" (đơn trong ngày, trừ preorder waiting).
            self.assertEqual(after['revenue'] - before['revenue'], 12000)
            self.assertEqual(after['goods_cost'] - before['goods_cost'], 6000)
            self.assertEqual(after['dead_cost'] - before['dead_cost'], 1000)
            self.assertEqual(after['cost'], after['goods_cost'] + after['dead_cost'])
            self.assertEqual(after['profit'], after['revenue'] - after['cost'])
            self.assertEqual(after['orders'] - before['orders'], 1)
            self.assertGreaterEqual(Order.query.count(), after['orders'])

        SENT.clear()
        denied = self.say('/today', uid=4101)
        self.assertIn('không có quyền', self.out_text(denied))

        self.say('/start', uid=9001)
        SENT.clear()
        body = self.say('/today', uid=9001)
        text = self.out_text(body)
        self.assertIn('Hôm nay', text)
        self.assertIn(f'Doanh thu: <b>{S.money(after["revenue"])}</b>', text)
        self.assertIn(f'Chi phí: <b>{S.money(after["cost"])}</b>', text)
        self.assertIn(f'Lợi nhuận: <b>{S.money(after["profit"])}</b>', text)

    def test_22_admin_balance_shows_unlimited_like_web(self):
        """Admin mua miễn phí -> bot hiển thị số dư 'Vô hạn' như web; user thường vẫn thấy số tiền."""
        from models import db, User
        from telegram_bot.models import TelegramLink

        self.say('/start', uid=4202)
        self.set_balance(4202, 12345)
        text = self.out_text(self.say('/menu', uid=4202))
        self.assertIn('12.345đ', text)
        self.assertNotIn('Vô hạn', text)

        self.say('/start', uid=4203)
        self.set_balance(4203, 68940)
        with self.app.app_context():
            link = TelegramLink.query.filter_by(telegram_id=4203).first()
            db.session.get(User, link.user_id).role = 'admin'
            db.session.commit()
        for body in (self.say('/menu', uid=4203), self.tap('wal', uid=4203), self.tap('me', uid=4203)):
            text = self.out_text(body)
            self.assertIn('Vô hạn', text)
            self.assertNotIn('68.940đ', text)

    def test_23_product_add_stock_broadcasts_buy_now_notice(self):
        """Thêm sản phẩm/nhập thêm acc tự gửi 'Vừa thêm x sản phẩm y' kèm nút Mua ngay."""
        from unittest.mock import patch
        import telegram_bot
        from models import db, Category, Product

        self.say('/start', uid=7701)  # khách đã liên kết bot
        c, _ = self._web_client('prodnotifyadmin', role='admin')
        with self.app.app_context():
            cat = Category(name='Cat Notify TG')
            db.session.add(cat)
            db.session.commit()
            cid = cat.id

        # 1. Tạo sản phẩm kèm 2 tài khoản -> gửi 'Vừa thêm 2 sản phẩm SP Bao TG' + nút Mua ngay
        SENT.clear()
        with patch.object(self.bot.pool, 'submit', side_effect=lambda fn, *args: fn(*args)):
            r = c.post('/admin/products/add', data={
                'name': 'SP Bao TG',
                'description': 'Mo ta',
                'price': '1000',
                'cost_price': '350',
                'category_id': str(cid),
                'accounts_text': 'uid_tg_n1|pass1\nuid_tg_n2|pass2',
            })
        self.assertEqual(r.status_code, 302)
        with self.app.app_context():
            prod = Product.query.filter_by(name='SP Bao TG').one()
            pid = prod.id
        for target_uid in (7701, 9001):
            msgs = [p for m, p in SENT if m == 'sendMessage' and p.get('chat_id') == target_uid]
            self.assertEqual(len(msgs), 1)
            self.assertEqual(msgs[0]['text'], 'Vừa thêm 2 sản phẩm SP Bao TG')
            self.assertEqual(
                msgs[0]['reply_markup']['inline_keyboard'][0][0],
                {'text': '🛒 Mua ngay', 'callback_data': f'prod:{pid}'},
            )

        # 2. Sửa sản phẩm và nhập thêm 3 tài khoản -> gửi 'Vừa thêm 3 sản phẩm SP Bao TG'
        SENT.clear()
        with patch.object(self.bot.pool, 'submit', side_effect=lambda fn, *args: fn(*args)):
            r = c.post(f'/admin/products/edit/{pid}', data={
                'name': 'SP Bao TG',
                'description': 'Mo ta moi',
                'price': '1100',
                'cost_price': '350',
                'category_id': str(cid),
                'accounts_text': 'uid_tg_n3|pass3\nuid_tg_n4|pass4\nuid_tg_n5|pass5',
            })
        self.assertEqual(r.status_code, 302)
        msgs = [p for m, p in SENT if m == 'sendMessage' and p.get('chat_id') == 7701]
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0]['text'], 'Vừa thêm 3 sản phẩm SP Bao TG')
        self.assertEqual(
            msgs[0]['reply_markup']['inline_keyboard'][0][0],
            {'text': '🛒 Mua ngay', 'callback_data': f'prod:{pid}'},
        )

        # 3. Chỉ sửa giá/mô tả (không thêm tài khoản) -> không spam thông báo
        SENT.clear()
        with patch.object(self.bot.pool, 'submit', side_effect=lambda fn, *args: fn(*args)):
            r = c.post(f'/admin/products/edit/{pid}', data={
                'name': 'SP Bao TG',
                'description': 'Chi sua mo ta',
                'price': '1200',
                'cost_price': '350',
                'category_id': str(cid),
            })
        self.assertEqual(r.status_code, 302)
        self.assertEqual([p for m, p in SENT if m == 'sendMessage'], [])

        # 4. Bot chưa chạy -> lưu vẫn bình thường, không lỗi
        saved_bot = telegram_bot._state['bot']
        telegram_bot._state['bot'] = None
        try:
            SENT.clear()
            r = c.post(f'/admin/products/edit/{pid}', data={
                'name': 'SP Bao TG',
                'description': 'Bot off',
                'price': '1200',
                'cost_price': '350',
                'category_id': str(cid),
                'accounts_text': 'uid_tg_n6|pass6',
            })
            self.assertEqual(r.status_code, 302)
            self.assertEqual([p for m, p in SENT if m == 'sendMessage'], [])
        finally:
            telegram_bot._state['bot'] = saved_bot

    def test_99_swap_token_hot(self):
        import telegram_bot
        from models import Setting
        new = '987654321:' + 'B' * 35
        # user thường không được đổi
        self.say('/start', uid=3008)
        self.say('/settoken ' + new, uid=3008)
        self.assertNotEqual(telegram_bot.get_bot().token, new)
        # token sai định dạng
        self.say('/start', uid=9001)
        SENT.clear()
        self.say('/settoken abc', uid=9001)
        self.assertIn('không đúng định dạng', self.out_text(None))
        # admin đổi qua bot
        old_secret = self.secret
        self.say('/settoken ' + new, uid=9001)
        self.assertEqual(telegram_bot.get_bot().token, new)
        with self.app.app_context():
            self.assertEqual(Setting.get_value('telegram_bot_token'), new)
        self.assertTrue(any(m == 'deleteWebhook' for m, _ in SENT))
        r = self.client.post(f'/telegram/webhook/{old_secret}', json={})
        self.assertEqual(r.status_code, 404)
        new_secret = telegram_bot._secret(new)
        r = self.client.post(f'/telegram/webhook/{new_secret}', json={'update_id': 1, 'message': {
            'message_id': 1, 'from': self._from(3009), 'chat': {'id': 3009, 'type': 'private'}, 'text': '/start'}},
            headers={'X-Telegram-Bot-Api-Secret-Token': new_secret})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()['method'], 'sendMessage')
        # trang web admin cần quyền admin
        self.assertEqual(self.client.get('/telegram/admin').status_code, 403)


def db_cat(test, pid):
    from models import db, Product
    with test.app.app_context():
        return db.session.get(Product, pid).category_id


if __name__ == '__main__':
    unittest.main()
