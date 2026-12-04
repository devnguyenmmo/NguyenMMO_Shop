"""Hợp nhất tài khoản Telegram admin với tài khoản admin web (1 người -> 1 số dư).

Bot tự tạo user web `tg_<id>` cho mỗi Telegram chưa liên kết, nên Telegram admin
(TELEGRAM_ADMIN_IDS) có thể đang dùng một số dư riêng, khác admin web. Script này:
  1. Chuyển TOÀN BỘ số dư của user Telegram sang admin web (cộng dồn, không mất tiền).
  2. Trỏ telegram_links của Telegram admin sang admin web -> từ nay bot và web dùng chung 1 số dư.
  3. Giữ nguyên user cũ (số dư 0) cùng lịch sử đơn/nạp của nó; ghi audit log.
Chạy trong 1 transaction, khoá dòng (SELECT ... FOR UPDATE). Idempotent: chạy lại không đổi gì.

  python tools/merge_telegram_admin.py            # dry-run, chỉ in kế hoạch
  python tools/merge_telegram_admin.py --apply    # thực hiện
  --web-admin <username>  khi có nhiều admin web (mặc định: admin duy nhất đang active)

Sau khi --apply phải restart server (bot cache telegram_id -> user tối đa 5 phút).
"""
import argparse
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.chdir(ROOT)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--apply', action='store_true')
    p.add_argument('--web-admin')
    args = p.parse_args(argv)

    from dotenv import load_dotenv
    load_dotenv(os.path.join(ROOT, '.env'), override=False)
    os.environ['TELEGRAM_MODE'] = 'off'          # không khởi động bot / setWebhook
    os.environ['RUN_BACKGROUND_JOBS'] = '0'
    os.environ['CLOUDFLARE_TUNNEL_ENABLED'] = '0'

    import importlib.util
    spec = importlib.util.spec_from_file_location('shop_app_merge', os.path.join(ROOT, 'app.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    app = module.create_app()

    from models import db, User
    from telegram_bot.models import TelegramLink
    from telegram_bot.services import admin_ids, money
    from utils.audit import write_audit_log_safe

    with app.app_context():
        tids = sorted(admin_ids())
        if not tids:
            print('TELEGRAM_ADMIN_IDS trống -> không có gì để hợp nhất.')
            return 0
        q = User.query.filter(User.role == 'admin', User.is_active.is_(True))
        if args.web_admin:
            q = q.filter(User.username == args.web_admin)
        admins = q.order_by(User.id).all()
        if len(admins) != 1:
            print(f'Cần đúng 1 admin web, tìm thấy {len(admins)}: {[a.username for a in admins]}. Dùng --web-admin.')
            return 2
        admin = admins[0]
        changed = 0
        for tid in tids:
            link = TelegramLink.query.filter_by(telegram_id=tid).first()
            if link is None:
                print(f'[tg {tid}] chưa có liên kết -> tạo liên kết thẳng tới admin web {admin.username}.')
                if args.apply:
                    db.session.add(TelegramLink(telegram_id=tid, user_id=admin.id, chat_id=tid))
                    db.session.commit()
                    changed += 1
                continue
            if link.user_id == admin.id:
                print(f'[tg {tid}] đã dùng chung tài khoản admin web {admin.username} '
                      f'(số dư {money(admin.balance)}) -> không cần làm gì.')
                continue
            other = TelegramLink.query.filter(TelegramLink.user_id == admin.id,
                                              TelegramLink.telegram_id != tid).first()
            if other is not None:
                print(f'[tg {tid}] BỎ QUA: admin web đã liên kết Telegram khác ({other.telegram_id}).')
                continue
            src = db.session.get(User, link.user_id)
            print(f'[tg {tid}] TRƯỚC: user Telegram #{src.id} {src.username} số dư {money(src.balance)} | '
                  f'admin web #{admin.id} {admin.username} số dư {money(admin.balance)}')
            if src.role == 'admin':
                print(f'[tg {tid}] BỎ QUA: user nguồn cũng là admin, cần xử lý tay.')
                continue
            if not args.apply:
                print(f'[tg {tid}] SẼ: chuyển {money(src.balance)} -> {admin.username} '
                      f'(sau: {money((admin.balance or 0) + (src.balance or 0))}), trỏ liên kết sang admin web.')
                continue
            # Khoá 2 dòng user theo thứ tự id để tránh deadlock với giao dịch mua/nạp song song.
            rows = db.session.execute(
                db.text('SELECT id, COALESCE(balance, 0) FROM users WHERE id IN (:a, :b) ORDER BY id FOR UPDATE'),
                {'a': src.id, 'b': admin.id}).all()
            bal = {r[0]: int(r[1]) for r in rows}
            amount = bal[src.id]
            db.session.execute(db.text('UPDATE users SET balance = 0 WHERE id = :s'), {'s': src.id})
            new_admin_bal = db.session.execute(
                db.text('UPDATE users SET balance = COALESCE(balance, 0) + :a WHERE id = :d RETURNING balance'),
                {'a': amount, 'd': admin.id}).scalar()
            link.user_id = admin.id
            db.session.commit()
            changed += 1
            meta = {'telegram_id': tid, 'from_user_id': src.id, 'to_user_id': admin.id, 'amount': amount,
                    'from_balance_before': bal[src.id], 'to_balance_before': bal[admin.id],
                    'to_balance_after': int(new_admin_bal)}
            write_audit_log_safe(action='telegram.admin_merge', action_label='Hợp nhất số dư Telegram admin vào admin web',
                                 target_type='user', target_id=admin.id, target_label=admin.username,
                                 status='success', actor=admin, metadata=meta)
            print(f'[tg {tid}] SAU: user #{src.id} số dư 0đ | admin web {admin.username} số dư '
                  f'{money(new_admin_bal)} (đã cộng {money(amount)}); liên kết -> user #{admin.id}.')
        print(f'Xong. Thay đổi: {changed}. ' + ('Hãy restart server.' if changed else ''))
    return 0


if __name__ == '__main__':
    sys.exit(main())
