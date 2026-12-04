"""Chuyển dữ liệu từ bot cũ (telegram_sales_bot/sales.db) sang DB của shop.

Chạy từ thư mục NguyenMMO_Shop:
    python -m telegram_bot.import_legacy --db ../telegram_sales_bot/sales.db --env ../telegram_sales_bot/.env
    python -m telegram_bot.import_legacy --db ... --env ... --apply     (ghi thật)

Chuyển: danh mục, sản phẩm, mã còn trong kho (giải mã Fernet), khách (Telegram ID + số dư ví).
Chạy lại nhiều lần an toàn (bỏ qua bản ghi đã có). Không xóa/sửa DB cũ.
"""

import argparse
import base64
import hashlib
import hmac
import importlib.util
import os
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
os.environ['TELEGRAM_MODE'] = 'off'  # script chuyển dữ liệu không được chạy bot thật
sys.path.insert(0, str(ROOT))


def read_env_value(env_path, name):
    for line in Path(env_path).read_text(encoding='utf-8').splitlines():
        if line.strip().startswith(f'{name}='):
            return line.split('=', 1)[1].strip().strip('"\'')
    return ''


def fernet_decrypt(token, key):
    """Giải mã Fernet bằng pycryptodome + hmac (không cần thư viện cryptography)."""
    from Crypto.Cipher import AES
    raw_key = base64.urlsafe_b64decode(key)
    signing, enc = raw_key[:16], raw_key[16:]
    data = base64.urlsafe_b64decode(token.encode('utf-8'))
    if data[0] != 0x80:
        raise ValueError('Fernet version')
    body, mac = data[:-32], data[-32:]
    if not hmac.compare_digest(hmac.new(signing, body, hashlib.sha256).digest(), mac):
        raise ValueError('Sai ENCRYPTION_KEY')
    iv, cipher = body[9:25], body[25:]
    plain = AES.new(enc, AES.MODE_CBC, iv).decrypt(cipher)
    return plain[:-plain[-1]].decode('utf-8')


def load_app():
    spec = importlib.util.spec_from_file_location('shop_entry', ROOT / 'app.py')
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module.create_app()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--db', required=True)
    ap.add_argument('--env', help='file .env của bot cũ (lấy ENCRYPTION_KEY)')
    ap.add_argument('--key', help='ENCRYPTION_KEY của bot cũ')
    ap.add_argument('--apply', action='store_true')
    args = ap.parse_args()
    key = args.key or (read_env_value(args.env, 'ENCRYPTION_KEY') if args.env else '')
    if not key:
        sys.exit('Thiếu ENCRYPTION_KEY (--key hoặc --env).')

    legacy = sqlite3.connect(f'file:{Path(args.db).resolve().as_posix()}?mode=ro', uri=True)
    legacy.row_factory = sqlite3.Row
    app = load_app()
    from models import db, Category, Product, AccountItem, User
    from telegram_bot.models import TelegramLink
    from telegram_bot import services as S

    stats = dict(categories=0, products=0, accounts=0, users=0, skipped_accounts=0)
    with app.app_context():
        db.create_all()
        cat_map = {}
        for c in legacy.execute('select * from categories order by id'):
            cat = Category.query.filter_by(name=c['name']).first()
            if cat is None:
                cat = Category(name=c['name'])
                db.session.add(cat)
                db.session.flush()
                stats['categories'] += 1
            cat_map[c['id']] = cat

        prod_map = {}
        for p in legacy.execute('select * from products order by id'):
            cat = cat_map.get(p['category_id'])
            prod = Product.query.filter_by(name=p['name'], category_id=cat.id if cat else None).first()
            if prod is None:
                prod = Product(name=p['name'], description=p['description'], price=p['price'] or 0,
                               cost_price=p['cost_price'] or 0, stock=0, is_deleted=not p['active'],
                               category_id=cat.id if cat else None, category=cat.name if cat else None)
                db.session.add(prod)
                db.session.flush()
                stats['products'] += 1
            prod_map[p['id']] = prod

        for item in legacy.execute("select * from inventory_items where status = 'AVAILABLE' order by id"):
            prod = prod_map.get(item['product_id'])
            if prod is None:
                continue
            try:
                code = fernet_decrypt(item['encrypted_code'], key)
            except Exception:
                stats['skipped_accounts'] += 1
                continue
            if AccountItem.query.filter_by(product_id=prod.id, account_data=code).first():
                continue
            db.session.add(AccountItem(product_id=prod.id, account_data=code, cost_price=prod.cost_price or 0))
            stats['accounts'] += 1
        db.session.flush()
        for prod in prod_map.values():
            prod.sync_stock()

        balances = {r['user_id']: r['balance'] for r in legacy.execute('select user_id, balance from wallet_accounts')}
        for u in legacy.execute('select * from users order by id'):
            if TelegramLink.query.filter_by(telegram_id=u['telegram_id']).first():
                continue
            web_user = S._create_web_user({'id': u['telegram_id']})
            web_user.balance = balances.get(u['id'], 0) or 0
            web_user.is_active = not u['blocked']
            db.session.add(TelegramLink(telegram_id=u['telegram_id'], user_id=web_user.id, chat_id=u['telegram_id'],
                                        tg_username=(u['username'] or '')[:80],
                                        first_name=(u['full_name'] or '')[:120]))
            stats['users'] += 1

        print(('ÁP DỤNG' if args.apply else 'XEM TRƯỚC (thêm --apply để ghi)'), stats)
        if args.apply:
            db.session.commit()
        else:
            db.session.rollback()


if __name__ == '__main__':
    main()
