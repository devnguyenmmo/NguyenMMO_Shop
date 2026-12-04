"""Guarded, idempotent correction of the verified November 30 Hotmail incident.

Default execution rolls back. No wallet changes, OAuth requests or Telegram sends.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dotenv import dotenv_values
from sqlalchemy import create_engine, text
from app.utils.database import postgres_config

PRODUCT_ID = 11
USER_ID = 116
TELEGRAM_ID = 8143684677
RESTORE_COUNT = 8903
EXPORT_COUNT = 8000
PAID_AMOUNT = Decimal('528000')
ACTION = 'order.recover_paid_export'


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def load_export(path):
    raw = Path(path).read_bytes()
    lines = [line.strip() for line in raw.decode('utf-8-sig').splitlines() if line.strip()]
    keys = [line.split('|', 1)[0].strip().lower() for line in lines]
    require(len(lines) == EXPORT_COUNT, 'Unexpected export count.')
    require(all(keys) and len(set(keys)) == EXPORT_COUNT, 'Empty or duplicated export identities.')
    require(all(len(line.split('|')) == 5 for line in lines), 'Unexpected export layout.')
    return lines, keys, hashlib.sha256(raw).hexdigest()


def verify(connection, oid, keys, lines, expected_balance):
    order = connection.execute(text('SELECT user_id,total_amount,status FROM orders WHERE id=:o'), {'o': oid}).mappings().one()
    require(order['user_id'] == USER_ID and Decimal(str(order['total_amount'])) == PAID_AMOUNT
            and order['status'] == 'delivered', 'Order verification failed.')
    deliveries = connection.execute(text('''SELECT d.account_data FROM private_account_deliveries d
        JOIN order_items i ON i.id=d.order_item_id WHERE i.order_id=:o ORDER BY d.id'''), {'o': oid}).scalars().all()
    require(deliveries == lines, 'Delivered snapshot differs from export.')
    quantity = connection.execute(text('SELECT sum(quantity) FROM order_items WHERE order_id=:o'), {'o': oid}).scalar_one()
    require(quantity == EXPORT_COUNT, 'Order quantity mismatch.')
    balance = connection.execute(text('SELECT balance FROM users WHERE id=:u'), {'u': USER_ID}).scalar_one()
    require(balance == expected_balance, 'Wallet changed unexpectedly.')
    sold = connection.execute(text('''SELECT count(*) FROM account_items WHERE product_id=:p
        AND lower(btrim(split_part(account_data,'|',1)))=ANY(:keys) AND is_sold=TRUE'''),
        {'p': PRODUCT_ID, 'keys': keys}).scalar_one()
    require(sold == EXPORT_COUNT, 'Export remains available for resale.')
    marker = connection.execute(text('SELECT telegram_id FROM telegram_orders WHERE order_id=:o'), {'o': oid}).scalar_one()
    require(marker == TELEGRAM_ID, 'Telegram attribution mismatch.')
    stock = connection.execute(text('SELECT stock FROM products WHERE id=:p'), {'p': PRODUCT_ID}).scalar_one()
    dead = connection.execute(text("SELECT count(*) FROM account_items WHERE product_id=:p AND is_deleted=TRUE AND live_status='die'"), {'p': PRODUCT_ID}).scalar_one()
    return dict(order_code=f'ORD-{oid:05d}', user_id=USER_ID, quantity=quantity,
                delivered_count=len(deliveries), balance=balance, remaining_stock=stock, remaining_dead=dead)


def run(connection, export_path):
    lines, keys, digest = load_export(export_path)
    connection.execute(text('SELECT pg_advisory_xact_lock(20261130,814368)'))
    user = connection.execute(text('SELECT id,username,email,balance FROM users WHERE id=:u FOR UPDATE'), {'u': USER_ID}).mappings().one()
    require(user['username'] == 'tg_8143684677' and user['email'] == 'tg8143684677@telegram.local', 'Customer identity changed.')
    link = connection.execute(text('SELECT user_id FROM telegram_links WHERE telegram_id=:t'), {'t': TELEGRAM_ID}).scalar_one()
    require(link == USER_ID, 'Telegram customer link mismatch.')
    product = connection.execute(text('SELECT id,name FROM products WHERE id=:p FOR UPDATE'), {'p': PRODUCT_ID}).mappings().one()
    audits = connection.execute(text('SELECT target_id,metadata_json FROM audit_logs WHERE action=:a'), {'a': ACTION}).mappings().all()
    for audit in audits:
        if json.loads(audit['metadata_json'] or '{}').get('export_sha256') == digest:
            result = verify(connection, int(audit['target_id']), keys, lines, user['balance'])
            result['already_applied'] = True
            return result
    require(not audits, 'Different recovery already exists.')
    debit = json.loads(connection.execute(text("SELECT metadata_json FROM audit_logs WHERE id=6902 AND action='user.update' AND target_id='116'")).scalar_one())
    require(Decimal(debit['balance_delta']) == -PAID_AMOUNT, 'Prior debit does not match.')
    cohort = connection.execute(text('''SELECT id,cost_price FROM account_items
        WHERE product_id=:p AND live_status='die' AND is_deleted=TRUE AND is_sold=FALSE
        AND order_item_id IS NULL AND sold_at IS NULL
        AND live_checked_at >= :start AND live_checked_at < :end
        AND NOT EXISTS (SELECT 1 FROM private_account_deliveries d WHERE d.account_item_id=account_items.id)
        ORDER BY id FOR UPDATE'''), {'p': PRODUCT_ID, 'start': datetime(2026,11,30,3,28),
                                    'end': datetime(2026,11,30,3,30)}).mappings().all()
    require(len(cohort) == RESTORE_COUNT, 'False-dead cohort changed; refusing partial correction.')
    accounts = connection.execute(text('''SELECT id,product_id,account_data,cost_price,is_sold,
        is_deleted,order_item_id,sold_at,live_status FROM account_items
        WHERE lower(btrim(split_part(account_data,'|',1)))=ANY(:keys) ORDER BY id FOR UPDATE'''), {'keys': keys}).mappings().all()
    counts = Counter(a['account_data'].split('|',1)[0].strip().lower() for a in accounts)
    require(len(accounts) == EXPORT_COUNT and set(counts) == set(keys) and all(n == 1 for n in counts.values()), 'Missing or ambiguous inventory identities.')
    require(all(a['product_id'] == PRODUCT_ID for a in accounts), 'Export contains another product.')
    prior = [a for a in accounts if a['is_sold'] or a['order_item_id'] or a['sold_at']]
    require(len(prior) == 1 and prior[0]['order_item_id'] == 196, 'Prior delivery differs from verified trial order.')
    owner = connection.execute(text('SELECT o.user_id FROM orders o JOIN order_items i ON i.order_id=o.id WHERE i.id=196')).scalar_one()
    require(owner == USER_ID, 'Trial delivery belongs to another customer.')
    require(connection.execute(text('SELECT count(*) FROM private_account_deliveries WHERE account_item_id=ANY(:ids)'),
                               {'ids': [a['id'] for a in accounts]}).scalar_one() == 0, 'Preexisting snapshot delivery evidence.')
    by_key = {a['account_data'].split('|',1)[0].strip().lower(): a for a in accounts}
    mismatches = [key for key,line in zip(keys,lines) if by_key[key]['account_data'] != line]
    require(len(mismatches) == 1 and by_key[mismatches[0]]['id'] == prior[0]['id'], 'Unexpected export content difference.')
    restored = connection.execute(text("UPDATE account_items SET is_deleted=FALSE,deleted_at=NULL,live_status='pending',live_checked_at=NULL WHERE id=ANY(:ids)"),
                                  {'ids': [a['id'] for a in cohort]}).rowcount
    require(restored == RESTORE_COUNT, 'Restore count mismatch.')
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    oid = connection.execute(text('''INSERT INTO orders(user_id,total_amount,status,discount_amount,is_preorder,created_at,updated_at)
        VALUES(:u,:total,'delivered',0,FALSE,:now,:now) RETURNING id'''), {'u': USER_ID, 'total': PAID_AMOUNT, 'now': now}).scalar_one()
    fresh = [a for a in accounts if a['id'] != prior[0]['id']]
    # Acquisition cost of the trial account is already recognized on its original order.
    cost_total = sum(Decimal(str(a['cost_price'])) for a in fresh)
    iid = connection.execute(text('''INSERT INTO order_items(order_id,product_id,product_name,quantity,price_at_purchase,cost_price,cost_snapshot,created_at)
        VALUES(:o,:p,:name,:qty,:price,:cost,TRUE,:now) RETURNING id'''),
        {'o': oid, 'p': PRODUCT_ID, 'name': product['name'], 'qty': EXPORT_COUNT,
         'price': PAID_AMOUNT/EXPORT_COUNT, 'cost': cost_total/EXPORT_COUNT, 'now': now}).scalar_one()
    changed = connection.execute(text('''UPDATE account_items SET is_sold=TRUE,sold_at=:now,is_deleted=FALSE,deleted_at=NULL
        WHERE id=ANY(:ids) AND is_sold=FALSE AND order_item_id IS NULL AND sold_at IS NULL'''),
        {'now': now, 'ids': [a['id'] for a in fresh]}).rowcount
    require(changed == len(fresh), 'Inventory ownership changed.')
    # Immutable snapshots preserve the supplied export and keep the trial order intact.
    connection.execute(text('''INSERT INTO private_account_deliveries(user_id,order_item_id,product_id,account_item_id,account_data,created_at)
        VALUES(:u,:i,:p,:a,:data,:now)'''),
        [{'u': USER_ID, 'i': iid, 'p': PRODUCT_ID, 'a': by_key[key]['id'], 'data': line, 'now': now} for key,line in zip(keys,lines)])
    connection.execute(text('INSERT INTO telegram_orders(order_id,telegram_id,created_at) VALUES(:o,:t,:now)'), {'o': oid, 't': TELEGRAM_ID, 'now': now})
    connection.execute(text('''UPDATE products SET stock=(SELECT count(*) FROM account_items
        WHERE product_id=:p AND is_deleted=FALSE AND is_sold=FALSE) WHERE id=:p'''), {'p': PRODUCT_ID})
    metadata = dict(export_sha256=digest, restored=restored, quantity=EXPORT_COUNT, prior_debit_audit_id=6902,
                    already_paid=str(PAID_AMOUNT), wallet_changed=False, preserved_trial_order=197,
                    new_inventory_claims=len(fresh), cost_total=str(cost_total))
    connection.execute(text('''INSERT INTO audit_logs(action,action_label,target_type,target_id,target_label,status,message,metadata_json,created_at)
        VALUES(:a,:label,'order',:o,:code,'success',:message,:meta,:now)'''),
        {'a': ACTION, 'label': 'Recover already-paid Hotmail export', 'o': str(oid), 'code': f'ORD-{oid:05d}',
         'message': 'Operator-requested false-dead recovery; prior wallet debit retained.', 'meta': json.dumps(metadata), 'now': now})
    result = verify(connection, oid, keys, lines, user['balance'])
    result.update(restored=restored, prior_trial_preserved=True, newly_claimed=len(fresh), already_applied=False)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply', action='store_true')
    parser.add_argument('--export', type=Path, default=ROOT/'8000 hotmail trust.txt')
    args = parser.parse_args()
    config = dotenv_values(ROOT/'.env')
    url, options = postgres_config(config['DATABASE_URL'])
    require(config.get('LOCAL_POSTGRES_ENABLED') == '1' and url.host == '127.0.0.1', 'Local database required.')
    engine = create_engine(url, **options)
    try:
        with engine.connect() as connection:
            transaction = connection.begin()
            try:
                connection.execute(text("SET LOCAL lock_timeout='5s'"))
                connection.execute(text("SET LOCAL statement_timeout='60s'"))
                result = run(connection, args.export)
                if args.apply:
                    transaction.commit()
                else:
                    transaction.rollback()
                result['committed'] = args.apply
                print(json.dumps(result, ensure_ascii=True, default=str))
            except BaseException:
                transaction.rollback()
                raise
    finally:
        engine.dispose()


if __name__ == '__main__':
    main()
