"""Admin inventory import and trash regressions with an isolated database."""
from datetime import datetime, timedelta
from unittest.mock import patch

import pytest

from tests.security_e2e_helpers import (
    IsolatedShopApp, get_csrf_token, login_web_user, seed_category_and_product, seed_user,
)


@pytest.fixture
def inventory():
    with IsolatedShopApp() as shop, patch(
        'requests.sessions.Session.request', side_effect=AssertionError('Unexpected outbound request'),
    ) as outbound:
        admin = seed_user(shop.app, 'inventory_admin', 'admin@example.test', 'InventoryTest123!', role='admin')
        product = seed_category_and_product(shop.app, stock_items=[])
        assert login_web_user(shop.client, admin['username'], admin['password']).status_code == 302
        yield shop, admin, product
        outbound.assert_not_called()


def _post_import(shop, product, url, name, lines):
    token = get_csrf_token(shop.client, url)
    assert token
    response = shop.client.post(url, data={
        'csrf_token': token, 'name': name, 'category_id': product['category_id'],
        'price': '100', 'cost_price': '15', 'accounts_text': '\n'.join(lines),
    }, follow_redirects=True)
    assert response.history and response.history[0].location.endswith('#products')
    assert response.status_code == 200
    return response.get_data(as_text=True)


@pytest.mark.parametrize('action', ['add', 'edit'])
def test_batch_accounts_all_persist_with_exact_status_counts(inventory, action):
    from models import AccountItem, AuditLog, Product

    shop, _, product = inventory
    lines = [f'item_{i}@example.test|fixture' for i in range(2230)]
    path = '/admin/products/add' if action == 'add' else f"/admin/products/edit/{product['product_id']}"
    with patch('routes.admin.check_accounts_live_and_classify') as check:
        html = _post_import(shop, product, path, f'Imported {action}', lines)
    check.assert_not_called()
    assert '2230 dòng: tạo mới 2230, dùng lại 0, bỏ qua 0' in html
    assert 'Kết quả kiểm tra:' not in html
    with shop.app.app_context():
        target = Product.query.filter_by(name=f'Imported {action}').one()
        assert target.stock == len(lines)
        rows = AccountItem.query.filter_by(product_id=target.id, is_deleted=False, live_status='pending')
        assert {acc.account_data for acc in rows} == set(lines)


def _add_delivery(user_id, product_id, account):
    from models import db, Order, OrderItem, PrivateAccountDelivery

    order = Order(user_id=user_id, total_amount=10, status='delivered')
    item = OrderItem(order=order, product_id=product_id, product_name='Test Prod', quantity=2, price_at_purchase=5)
    db.session.add(item)
    db.session.flush()
    db.session.add(PrivateAccountDelivery(
        user_id=user_id, product_id=product_id, order_item_id=item.id,
        account_item_id=account.id, account_data=account.account_data,
    ))
    return item


def test_duplicate_import_checks_all_matches_and_reports_reuse(inventory):
    from models import db, AccountItem, AuditLog, Product

    shop, admin, product = inventory
    target_id = product['product_id']
    source_id = seed_category_and_product(shop.app, prod_name='Source', stock_items=[])['product_id']
    with shop.app.app_context():
        first = AccountItem(product_id=target_id, account_data='dup@example.test|first')
        db.session.add(first)
        db.session.flush()
        delivered = AccountItem(product_id=source_id, account_data='dup@example.test|delivered', is_deleted=True)
        trashed = AccountItem(product_id=target_id, account_data='trash@example.test|old', is_deleted=True)
        moved = AccountItem(product_id=source_id, account_data='move@example.test|old')
        db.session.add_all([delivered, trashed, moved])
        db.session.flush()
        _add_delivery(admin['id'], source_id, delivered)
        db.session.get(Product, source_id).sync_stock()
        db.session.commit()
        first_id, delivered_id, trash_id, move_id = first.id, delivered.id, trashed.id, moved.id

    def classify(accounts, *, force):
        assert force
        assert {acc.account_data for acc in accounts} == {
            'trash@example.test|new', 'move@example.test|new', 'dup@other.example|fixture',
        }
        for acc in accounts:
            assert acc.product_id == target_id
            acc.live_status = 'unknown'
        return {'live': [], 'die': []}

    path = f'/admin/products/edit/{target_id}'
    with patch('routes.admin.check_accounts_live_and_classify', side_effect=classify), patch(
        'routes.admin.fulfill_preorders_for_product',
    ) as fulfill:
        html = _post_import(shop, product, path, 'Import duplicates', [
            'DUP@example.test|new', 'dup@example.test|again', 'trash@example.test|new',
            'move@example.test|new', 'dup@other.example|fixture', '|missing', '',
        ])
    fulfill.assert_not_called()
    assert '6 dòng: tạo mới 1, dùng lại 2, bỏ qua 3' in html
    assert 'Kết quả kiểm tra:' not in html
    assert 'khôi phục: 1; chuyển sản phẩm: 1' in html
    assert 'đã bán/giao ở sản phẩm' in html
    assert 'trùng trong danh sách vừa nhập' in html
    assert 'Bỏ qua 1 dòng thiếu email/UID' in html
    with shop.app.app_context():
        assert AccountItem.query.count() == 5
        assert db.session.get(AccountItem, first_id).account_data == 'dup@example.test|first'
        assert db.session.get(AccountItem, delivered_id).account_data == 'dup@example.test|delivered'
        assert db.session.get(AccountItem, trash_id).is_deleted is False
        assert db.session.get(AccountItem, move_id).product_id == target_id
        assert db.session.get(Product, source_id).stock == 0
        log = AuditLog.query.filter_by(action='account.create').one()
        assert '"reused": "2"' in log.metadata_json


def _seed_trash(shop, admin_id, product_id, count):
    from models import db, AccountItem, Product

    now = datetime.utcnow()
    old = now - timedelta(days=4)
    with shop.app.app_context():
        rows = [AccountItem(product_id=product_id, account_data=f'trash_{i}|fixture',
                            is_deleted=True, deleted_at=old) for i in range(count)]
        active = AccountItem(product_id=product_id, account_data='active|fixture')
        sold = AccountItem(product_id=product_id, account_data='sold|fixture', is_deleted=True, is_sold=True, deleted_at=old)
        linked = AccountItem(product_id=product_id, account_data='linked|fixture', is_deleted=True, deleted_at=old)
        snapshot = AccountItem(product_id=product_id, account_data='snapshot|fixture', is_deleted=True, deleted_at=old)
        dated = AccountItem(product_id=product_id, account_data='dated|fixture', is_deleted=True, sold_at=old, deleted_at=old)
        db.session.add_all(rows + [active, sold, linked, snapshot, dated])
        db.session.flush()
        item = _add_delivery(admin_id, product_id, snapshot)
        linked.order_item_id = item.id
        db.session.get(Product, product_id).sync_stock()
        db.session.commit()
        return {acc.id for acc in (active, sold, linked, snapshot, dated)}, item.id


def test_trash_pages_and_confirmed_delete_all(inventory):
    from models import db, AccountItem, OrderItem, Product

    shop, admin, product = inventory
    pid = product['product_id']
    kept, item_id = _seed_trash(shop, admin['id'], pid, 501)
    html = shop.client.get('/admin/catalog').get_data(as_text=True)
    assert 'Tổng 505 tài khoản trong thùng rác' in html
    assert 'trash_500|fixture' in html and 'trash_0|fixture' not in html
    assert 'trash_page=6&amp;trash_per_page=100#trash' in html
    last = shop.client.get('/admin/catalog?trash_page=999').get_data(as_text=True)
    assert 'Tổng 505 tài khoản trong thùng rác' in last
    assert '6/6' in last and 'trash_0|fixture' in last and 'trash_500|fixture' not in last

    url = '/admin/accounts/trash/delete-all'
    token = get_csrf_token(shop.client, '/admin/catalog')
    assert token
    assert shop.client.get(url).status_code == 405
    assert shop.client.post(url, data={'confirm_delete_all': '1'}).status_code == 400
    assert shop.client.post(url, data={'csrf_token': token}).location.endswith('#trash')
    anon = shop.app.test_client()
    anon_token = get_csrf_token(anon, '/auth/login')
    assert anon_token
    response = anon.post(url, data={'csrf_token': anon_token, 'confirm_delete_all': '1'})
    assert response.status_code == 302 and '/auth/login' in response.location
    user = seed_user(shop.app, 'inventory_user', 'user@example.test', 'InventoryTest123!')
    assert login_web_user(anon, user['username'], user['password']).status_code == 302
    user_token = get_csrf_token(anon)
    assert user_token
    assert anon.post(url, data={'csrf_token': user_token, 'confirm_delete_all': '1'}).status_code == 403
    with shop.app.app_context():
        assert AccountItem.query.count() == 506

    response = shop.client.post(url, data={'csrf_token': token, 'confirm_delete_all': '1'}, follow_redirects=True)
    assert response.history[0].location.endswith('#trash')
    assert 'Đã xóa vĩnh viễn 501 tài khoản' in response.get_data(as_text=True)
    with shop.app.app_context():
        assert {acc.id for acc in AccountItem.query.all()} == kept
        assert db.session.get(OrderItem, item_id).delivered_qty == 2
        assert db.session.get(Product, pid).stock == 1


def test_selected_permanent_delete_preserves_order_history(inventory):
    from models import db, AccountItem, OrderItem

    shop, admin, product = inventory
    pid = product['product_id']
    kept, item_id = _seed_trash(shop, admin['id'], pid, 1)
    token = get_csrf_token(shop.client, '/admin/catalog')
    assert token
    with shop.app.app_context():
        snapshot_id = AccountItem.query.filter_by(account_data='snapshot|fixture').one().id
        eligible_id = AccountItem.query.filter_by(account_data='trash_0|fixture').one().id
    base = f'/admin/products/{pid}/accounts'
    data = {'csrf_token': token, 'account_ids': [eligible_id, snapshot_id]}
    assert shop.client.post(f'{base}/permanent-delete/{snapshot_id}', data=data).status_code == 302
    assert shop.client.post(f'{base}/bulk-permanent-delete', data=data).status_code == 302
    with shop.app.app_context():
        assert {acc.id for acc in AccountItem.query.all()} == kept | {eligible_id}
    response = shop.client.post('/admin/accounts/bulk-permanent-delete', data=data)
    assert response.location.endswith('#trash')
    with shop.app.app_context():
        assert {acc.id for acc in AccountItem.query.all()} == kept
        assert db.session.get(OrderItem, item_id).delivered_qty == 2


def test_purge_keeps_recent_undated_and_delivered_trash(inventory):
    from api import purge_expired_trashed_accounts
    from models import db, AccountItem

    shop, admin, product = inventory
    pid = product['product_id']
    kept, _ = _seed_trash(shop, admin['id'], pid, 1)
    with shop.app.app_context():
        recent = AccountItem(product_id=pid, account_data='recent|fixture', is_deleted=True,
                             deleted_at=datetime.utcnow() - timedelta(days=2))
        undated = AccountItem(product_id=pid, account_data='undated|fixture', is_deleted=True)
        db.session.add_all([recent, undated])
        db.session.commit()
        kept.update((recent.id, undated.id))
        assert purge_expired_trashed_accounts() == 1
        assert {acc.id for acc in AccountItem.query.all()} == kept
        assert undated.deleted_at is not None
        assert purge_expired_trashed_accounts() == 0


def test_uid_matching_batches_and_tie_breaks_without_full_scan(inventory):
    from models import AccountItem, Product, db
    from routes.admin import _filter_new_accounts_by_uid

    shop, _, product = inventory
    other = seed_category_and_product(shop.app, prod_name='Other', stock_items=[])
    with shop.app.app_context():
        current = AccountItem(product_id=product['product_id'], account_data='tie@example.test|current')
        other_row = AccountItem(product_id=other['product_id'], account_data='tie@example.test|other')
        db.session.add_all([current, other_row])
        db.session.commit()
        from sqlalchemy import event
        statements = []
        def record(conn, cursor, statement, parameters, context, many):
            if 'FROM account_items' in statement and ' IN (' in statement:
                statements.append((statement, len(parameters)))
        event.listen(db.engine, 'before_cursor_execute', record)
        try:
            accepted, duplicates, reuse = _filter_new_accounts_by_uid(
                '\n'.join([f'new{i}@example.test|x' for i in range(1001)] + ['TIE@example.test|replacement']),
                current_product_id=product['product_id'],
            )
        finally:
            event.remove(db.engine, 'before_cursor_execute', record)
        assert len(accepted) == 1001
        assert len(statements) == 3
        assert all(size <= 510 for _, size in statements)
        assert all('WHERE' in query and 'lower(' in query for query, _ in statements)
        assert not duplicates
        assert [item['id'] for item in reuse] == [current.id]


def test_restore_clears_only_stale_dead_cache(inventory):
    from datetime import datetime
    from models import AccountItem, db
    from routes.admin import _restore_account

    shop, _, product = inventory
    with shop.app.app_context():
        dead = AccountItem(product_id=product['product_id'], account_data='dead|x', is_deleted=True,
                           live_status='die', live_checked_at=datetime.utcnow())
        live = AccountItem(product_id=product['product_id'], account_data='live|x', is_deleted=True,
                           live_status='live', live_checked_at=datetime.utcnow())
        db.session.add_all([dead, live])
        db.session.flush()
        dead_checked, live_checked = dead.live_checked_at, live.live_checked_at
        _restore_account(dead)
        _restore_account(live)
        assert (dead.is_deleted, dead.live_status, dead.live_checked_at) == (False, 'pending', None)
        assert (live.is_deleted, live.live_status, live.live_checked_at) == (False, 'live', live_checked)


def test_direct_import_handles_eight_thousand_rows(inventory):
    from models import AccountItem, Product, db
    from routes.admin import _import_product_accounts

    shop, _, product = inventory
    lines = '\n'.join(f'batch_{i}@example.test|fixture' for i in range(8000))
    with shop.app.app_context():
        target = db.session.get(Product, product['product_id'])
        stats, duplicates = _import_product_accounts(target, lines, 15)
        db.session.commit()
        assert stats['inserted'] == 8000
        assert stats['reused'] == 0
        assert not duplicates
        assert AccountItem.query.filter_by(product_id=target.id, is_deleted=False, is_sold=False).count() == 8000


def test_api_import_does_not_wait_for_checks_or_preorders(inventory):
    from models import AccountItem
    shop, _, product = inventory
    token = get_csrf_token(shop.client, '/admin/catalog')
    with patch('api.check_accounts_live_and_classify') as check, patch('api.fulfill_preorders_for_product') as fulfill:
        response = shop.client.post(f"/api/products/{product['product_id']}/accounts",
            json={'accounts': 'first@example.test|fixture\nsecond@example.test|fixture'},
            headers={'X-CSRFToken': token})
    assert response.status_code == 201, response.get_json()
    check.assert_not_called()
    fulfill.assert_not_called()
    with shop.app.app_context():
        assert AccountItem.query.filter_by(product_id=product['product_id'], live_status='pending').count() == 2


def test_large_hotmail_import_has_bounded_editor_and_complete_inventory_ids(inventory):
    """Import >10k lines, render 50 rows, and retain whole-inventory checks."""
    from models import db,Product,AccountItem
    from html.parser import HTMLParser
    from pathlib import Path
    import re
    import subprocess
    shop,_,product=inventory
    pid=product['product_id']
    with shop.app.app_context():
        target=db.session.get(Product,pid)
        target.category='Hotmail - Outlook'
        target.cat.name='Hotmail - Outlook'
        target.cat.check_oauth2_enabled=True
        db.session.commit()
    lines=[f'large{i}@example.test|fixture|'+('r'*700)+
           '|12345678-1234-1234-1234-123456789012|recovery@example.test|1795930090' for i in range(20001)]
    path=f'/admin/products/edit/{pid}'
    with patch('routes.admin.check_accounts_oauth2_and_classify') as checker:
        _post_import(shop,product,path,'Large Hotmail',lines)
        checker.assert_not_called()
    with shop.app.app_context():
        assert AccountItem.query.filter_by(product_id=pid).count()==20001
        assert db.session.get(Product,pid).stock==20001
    response=shop.client.get(path)
    assert response.status_code==200 and len(response.data)<400000
    html=response.get_data(as_text=True)
    class Rows(HTMLParser):
        def __init__(self):super().__init__();self.ids=[]
        def handle_starttag(self,tag,attrs):
            fields=dict(attrs)
            if 'data-account-id' in fields:self.ids.append(int(fields['data-account-id']))
    first=Rows();first.feed(html)
    assert len(first.ids)==50
    second=Rows();second.feed(shop.client.get(path+'?accounts_page=2').get_data(as_text=True))
    assert len(second.ids)==50 and not set(first.ids)&set(second.ids)
    capped=Rows();capped.feed(shop.client.get(path+'?accounts_per_page=100000').get_data(as_text=True))
    assert len(capped.ids)==50
    found=[];cursor=0
    while cursor is not None:
        result=shop.client.get(f'/admin/products/{pid}/accounts/ids?after_id={cursor}')
        assert result.status_code==200 and result.headers['Cache-Control']=='no-store'
        assert 'fixture' not in result.get_data(as_text=True)
        batch=result.get_json();assert len(batch['ids'])<=5000
        found.extend(batch['ids']);cursor=batch['next_cursor']
    assert len(found)==len(set(found))==20001
    script=re.search(r"<script>\s*(document.addEventListener\('DOMContentLoaded',[\s\S]*?)</script>",html).group(1)
    checked=subprocess.run(['node',str(Path(__file__).with_name('test_admin_inventory_ui.js'))],
        input=script,text=True,encoding='utf-8',capture_output=True,timeout=30)
    assert checked.returncode==0,checked.stdout+checked.stderr


def test_inventory_id_cursor_does_not_expose_other_products_or_customer_access(inventory):
    from models import db,User
    shop,_,product=inventory
    other=seed_category_and_product(shop.app,prod_name='Other IDs',stock_items=['other@example.test|fixture'])
    pid=product['product_id']
    response=shop.client.get(f'/admin/products/{pid}/accounts/ids')
    assert response.get_json()=={'ids':[],'next_cursor':None}
    buyer=seed_user(shop.app,'inventory_buyer','inventory-buyer@example.test','Fixture123!')
    with shop.app.app_context():identity=db.session.get(User,buyer['id']).get_id()
    with shop.client.session_transaction() as session:session['_user_id']=identity;session['_fresh']=True
    assert shop.client.get(f"/admin/products/{other['product_id']}/accounts/ids").status_code==403


def test_small_import_batches_require_csrf_and_reuse_accounts_without_duplicates(inventory):
    from models import AccountItem,db,Product
    shop,_,product=inventory
    pid=product['product_id'];path=f'/admin/products/{pid}/accounts/import-batch'
    line='batch@example.test|fixture|refresh|12345678-1234-1234-1234-123456789012|recovery@example.test|1795930090'
    assert shop.client.post(path,json={'accounts_text':line}).status_code==400
    token=get_csrf_token(shop.client,'/admin/catalog');headers={'X-CSRFToken':token}
    with patch('routes.admin.check_accounts_live_and_classify') as check:
        first=shop.client.post(path,json={'accounts_text':line+'\n'+line},headers=headers)
        again=shop.client.post(path,json={'accounts_text':line+'\n'+line},headers=headers)
        check.assert_not_called()
    assert first.status_code==again.status_code==200
    assert first.get_json()['stats']['inserted']==1
    assert again.get_json()['stats']['inserted']==0 and again.get_json()['stats']['reused']==1
    for raw in ['x\n'*1001,'x'*(512*1024+1)]:
        assert shop.client.post(path,json={'accounts_text':raw},headers=headers).status_code==413
    with shop.app.app_context():
        assert AccountItem.query.filter_by(product_id=pid).one().account_data==line
        assert db.session.get(Product,pid).stock==1


def test_product_settings_can_be_saved_separately_from_large_browser_import(inventory):
    shop,_,product=inventory
    path=f"/admin/products/edit/{product['product_id']}"
    token=get_csrf_token(shop.client,path)
    headers={'Accept':'application/json','X-CSRFToken':token}
    response=shop.client.post(path,data={'csrf_token':token,'name':'Settings saved','category_id':product['category_id'],
        'price':'100','cost_price':'15','accounts_text':''},headers=headers)
    assert response.status_code==200 and response.get_json()['success']
    invalid=shop.client.post(path,data={'csrf_token':token,'name':'','category_id':product['category_id'],'price':'0'},headers=headers)
    assert invalid.status_code==400 and not invalid.get_json()['success']


def test_import_batches_notify_telegram_only_for_committed_stock_increases(inventory):
    from types import SimpleNamespace
    from unittest.mock import Mock
    from models import AccountItem, Product, db

    shop, _, product = inventory
    pid = product['product_id']
    path = f'/admin/products/{pid}/accounts/import-batch'
    token = get_csrf_token(shop.client, '/admin/catalog')
    headers = {'X-CSRFToken': token}
    bot = SimpleNamespace(
        app=shop.app, _stop=False, client=Mock(), pool=Mock(),
        token='123456:TESTTOKEN', username='test_bot', speed_report=lambda: None,
    )
    bot.pool.submit.side_effect = lambda fn, *args: fn(*args)
    first_lines = '\n'.join(f'notice{i}@example.test|fixture' for i in range(1000))
    second_lines = 'notice999@example.test|fixture\nnotice1000@example.test|fixture'

    with patch('telegram_bot.get_bot', return_value=bot), \
            patch('telegram_bot.services.broadcast_targets', return_value=[990001]), \
            patch('telegram_bot.services.admin_ids', return_value=set()):
        # The browser sends separate requests once an upload exceeds 1,000 rows.
        first = shop.client.post(path, json={'accounts_text': first_lines}, headers=headers)
        second = shop.client.post(path, json={'accounts_text': second_lines}, headers=headers)
        assert first.status_code == second.status_code == 200
        assert first.get_json()['stats']['added'] == 1000
        assert second.get_json()['stats']['added'] == 1
        assert bot.client.call.call_count == 2
        for sent, added in zip(bot.client.call.call_args_list, (1000, 1)):
            assert sent.args == ('sendMessage',)
            assert sent.kwargs['chat_id'] == 990001
            assert sent.kwargs['text'].startswith(f'Vừa thêm {added} sản phẩm ')
            assert sent.kwargs['reply_markup']['inline_keyboard'][0][0]['callback_data'] == f'prod:{pid}'

        # Retrying a saved chunk must not announce the same stock again.
        replay = shop.client.post(path, json={'accounts_text': second_lines}, headers=headers)
        assert replay.status_code == 200 and replay.get_json()['stats']['added'] == 0
        assert bot.client.call.call_count == 2
        rejected = shop.client.post(path, json={'accounts_text': 'new|fixture\n' * 1001}, headers=headers)
        assert rejected.status_code == 413
        with patch('routes.admin._import_product_accounts', side_effect=RuntimeError('fixture failure')):
            failed = shop.client.post(path, json={'accounts_text': 'failed|fixture'}, headers=headers)
        assert failed.status_code == 500
        assert bot.client.call.call_count == 2

        # Notification failure must not roll back an already saved import.
        with patch('telegram_bot.services.notify_product_restocked', side_effect=RuntimeError('fixture Telegram failure')):
            saved = shop.client.post(path, json={'accounts_text': 'notice1001@example.test|fixture'}, headers=headers)
        assert saved.status_code == 200
        with shop.app.app_context():
            assert AccountItem.query.filter_by(product_id=pid).count() == 1002
            assert db.session.get(Product, pid).stock == 1002


def test_chunked_import_session_notifies_telegram_once_with_total(inventory):
    import time
    from types import SimpleNamespace
    from unittest.mock import Mock
    from models import Product, db

    shop, _, product = inventory
    pid = product['product_id']
    path = f'/admin/products/{pid}/accounts/import-batch'
    token = get_csrf_token(shop.client, '/admin/catalog')
    headers = {'X-CSRFToken': token}
    bot = SimpleNamespace(
        app=shop.app, _stop=False, client=Mock(), pool=Mock(),
        token='123456:TESTTOKEN', username='test_bot', speed_report=lambda: None,
    )
    bot.pool.submit.side_effect = lambda fn, *args: fn(*args)

    def _chunk(prefix, count):
        return '\n'.join(f'{prefix}_{i}@example.test|fixture' for i in range(count))

    with patch('telegram_bot.get_bot', return_value=bot), \
            patch('telegram_bot.services.broadcast_targets', return_value=[990002]), \
            patch('telegram_bot.services.admin_ids', return_value=set()):
        # 1) 4-chunk upload (888 + 891 + 890 + 522 = 3191): MUST send only ONE Telegram message at the end.
        sid = 'sess-4k-hotmail'
        for idx, (prefix, cnt, is_final) in enumerate([
            ('b1', 888, False),
            ('b2', 891, False),
            ('b3', 890, False),
            ('b4', 522, True),
        ]):
            resp = shop.client.post(path, json={
                'accounts_text': _chunk(prefix, cnt),
                'batch_session_id': sid,
                'is_final': is_final,
            }, headers=headers)
            assert resp.status_code == 200
            body = resp.get_json()
            assert body['stats']['added'] == cnt
            if not is_final:
                assert body['notified'] is False
                assert bot.client.call.call_count == 0
            else:
                assert body['notified'] is True
                assert body['session_added'] == 3191
        assert bot.client.call.call_count == 1
        sent = bot.client.call.call_args_list[0]
        assert sent.kwargs['chat_id'] == 990002
        assert sent.kwargs['text'].startswith('Vừa thêm 3191 sản phẩm ')

        # Replay of last chunk with same session id adds 0 and sends NO duplicate message.
        replay = shop.client.post(path, json={
            'accounts_text': _chunk('b4', 522),
            'batch_session_id': sid,
            'is_final': True,
        }, headers=headers)
        assert replay.status_code == 200 and replay.get_json()['notified'] is False
        assert bot.client.call.call_count == 1

        # 2) Final chunk has 0 new lines (all duplicates) -> still notifies once for chunk 1's committed count.
        sid2 = 'sess-final-dup'
        r1 = shop.client.post(path, json={
            'accounts_text': _chunk('c1', 5), 'batch_session_id': sid2, 'is_final': False,
        }, headers=headers)
        r2 = shop.client.post(path, json={
            'accounts_text': _chunk('c1', 5), 'batch_session_id': sid2, 'is_final': True,
        }, headers=headers)
        assert r1.status_code == r2.status_code == 200
        assert r2.get_json()['session_added'] == 5 and r2.get_json()['notified'] is True
        assert bot.client.call.call_count == 2
        assert bot.client.call.call_args_list[1].kwargs['text'].startswith('Vừa thêm 5 sản phẩm ')

        # 3) Partial failure + finalize_only notifies once for the committed subtotal.
        sid3 = 'sess-partial'
        p1 = shop.client.post(path, json={
            'accounts_text': _chunk('p1', 7), 'batch_session_id': sid3, 'is_final': False,
        }, headers=headers)
        assert p1.status_code == 200 and bot.client.call.call_count == 2
        fin = shop.client.post(path, json={
            'batch_session_id': sid3, 'finalize_only': True,
        }, headers=headers)
        assert fin.status_code == 200 and fin.get_json()['session_added'] == 7
        assert bot.client.call.call_count == 3
        assert bot.client.call.call_args_list[2].kwargs['text'].startswith('Vừa thêm 7 sản phẩm ')

        # 4) Fallback timer fires once if client disconnects without finalizing.
        old_fallback = shop.app.config.get('IMPORT_BATCH_NOTIFY_FALLBACK_SECONDS')
        shop.app.config['IMPORT_BATCH_NOTIFY_FALLBACK_SECONDS'] = 0.08
        try:
            d1 = shop.client.post(path, json={
                'accounts_text': _chunk('d1', 4), 'batch_session_id': 'sess-drop', 'is_final': False,
            }, headers=headers)
            assert d1.status_code == 200 and bot.client.call.call_count == 3
            time.sleep(0.25)
            assert bot.client.call.call_count == 4
            assert bot.client.call.call_args_list[3].kwargs['text'].startswith('Vừa thêm 4 sản phẩm ')
        finally:
            if old_fallback is None:
                shop.app.config.pop('IMPORT_BATCH_NOTIFY_FALLBACK_SECONDS', None)
            else:
                shop.app.config['IMPORT_BATCH_NOTIFY_FALLBACK_SECONDS'] = old_fallback

        with shop.app.app_context():
            assert db.session.get(Product, pid).stock == 3191 + 5 + 7 + 4


def test_admin_only_test_notification_never_sends_to_customers(inventory):
    from types import SimpleNamespace
    from unittest.mock import Mock
    from models import Product, db

    shop, _, product = inventory
    pid = product['product_id']
    path = f'/admin/products/{pid}/accounts/import-batch'
    token = get_csrf_token(shop.client, '/admin/catalog')
    headers = {'X-CSRFToken': token}
    bot = SimpleNamespace(
        app=shop.app, _stop=False, client=Mock(), pool=Mock(),
        token='123456:TESTTOKEN', username='test_bot', speed_report=lambda: None,
    )
    bot.pool.submit.side_effect = lambda fn, *args: fn(*args)

    with patch('telegram_bot.get_bot', return_value=bot), \
            patch('telegram_bot._state', {'bot': bot}), \
            patch('telegram_bot.services.broadcast_targets', return_value=[990001, 990002]), \
            patch('telegram_bot.services.admin_ids', return_value={777001}):
        # 1) Chunked batch import with admin_only=True -> sends ONCE with combined total ONLY to admin 777001.
        r1 = shop.client.post(path, json={
            'accounts_text': 'adm1@example.test|p\nadm2@example.test|p',
            'batch_session_id': 'sess-admin-test',
            'is_final': False,
            'admin_only': True,
        }, headers=headers)
        r2 = shop.client.post(path, json={
            'accounts_text': 'adm3@example.test|p',
            'batch_session_id': 'sess-admin-test',
            'is_final': True,
            'admin_only': True,
        }, headers=headers)
        assert r1.status_code == r2.status_code == 200
        assert bot.client.call.call_count == 1
        sent = bot.client.call.call_args_list[0]
        assert sent.kwargs['chat_id'] == 777001
        assert sent.kwargs['text'].startswith('Vừa thêm 3 sản phẩm ')

        # 2) Edit product form with notify_telegram_admin_only=1 -> sends ONLY to admin 777001.
        edit_path = f'/admin/products/edit/{pid}'
        edit_csrf = get_csrf_token(shop.client, edit_path)
        res_edit = shop.client.post(edit_path, data={
            'csrf_token': edit_csrf,
            'name': product['product_name'],
            'category_id': product['category_id'],
            'price': '100',
            'cost_price': '15',
            'accounts_text': 'adm4@example.test|p\nadm5@example.test|p',
            'notify_telegram_admin_only': '1',
        }, headers={'Accept': 'application/json', 'X-CSRFToken': edit_csrf})
        assert res_edit.status_code == 200
        assert bot.client.call.call_count == 2
        sent2 = bot.client.call.call_args_list[1]
        assert sent2.kwargs['chat_id'] == 777001
        assert sent2.kwargs['text'].startswith('Vừa thêm 2 sản phẩm ')

        # 3) /telegram/admin restock_test button sends ONLY to admin without modifying stock.
        with shop.app.app_context():
            stock_before = db.session.get(Product, pid).stock
        tg_csrf = get_csrf_token(shop.client, '/telegram/admin')
        res_test = shop.client.post('/telegram/admin', data={
            'csrf_token': tg_csrf,
            'form': 'restock_test',
            'test_product_id': str(pid),
            'test_added_count': '4000',
        })
        assert res_test.status_code == 200
        assert bot.client.call.call_count == 3
        sent3 = bot.client.call.call_args_list[2]
        assert sent3.kwargs['chat_id'] == 777001
        assert sent3.kwargs['text'].startswith('Vừa thêm 4000 sản phẩm ')
        with shop.app.app_context():
            assert db.session.get(Product, pid).stock == stock_before

        # 4) /telegram/admin daily test_admin sends ONLY to admin 777001.
        res_daily_test = shop.client.post('/telegram/admin', data={
            'csrf_token': tg_csrf,
            'form': 'daily',
            'daily_action': 'test_admin',
            'daily_text': 'Test thông báo ngày mới',
            'pids': [str(pid)],
        })
        assert res_daily_test.status_code == 200
        assert bot.client.call.call_count == 5

        # Customers 990001 and 990002 NEVER received any message across all admin-only tests.
        sent_chat_ids = {call.kwargs['chat_id'] for call in bot.client.call.call_args_list}
        assert sent_chat_ids == {777001}

        # 5) skip_telegram_notify=1 (edit form) & skip_notify=True (chunked batch) send ZERO Telegram messages.
        count_before = bot.client.call.call_count
        res_skip_form = shop.client.post(edit_path, data={
            'csrf_token': edit_csrf,
            'name': product['product_name'],
            'category_id': product['category_id'],
            'price': '100',
            'cost_price': '15',
            'accounts_text': 'silent1@example.test|p',
            'skip_telegram_notify': '1',
        }, headers={'Accept': 'application/json', 'X-CSRFToken': edit_csrf})
        assert res_skip_form.status_code == 200
        s1 = shop.client.post(path, json={
            'accounts_text': 'silent2@example.test|p',
            'batch_session_id': 'sess-silent',
            'is_final': False,
            'skip_notify': True,
        }, headers=headers)
        s2 = shop.client.post(path, json={
            'accounts_text': 'silent3@example.test|p',
            'batch_session_id': 'sess-silent',
            'is_final': True,
            'skip_notify': True,
        }, headers=headers)
        assert s1.status_code == s2.status_code == 200
        assert s2.get_json()['notified'] is False
        assert bot.client.call.call_count == count_before


def test_export_telegram_admin_and_purge_clears_dedup_and_preserves_sold(inventory):
    from types import SimpleNamespace
    from unittest.mock import Mock
    from models import AccountItem, Product, db

    shop, _, product = inventory
    pid = product['product_id']
    export_path = f'/admin/products/{pid}/accounts/export-telegram-purge'
    import_path = f'/admin/products/{pid}/accounts/import-batch'
    token = get_csrf_token(shop.client, f'/admin/products/edit/{pid}')

    with shop.app.app_context():
        db.session.add_all([
            AccountItem(product_id=pid, account_data='keep_sold@example.test|p', is_sold=True),
            AccountItem(product_id=pid, account_data='exp1@example.test|p1'),
            AccountItem(product_id=pid, account_data='exp2@example.test|p2'),
            AccountItem(product_id=pid, account_data='exp3@example.test|p3'),
        ])
        db.session.get(Product, pid).sync_stock()
        db.session.commit()

    bot = SimpleNamespace(
        app=shop.app, _stop=False, client=Mock(), pool=Mock(),
        token='123456:TESTTOKEN', username='test_bot', speed_report=lambda: None,
    )

    with patch('telegram_bot.get_bot', return_value=bot), \
            patch('telegram_bot.services.broadcast_targets', return_value=[990001]), \
            patch('telegram_bot.services.admin_ids', return_value={777001}):
        # 1) If Telegram send_document fails -> MUST NOT delete anything from web!
        bot.client.send_document.return_value = False
        r_fail = shop.client.post(export_path, data={'csrf_token': token}, follow_redirects=False)
        assert r_fail.status_code == 302
        with shop.app.app_context():
            assert AccountItem.query.filter_by(product_id=pid, is_sold=False).count() == 3
            assert db.session.get(Product, pid).stock == 3

        # 2) When Telegram send_document succeeds -> sends .txt ONLY to admin, hard-deletes unsold, keeps sold.
        bot.client.send_document.reset_mock()
        bot.client.send_document.return_value = True
        r_ok = shop.client.post(export_path, data={'csrf_token': token}, follow_redirects=False)
        assert r_ok.status_code == 302
        assert bot.client.send_document.call_count == 1
        cid, fname, content = bot.client.send_document.call_args.args[:3]
        assert cid == 777001
        assert fname.endswith('.txt')
        assert content.decode('utf-8').splitlines() == [
            'exp1@example.test|p1',
            'exp2@example.test|p2',
            'exp3@example.test|p3',
        ]
        with shop.app.app_context():
            assert AccountItem.query.filter_by(product_id=pid, is_sold=False).count() == 0
            assert AccountItem.query.filter_by(product_id=pid, is_sold=True).count() == 1
            assert db.session.get(Product, pid).stock == 0

        # 3) Re-uploading the filtered accounts succeeds as brand-new inserts (dedup cleared!).
        reupload = shop.client.post(
            import_path,
            json={
                'accounts_text': 'exp1@example.test|p1\nexp3@example.test|p3',
                'admin_only': True,
            },
            headers={'X-CSRFToken': token},
        )
        assert reupload.status_code == 200
        stats = reupload.get_json()['stats']
        assert stats['inserted'] == 2
        assert stats['reused'] == 0
        assert stats['skipped'] == 0
        with shop.app.app_context():
            assert db.session.get(Product, pid).stock == 2



