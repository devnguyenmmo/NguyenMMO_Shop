"""Vietnam midnight scheduling, independent switches and safe inventory writes."""
from datetime import datetime, timezone
from unittest.mock import patch

import pytest

from tests.security_e2e_helpers import IsolatedShopApp, seed_user, seed_category_and_product


@pytest.fixture
def shop():
    with IsolatedShopApp(config_overrides={'WTF_CSRF_ENABLED':False}) as isolated:
        admin = seed_user(isolated.app, 'night_admin', 'night@example.test', 'Fixture123!', role='admin')
        from models import db, User
        with isolated.app.app_context():
            identity = db.session.get(User,admin['id']).get_id()
        with isolated.client.session_transaction() as session:
            session['_user_id'],session['_fresh'] = identity,True
        yield isolated


@pytest.mark.parametrize('now,expected',[
    (datetime(2026,11,30,16,59,59),datetime(2026,11,30,17)),
    (datetime(2026,11,30,17),datetime(2026,12,1,17)),
    (datetime(2026,12,31,17,tzinfo=timezone.utc),datetime(2027,1,1,17)),
])
def test_next_midnight_uses_utc_plus_seven(now,expected):
    from services.email_inventory_checks import next_vietnam_midnight
    assert next_vietnam_midnight(now) == expected


def test_daily_and_order_switches_are_independent_and_admin_only(shop):
    from models import db,Category,User
    with shop.app.app_context():
        category = Category(name='Hotmail nightly modes')
        db.session.add(category);db.session.commit();cid=category.id
    # Walk all four combinations through the actual management endpoints.
    for per_order,daily in [(0,0),(1,0),(1,1),(0,1),(0,0)]:
        assert shop.client.post(f'/admin/categories/{cid}/toggle-oauth2-check',data={
            'check_oauth2_enabled':'1'} if per_order else {}).status_code == 302
        assert shop.client.post(f'/admin/categories/{cid}/toggle-oauth2-daily-check',data={
            'check_oauth2_daily_enabled':'1'} if daily else {}).status_code == 302
        with shop.app.app_context():
            category=db.session.get(Category,cid)
            assert category.check_oauth2_enabled == bool(per_order)
            assert category.check_oauth2_daily_enabled == bool(daily)
            assert bool(category.check_oauth2_daily_next_at) == bool(daily)
            if daily: assert category.check_oauth2_daily_next_at.hour == 17
    html = shop.client.get('/admin/catalog').get_data(as_text=True)
    assert 'OAuth2 theo đơn' in html and '00:00 VN' in html
    non_admin=seed_user(shop.app,'night_customer','customer@example.test','Fixture123!')
    with shop.app.app_context(): identity=db.session.get(User,non_admin['id']).get_id()
    with shop.client.session_transaction() as session: session['_user_id']=identity
    assert shop.client.post(f'/admin/categories/{cid}/toggle-oauth2-daily-check',data={'check_oauth2_daily_enabled':'1'}).status_code == 403


def seed_due_inventory(shop):
    from models import db,Product,AccountItem
    product=seed_category_and_product(shop.app,stock_items=[
        'live@example.test|pw|rt|cid','disabled@example.test|pw|rt|cid','uncertain@example.test|pw|rt|cid'])
    with shop.app.app_context():
        item=db.session.get(Product,product['product_id'])
        item.cat.check_oauth2_daily_enabled=True
        item.cat.check_oauth2_daily_next_at=datetime(2026,11,30,17)
        db.session.add_all([
            AccountItem(product_id=item.id,account_data='sold@example.test|pw|rt|cid',is_sold=True),
            AccountItem(product_id=item.id,account_data='deleted@example.test|pw|rt|cid',is_deleted=True),
        ])
        db.session.commit()
        return item.id,item.category_id


def test_midnight_runs_once_and_unknown_does_not_delete_inventory(shop):
    from models import db,Category,CategoryEmailCheckRun,Product,AccountItem
    from services.email_inventory_checks import run_due_email_inventory_checks
    pid,cid=seed_due_inventory(shop)
    def check(lines,**kwargs):
        assert len(lines)==3
        assert kwargs['max_workers']==500
        return {0:'live',1:'die',2:'unknown'}
    with shop.app.app_context(),patch('services.email_inventory_checks.check_oauth2_accounts_headless',side_effect=check) as checker:
        assert run_due_email_inventory_checks(datetime(2026,11,30,16,59,59)) == []
        assert len(run_due_email_inventory_checks(datetime(2026,11,30,17))) == 1
        assert run_due_email_inventory_checks(datetime(2026,11,30,17,0,15)) == []
        checker.assert_called_once()
        run=CategoryEmailCheckRun.query.one()
        assert str(run.run_date)=='2026-12-01' and run.status=='completed'
        assert (run.checked_count,run.live_count,run.die_count,run.unknown_count)==(3,1,1,1)
        rows={a.account_data.split('@')[0]:a for a in AccountItem.query.filter_by(product_id=pid)}
        assert rows['disabled'].is_deleted and rows['disabled'].live_status=='die'
        assert not rows['uncertain'].is_deleted and rows['uncertain'].live_checked_at is None
        assert rows['sold'].live_status=='pending' and rows['deleted'].live_status=='pending'
        assert db.session.get(Product,pid).stock==2
        # Even a stale/replayed schedule cannot create another run on the same VN day.
        db.session.get(Category,cid).check_oauth2_daily_next_at=datetime(2026,11,30,17)
        db.session.commit()
        assert run_due_email_inventory_checks(datetime(2026,11,30,18))==[]
        assert CategoryEmailCheckRun.query.count()==1


def test_sale_during_network_check_is_not_trashed_or_overwritten(shop):
    from models import db,AccountItem,CategoryEmailCheckRun
    from services.email_inventory_checks import run_due_email_inventory_checks
    pid,cid=seed_due_inventory(shop)
    def check(lines,**kwargs):
        account=AccountItem.query.filter_by(product_id=pid,account_data='live@example.test|pw|rt|cid').one()
        account.is_sold=True;db.session.commit()
        return dict.fromkeys(range(len(lines)),'die')
    with shop.app.app_context(),patch('services.email_inventory_checks.check_oauth2_accounts_headless',side_effect=check):
        run_due_email_inventory_checks(datetime(2026,11,30,17))
        account=AccountItem.query.filter_by(product_id=pid,account_data='live@example.test|pw|rt|cid').one()
        assert account.is_sold and not account.is_deleted and account.live_status=='pending'
        assert CategoryEmailCheckRun.query.one().skipped_count==1


def test_failed_daily_run_is_recorded_without_repeating_or_changing_inventory(shop):
    from models import AccountItem,CategoryEmailCheckRun
    from services.email_inventory_checks import run_due_email_inventory_checks
    pid,cid=seed_due_inventory(shop)
    with shop.app.app_context(),patch('services.email_inventory_checks.check_oauth2_accounts_headless',side_effect=RuntimeError('fixture')):
        run_due_email_inventory_checks(datetime(2026,11,30,17))
        assert CategoryEmailCheckRun.query.one().status=='failed'
        assert run_due_email_inventory_checks(datetime(2026,11,30,18))==[]
        assert AccountItem.query.filter_by(product_id=pid,is_deleted=False,is_sold=False).count()==3


def test_scheduler_obeys_background_flag_and_starts_once_per_app(shop):
    from services.email_inventory_checks import start_email_inventory_scheduler
    with patch.dict('os.environ',{'RUN_BACKGROUND_JOBS':'0'}):
        assert start_email_inventory_scheduler(shop.app) is None
    with patch.dict('os.environ',{'RUN_BACKGROUND_JOBS':'1'}),patch('threading.Thread.start') as start:
        thread=start_email_inventory_scheduler(shop.app)
        assert thread is start_email_inventory_scheduler(shop.app)
        start.assert_called_once()


def test_startup_migrates_existing_categories_without_enabling_or_changing_order_check(shop):
    from models import db,Category
    from tests.security_e2e_helpers import _load_shop_app_module
    with shop.app.app_context():
        category=Category(name='Existing Outlook',check_oauth2_enabled=True)
        db.session.add(category);db.session.commit();cid=category.id
        db.session.remove()
        with db.engine.begin() as connection:
            connection.execute(db.text('ALTER TABLE categories DROP COLUMN check_oauth2_daily_enabled'))
            connection.execute(db.text('ALTER TABLE categories DROP COLUMN check_oauth2_daily_next_at'))
        _load_shop_app_module().ensure_startup_columns(shop.app)
        category=db.session.get(Category,cid)
        assert category.check_oauth2_enabled and not category.check_oauth2_daily_enabled
        assert category.check_oauth2_daily_next_at is None


def test_new_delivery_and_edited_credentials_during_check_are_skipped(shop):
    from models import db,AccountItem,CategoryEmailCheckRun,Order,OrderItem,PrivateAccountDelivery
    from services.email_inventory_checks import run_due_email_inventory_checks
    pid,cid=seed_due_inventory(shop)
    buyer=seed_user(shop.app,'night_buyer','night-buyer@example.test','Fixture123!')
    def check(lines,**kwargs):
        accounts=AccountItem.query.filter_by(product_id=pid,is_sold=False,is_deleted=False).order_by(AccountItem.id).all()
        order=Order(user_id=buyer['id'],total_amount=66,status='delivered')
        item=OrderItem(order=order,product_id=pid,product_name='Mail fixture',quantity=1,price_at_purchase=66)
        db.session.add(item);db.session.flush()
        db.session.add(PrivateAccountDelivery(user_id=buyer['id'],product_id=pid,
            order_item_id=item.id,account_item_id=accounts[0].id,account_data=accounts[0].account_data))
        accounts[1].account_data='updated@example.test|pw|new-refresh|cid'
        db.session.commit()
        return dict.fromkeys(range(len(lines)),'die')
    with shop.app.app_context(),patch('services.email_inventory_checks.check_oauth2_accounts_headless',side_effect=check):
        run_due_email_inventory_checks(datetime(2026,11,30,17))
        accounts=AccountItem.query.filter_by(product_id=pid).order_by(AccountItem.id).all()
        assert not accounts[0].is_deleted and accounts[0].live_status=='pending'
        assert not accounts[1].is_deleted and accounts[1].account_data.startswith('updated@')
        run=CategoryEmailCheckRun.query.one()
        assert run.skipped_count==2 and run.checked_count==1 and run.die_count==1
