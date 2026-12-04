"""FIFO by supplier Unix timestamp; strip only timestamp from customer delivery."""
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import patch,Mock

import pytest

from tests.security_e2e_helpers import IsolatedShopApp,seed_user,seed_category_and_product
from utils.account_data import split_oauth_account_timestamp,without_oauth_timestamp

CLIENT='12345678-1234-1234-1234-123456789012'


def line(name,stamp=None):
    value=f'{name}@hotmail.com|fixture|refresh|{CLIENT}|recovery@example.test'
    return value if stamp is None else value+'|'+str(stamp)


@pytest.mark.parametrize('stamp',[1795930090,1795930090000])
def test_timestamp_is_metadata_and_recovery_email_is_preserved(stamp):
    clean,seconds=split_oauth_account_timestamp(line('mail',stamp))
    assert clean==line('mail') and seconds==1795930090


def test_non_timestamp_fields_and_original_format_are_unchanged():
    for value in [line('mail'),line('mail')+'|not-a-time',
                  'uid|fixture|1795930090','user@example.test|password|refresh|client|1795930090']:
        assert without_oauth_timestamp(value)==value


@pytest.mark.parametrize('preorder',[False,True])
def test_untimed_stock_first_then_timestamp_fifo_despite_previous_unknown(preorder):
    with IsolatedShopApp() as shop:
        from models import db,Product,AccountItem
        from api import get_accounts_for_sale,_take_available_accounts,account_age_hours
        product=seed_category_and_product(shop.app,stock_items=[
            line('newer',1795930341),line('no-time'),line('oldest',1795930029),line('middle',1795930090)])
        with shop.app.app_context():
            target=db.session.get(Product,product['product_id'])
            target.cat.check_oauth2_enabled=True
            oldest=AccountItem.query.filter_by(account_data=line('oldest',1795930029)).one()
            oldest.live_status='unknown'
            AccountItem.query.filter_by(account_data=line('no-time')).one().live_status='unknown'
            db.session.commit()
            checked=[]
            def check(lines):
                checked.extend(lines)
                return dict.fromkeys(range(len(lines)),'live')
            with patch('api.check_oauth2_accounts_live',side_effect=check):
                selected=(_take_available_accounts(target,None,2) if preorder else
                          get_accounts_for_sale(target,2)['accounts'])
            assert [a.account_data for a in selected]==[line('no-time'),line('oldest',1795930029)]
            assert checked==[line('no-time'),line('oldest',1795930029)]
            assert account_age_hours(line('oldest',1795930029)) is not None


def test_existing_normal_and_snapshot_deliveries_export_without_timestamp():
    with IsolatedShopApp(config_overrides={'WTF_CSRF_ENABLED':False}) as shop:
        from models import db,User,Order,OrderItem,AccountItem,PrivateAccountDelivery
        from telegram_bot.services import delivered_lines
        from telegram_bot.bot import cb_order_txt
        buyer=seed_user(shop.app,'time_buyer','time-buyer@example.test','Fixture123!')
        product=seed_category_and_product(shop.app,stock_items=[])
        with shop.app.app_context():
            order=Order(user_id=buyer['id'],status='delivered',total_amount=132)
            first=OrderItem(order=order,product_id=product['product_id'],product_name='Normal',quantity=1,price_at_purchase=66)
            second=OrderItem(order=order,product_id=product['product_id'],product_name='Snapshot',quantity=1,price_at_purchase=66)
            account=AccountItem(product_id=product['product_id'],account_data=line('normal',1795930029),order_item=first,is_sold=True)
            private=AccountItem(product_id=product['product_id'],account_data=line('snapshot',1795930090),is_sold=True)
            db.session.add_all([account,private,second]);db.session.flush()
            db.session.add(PrivateAccountDelivery(user_id=buyer['id'],order_item_id=second.id,
                product_id=product['product_id'],account_item_id=private.id,account_data=private.account_data))
            db.session.commit();oid=order.id
            expected=[line('normal'),line('snapshot')]
            assert delivered_lines(order)==expected
            assert first.delivered_account_lines==expected[:1]
            assert second.delivered_account_lines==expected[1:]
            user=db.session.get(User,buyer['id']);identity=user.get_id()
            ctx=SimpleNamespace(user=user,toast=Mock(),document=Mock())
            cb_order_txt(ctx,str(oid))
            assert ctx.document.call_args.args[1].decode().splitlines()==expected
            assert account.account_data.endswith('|1795930029')
            assert private.account_data.endswith('|1795930090')
        with shop.client.session_transaction() as session:session['_user_id']=identity;session['_fresh']=True
        response=shop.client.get(f'/orders/{oid}')
        assert response.status_code==200
        html=response.get_data(as_text=True)
        assert all(value in html for value in expected)
        assert '|1795930029' not in html and '|1795930090' not in html


def test_all_products_in_category_use_policy_with_order_check_disabled():
    with IsolatedShopApp() as shop:
        from models import db,Product
        from api import get_accounts_for_sale
        products=[seed_category_and_product(shop.app,cat_name='Outlook - Hotmail',prod_name=f'Mail {n}',stock_items=[
            line(f'newer{n}',1795930341),line(f'older{n}',1795930029),line(f'untimed{n}')]) for n in range(2)]
        with shop.app.app_context(),patch('api.check_oauth2_accounts_live') as checker:
            for n,product in enumerate(products):
                target=db.session.get(Product,product['product_id'])
                # Use the category FK even when the old denormalized label is missing/stale.
                target.category=None if n else 'Old category label'
                assert not target.cat.check_oauth2_enabled
                assert target.is_outlook_hotmail_inventory
                result=get_accounts_for_sale(target,2)
                assert result['success']
                assert [a.account_data for a in result['accounts']]==[line(f'untimed{n}'),line(f'older{n}',1795930029)]
            checker.assert_not_called()
