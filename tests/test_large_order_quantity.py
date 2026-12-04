"""Large checkout quantities must use the same limit across every sales channel."""
from types import SimpleNamespace
from unittest.mock import Mock,patch

import pytest

from tests.security_e2e_helpers import IsolatedShopApp,seed_user,seed_category_and_product
from utils.order_limits import MAX_ORDER_QUANTITY,parse_order_quantity
from telegram_bot import services as telegram_services


@pytest.mark.parametrize('value',[1,10784,19000,50000,'10784','50000'])
def test_valid_order_quantity(value):
    assert parse_order_quantity(value)==int(value)


@pytest.mark.parametrize('value',[0,-1,50001,True,1.5,'1.5','1e4','9'*5000,None,'²'])
def test_invalid_order_quantity(value):
    assert parse_order_quantity(value) is None


@pytest.mark.parametrize('channel',['telegram','api','web'])
def test_10784_of_19000_accounts_are_delivered_and_debited_once(channel):
    with IsolatedShopApp(config_overrides={'WTF_CSRF_ENABLED':False}) as shop:
        from models import db,User,Product,AccountItem,Order,OrderItem
        buyer=seed_user(shop.app,'large_buyer','large-buyer@example.test','Fixture123!',balance=100000)
        product=seed_category_and_product(shop.app,cat_name='Hotmail Outlook',stock_items=[],price=1)
        pid=product['product_id']
        with shop.app.app_context():
            db.session.execute(db.insert(AccountItem),[dict(product_id=pid,account_data=f'fixture{i}|password') for i in range(19000)])
            db.session.get(Product,pid).sync_stock();db.session.commit()
            identity=db.session.get(User,buyer['id']).get_id()
        with shop.client.session_transaction() as session:session['_user_id']=identity;session['_fresh']=True
        if channel=='telegram':
            from telegram_bot.bot import st_qty,cb_pay
            with shop.app.app_context():
                user=db.session.get(User,buyer['id'])
                ctx=SimpleNamespace(user=user,sess={'data':{'pid':pid}},tg={'id':987654321},
                    say=Mock(),show=Mock(),toast=Mock(),document=Mock(),clear_state=Mock(),set_state=Mock())
                st_qty(ctx,'10784')
                assert '10784' in ctx.say.call_args.args[0] and 'Xác nhận' in ctx.say.call_args.args[0]
                assert Order.query.count()==0 and user.balance==100000
                cb_pay(ctx,str(pid),'10784')
                ctx.document.assert_called_once()
                assert len(ctx.document.call_args.args[1].decode().splitlines())==10784
        elif channel=='api':
            response=shop.client.post('/api/orders',json={'product_id':pid,'quantity':10784})
            assert response.status_code==201,response.get_json()
            assert len(response.get_json()['data']['accounts'])==10784
        else:
            response=shop.client.post(f'/products/{pid}/buy',data={'quantity':'10784'})
            assert response.status_code==302 and '/orders/' in response.location
        with shop.app.app_context():
            assert Order.query.count()==1
            assert OrderItem.query.one().quantity==10784
            assert db.session.get(User,buyer['id']).balance==100000-10784
            assert AccountItem.query.filter_by(product_id=pid,is_sold=True).count()==10784
            assert db.session.get(Product,pid).stock==19000-10784


def test_max_boundary_and_rejections_do_not_charge_or_create_orders():
    with IsolatedShopApp(config_overrides={'WTF_CSRF_ENABLED':False}) as shop:
        from models import db,User,Order,AccountItem
        from forms import BuyProductForm
        buyer=seed_user(shop.app,'limit_buyer','limit-buyer@example.test','Fixture123!',balance=100000)
        product=seed_category_and_product(shop.app,stock_items=[],price=1)
        with shop.app.app_context():identity=db.session.get(User,buyer['id']).get_id()
        with shop.client.session_transaction() as session:session['_user_id']=identity;session['_fresh']=True
        with shop.app.test_request_context('/',method='POST',data={'quantity':'50000'}):
            assert BuyProductForm().validate()
        accepted=shop.client.post('/api/orders',json={'product_id':product['product_id'],'quantity':50000})
        assert accepted.status_code==400 and accepted.get_json()['code']=='NOT_ENOUGH_ACCOUNTS'
        for quantity in (50001,0,-1,True,1.5):
            response=shop.client.post('/api/orders',json={'product_id':product['product_id'],'quantity':quantity})
            assert response.status_code==400
            with shop.app.app_context():
                result=telegram_services.purchase(db.session.get(User,buyer['id']),product['product_id'],quantity)
                assert not result['ok']
        with shop.app.app_context():
            assert Order.query.count()==0 and AccountItem.query.count()==0
            assert db.session.get(User,buyer['id']).balance==100000
