"""Exercise real Telegram dispatch across a restart, without Telegram traffic."""
from datetime import timedelta
from unittest.mock import Mock

from tests.security_e2e_helpers import IsolatedShopApp,seed_category_and_product,seed_user
from telegram_bot.bot import Bot
from telegram_bot import services as S


def make_bot(app):
    bot=Bot(app,'123456:FIXTURE')
    bot.client.call_async=Mock()
    bot.client.submit=Mock()
    return bot


def update(text=None,callback=None,uid=990001):
    who={'id':uid,'is_bot':False,'first_name':'Fixture','username':f'fixture{uid}'}
    message={'message_id':1,'chat':{'id':uid,'type':'private'}}
    if callback:
        return {'callback_query':{'id':'fixture','from':who,'data':callback,'message':message}}
    return {'message':dict(message,**{'from':who,'text':text})}


def stop_bots(*bots):
    for bot in bots:
        bot.stop();bot.pool.shutdown(wait=False)


def test_large_quantity_continues_after_bot_restart():
    with IsolatedShopApp() as shop:
        from models import db,Product,AccountItem,Order
        from telegram_bot.models import TelegramCheckoutSession
        product=seed_category_and_product(shop.app,cat_name='Hotmail fixture',stock_items=[],price=1)
        pid=product['product_id']
        with shop.app.app_context():
            db.session.execute(db.insert(AccountItem),[dict(product_id=pid,account_data=f'fixture{i}|pw') for i in range(19000)])
            db.session.get(Product,pid).sync_stock();db.session.commit()
        first=make_bot(shop.app);second=make_bot(shop.app)
        try:
            prompt=first.handle_update(update(callback=f'qtyc:{pid}'),inline=True)
            assert '50.000' in prompt['text']
            result=second.handle_update(update(text='10784'),inline=True)
            assert '10784' in result['text'] and 'Xác nhận đơn' in result['text']
            assert f'pay:{pid}:10784' in str(result['reply_markup'])
            with shop.app.app_context():
                assert Order.query.count()==0
                assert TelegramCheckoutSession.query.one().product_id==pid
        finally:stop_bots(first,second)


def test_expired_or_missing_checkout_explains_next_step_without_returning_start():
    with IsolatedShopApp() as shop:
        from models import db,Order
        from telegram_bot.models import TelegramCheckoutSession
        from app.utils.datetime_utils import utc_now
        product=seed_category_and_product(shop.app,stock_items=['fixture|pw'])
        bot=make_bot(shop.app)
        try:
            bot.handle_update(update(callback=f"qtyc:{product['product_id']}"),inline=True)
            with shop.app.app_context():
                TelegramCheckoutSession.query.one().expires_at=utc_now()-timedelta(seconds=1)
                db.session.commit()
            result=bot.handle_update(update(text='1'),inline=True)
            assert 'hết hạn' in result['text'] and 'Xin chào' not in result['text']
            with shop.app.app_context():assert Order.query.count()==0
        finally:stop_bots(bot)


def test_persisted_selection_does_not_leak_between_telegram_users_and_cancel_clears_it():
    with IsolatedShopApp() as shop:
        from telegram_bot.models import TelegramCheckoutSession
        product=seed_category_and_product(shop.app,stock_items=['fixture|pw'])
        bot=make_bot(shop.app);second=make_bot(shop.app)
        try:
            bot.handle_update(update(callback=f"qtyc:{product['product_id']}"),inline=True)
            other=second.handle_update(update(text='1',uid=990002),inline=True)
            assert 'hết hạn' in other['text']
            own=second.handle_update(update(text='1'),inline=True)
            assert 'Xác nhận đơn' in own['text']
            second.handle_update(update(callback='cancel'),inline=True)
            with shop.app.app_context():assert TelegramCheckoutSession.query.count()==0
            result=bot.handle_update(update(text='1'),inline=True)
            assert 'hết hạn' in result['text']
        finally:stop_bots(bot,second)


def test_checkout_bookkeeping_cannot_commit_unfinished_wallet_changes():
    with IsolatedShopApp() as shop:
        from models import db,User
        user=seed_user(shop.app,'session_wallet','session-wallet@example.test','Fixture123!',balance=1000)
        with shop.app.app_context():
            customer=db.session.get(User,user['id']);customer.balance=1500
            S.save_checkout_session(990001,'qty',{'pid':1})
            db.session.rollback()
            assert db.session.get(User,user['id']).balance==1000
            assert S.load_checkout_session(990001)['data']=={'pid':1}
