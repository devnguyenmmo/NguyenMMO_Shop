"""One customer-owned snapshot order is visible through both sales channels."""
from unittest.mock import patch

from tests.security_e2e_helpers import IsolatedShopApp, seed_user, seed_category_and_product


def test_snapshot_order_is_visible_on_web_and_telegram_without_wallet_debit():
    with IsolatedShopApp(config_overrides={'WTF_CSRF_ENABLED': False}) as shop:
        from models import db, User, Order, OrderItem, AccountItem, PrivateAccountDelivery
        from telegram_bot.models import TelegramLink, TelegramOrder
        from telegram_bot.services import user_orders, delivered_lines
        customer = seed_user(shop.app, 'export_owner', 'export_owner@example.test', 'Fixture123!', balance=201840)
        stranger = seed_user(shop.app, 'other_customer', 'other_customer@example.test', 'Fixture123!')
        product = seed_category_and_product(shop.app, stock_items=[])
        lines = ['first@example.test|fixture|refresh|client|extra',
                 'second@example.test|fixture|refresh|client|extra']
        with shop.app.app_context():
            user = db.session.get(User, customer['id'])
            before = user.balance
            order = Order(user_id=user.id, total_amount=132, status='delivered')
            item = OrderItem(order=order, product_id=product['product_id'], product_name='Export fixture',
                             quantity=len(lines), price_at_purchase=66, cost_price=15, cost_snapshot=True)
            db.session.add(item)
            db.session.flush()
            for line in lines:
                acc = AccountItem(product_id=product['product_id'], account_data=line, is_sold=True)
                db.session.add(acc)
                db.session.flush()
                db.session.add(PrivateAccountDelivery(user_id=user.id, order_item_id=item.id,
                    product_id=product['product_id'], account_item_id=acc.id, account_data=line))
            db.session.add(TelegramLink(telegram_id=123456789, user_id=user.id))
            db.session.add(TelegramOrder(order_id=order.id, telegram_id=123456789))
            db.session.commit()
            order_id, code, login_id = order.id, order.order_code, user.get_id()
            found, count = user_orders(user, 0)
            assert count == 1 and found[0].id == order_id
            assert delivered_lines(order) == lines
            assert order.items[0].delivered_qty == len(lines)
            assert user.balance == before
        with shop.client.session_transaction() as session:
            session['_user_id'] = login_id
            session['_fresh'] = True
        with patch('routes.orders.write_audit_log'):
            history = shop.client.get('/orders/my-orders')
            detail = shop.client.get(f'/orders/{order_id}')
        assert history.status_code == detail.status_code == 200
        assert code in history.get_data(as_text=True)
        assert all(line in detail.get_data(as_text=True) for line in lines)
        with shop.app.app_context():
            other_login_id = db.session.get(User, stranger['id']).get_id()
        with shop.client.session_transaction() as session:
            session['_user_id'] = other_login_id
        assert shop.client.get(f'/orders/{order_id}').status_code == 404
