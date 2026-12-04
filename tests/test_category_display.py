"""Catalog visibility/order across admin, storefront and purchase boundaries."""
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


class CategoryDisplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.environment = patch.dict(os.environ, {
            'DATABASE_URL': 'sqlite:///' + str(Path(cls.directory.name) / 'catalog.db'),
            'SECRET_KEY': 'catalog-test-only',
        })
        cls.environment.start()
        spec = importlib.util.spec_from_file_location('shop_catalog_display', ROOT / 'app.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        cls.app = module.create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, RATE_LIMIT_ENABLED=False)
        from models import db
        cls.db = db
        with cls.app.app_context():
            assert db.engine.dialect.name == 'sqlite'
            db.create_all()

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            cls.db.session.remove()
            cls.db.engine.dispose()
        cls.environment.stop()
        cls.directory.cleanup()

    def setUp(self):
        from models import User, Category, Product, AccountItem, Setting
        with self.app.app_context():
            self.db.drop_all()
            self.db.create_all()
            admin = User(username='admin', email='admin@test.local', role='admin', balance=100000)
            buyer = User(username='buyer', email='buyer@test.local', role='user', balance=100000)
            admin.set_password('test-password')
            buyer.set_password('test-password')
            # IDs intentionally differ from alphabetical order.
            cats = [Category(name=name) for name in ('Zulu', 'Alpha', 'Middle')]
            self.db.session.add_all([admin, buyer, *cats])
            self.db.session.flush()
            products = [Product(name=f'Product {cat.name}', price=10000, stock=1, category_id=cat.id, category=cat.name) for cat in cats]
            products.append(Product(name='Uncategorized', price=10000, stock=1))
            self.db.session.add_all(products)
            self.db.session.flush()
            for product in products:
                self.db.session.add(AccountItem(product_id=product.id, account_data=f'account-{product.id}|password'))
            Setting.set_value('preorder_enabled', '1')
            self.db.session.commit()
            self.cat_id = cats[0].id
            self.product_id = products[0].id
            self.buyer_id = buyer.id
            self.admin_id = admin.id
            self.cat_ids = {cat.name: cat.id for cat in cats}
        self.client = self.app.test_client()
        self.login(self.admin_id)

    def login(self, user_id):
        with self.client.session_transaction() as session:
            session['_user_id'] = str(user_id)
            session['_fresh'] = True

    def update(self, **data):
        return self.client.post(f'/admin/categories/{self.cat_id}/display', data=data)

    def test_visibility_hides_storefront_and_blocks_direct_purchases(self):
        from models import AccountItem, Product, Order, User
        self.assertIn('Product Zulu', self.client.get('/').get_data(as_text=True))
        self.assertEqual(self.update(action='visibility').status_code, 302)
        html = self.client.get('/admin/catalog').get_data(as_text=True)
        self.assertIn('Đang ẩn', html)
        self.assertIn('Product Zulu', html)
        self.login(self.buyer_id)
        for path in ('/', '/api/products-filter', f'/?category={self.cat_id}', '/?search=Zulu'):
            with self.subTest(path=path):
                self.assertNotIn('Product Zulu', self.client.get(path).get_data(as_text=True))
        self.assertNotIn(self.cat_id, [cat['id'] for cat in self.client.get('/api/categories').get_json()['data']])
        self.assertNotIn(self.product_id, [p['id'] for p in self.client.get('/api/products').get_json()['data']['items']])
        for path in (f'/products/{self.product_id}', f'/api/products/{self.product_id}',
                     f'/api/products/{self.product_id}/stock', f'/api/products/{self.product_id}/account-time-count'):
            self.assertEqual(self.client.get(path).status_code, 404, path)
        for suffix in ('buy', 'preorder'):
            self.assertEqual(self.client.post(f'/products/{self.product_id}/{suffix}', data={'quantity': 1}).status_code, 404)
        self.assertEqual(self.client.post('/api/orders', json={'product_id': self.product_id, 'quantity': 1}).status_code, 404)
        stocks = self.client.get('/api/products/stock/all').get_json()['data']
        self.assertNotIn(str(self.product_id), stocks)
        stocks = self.client.get(f'/api/products-stock?ids={self.product_id}').get_json()['stocks']
        self.assertNotIn(str(self.product_id), stocks)
        with self.app.app_context():
            self.assertEqual(self.db.session.get(User, self.buyer_id).balance, 100000)
            self.assertEqual(Order.query.count(), 0)
            self.assertFalse(AccountItem.query.filter_by(product_id=self.product_id).one().is_sold)
            self.assertFalse(self.db.session.get(Product, self.product_id).is_deleted)
        self.assertIn('Uncategorized', self.client.get('/').get_data(as_text=True))
        self.login(self.admin_id)
        self.assertEqual(self.update(action='visibility', is_visible='1').status_code, 302)
        self.assertIn('Product Zulu', self.client.get('/').get_data(as_text=True))
        self.login(self.buyer_id)
        result = self.client.post('/api/orders', json={'product_id': self.product_id, 'quantity': 1})
        self.assertEqual(result.status_code, 201, result.get_json())

    def test_position_moves_category_and_invalidates_cached_order(self):
        from models import Category
        self.client.get('/')
        self.assertEqual(self.update(action='position', position='1').status_code, 302)
        with self.app.app_context():
            self.assertEqual([cat.name for cat in Category.catalog_order()], ['Zulu', 'Alpha', 'Middle'])
        html = self.client.get('/').get_data(as_text=True)
        self.assertLess(html.index('Product Zulu'), html.index('Product Alpha'))
        self.assertLess(html.index('Product Alpha'), html.index('Product Middle'))
        api_cats = self.client.get('/api/categories').get_json()['data']
        self.assertEqual([cat['name'] for cat in api_cats], ['Zulu', 'Alpha', 'Middle'])
        api_products = self.client.get('/api/products').get_json()['data']['items']
        self.assertEqual(api_products[0]['id'], self.product_id)
        self.update(action='visibility')
        self.update(action='position', position='2')
        self.update(action='visibility', is_visible='1')
        with self.app.app_context():
            self.assertEqual([cat.name for cat in Category.catalog_order()], ['Alpha', 'Zulu', 'Middle'])

    def test_invalid_position_and_permissions_leave_settings_unchanged(self):
        from models import Category, Setting
        for value in ('0', '-1', '4', '1.5', 'abc', ''):
            self.assertEqual(self.update(action='position', position=value).status_code, 302)
        self.assertEqual(self.update(action='unknown').status_code, 400)
        with self.app.app_context():
            self.assertIsNone(Setting.get_value('catalog_category_order'))
            self.assertTrue(self.db.session.get(Category, self.cat_id).is_visible)
        self.login(self.buyer_id)
        self.assertIn(self.update(action='visibility').status_code, (302, 403))
        with self.client.session_transaction() as session:
            session.clear()
        self.assertEqual(self.update(action='visibility').status_code, 302)
        with self.app.app_context():
            self.assertTrue(self.db.session.get(Category, self.cat_id).is_visible)

    def test_default_and_new_categories_stay_visible_with_stable_order(self):
        from models import Category
        with self.app.app_context():
            self.assertEqual([cat.name for cat in Category.catalog_order()], ['Alpha', 'Middle', 'Zulu'])
        self.update(action='position', position='1')
        with self.app.app_context():
            category = Category(name='New category')
            self.db.session.add(category)
            self.db.session.commit()
            self.assertTrue(category.is_visible)
            self.assertEqual([cat.name for cat in Category.catalog_order()], ['Zulu', 'Alpha', 'Middle', 'New category'])

    def test_csrf_and_save_failure_preserve_visibility(self):
        from models import Category
        from sqlalchemy.exc import SQLAlchemyError
        self.app.config['WTF_CSRF_ENABLED'] = True
        try:
            self.assertEqual(self.update(action='visibility').status_code, 400)
        finally:
            self.app.config['WTF_CSRF_ENABLED'] = False
        self.assertEqual(self.client.get(f'/admin/categories/{self.cat_id}/display').status_code, 405)
        with patch.object(self.db.session, 'commit', side_effect=SQLAlchemyError('test write failure')), \
                self.assertLogs(self.app.logger, level='ERROR'):
            self.assertEqual(self.update(action='visibility').status_code, 302)
        with self.app.app_context():
            self.assertTrue(self.db.session.get(Category, self.cat_id).is_visible)


if __name__ == '__main__':
    unittest.main()
