"""Form IDs bind as integers on PostgreSQL and invalid lists never partly delete."""
import ast
from datetime import datetime
from pathlib import Path
import unittest
from unittest.mock import Mock
from flask import Flask, request, flash, redirect, url_for
from sqlalchemy import event
from models import db, Product, AccountItem


class AdminBulkAccountIDsTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.app.config.update(TESTING=True, SECRET_KEY='test-only', SQLALCHEMY_DATABASE_URI='sqlite://')
        db.init_app(self.app)
        self.context = self.app.app_context()
        self.context.push()
        db.create_all()
        db.session.add_all([Product(id=1, name='source', price=100), Product(id=2, name='target', price=100)])
        db.session.flush()
        db.session.add_all([AccountItem(id=1, product_id=1, account_data='test-only'),
                           AccountItem(id=2, product_id=2, account_data='foreign-test-only')])
        db.session.commit()
        self.audit = Mock()
        names = {'_parse_account_ids', '_trash_account', '_restore_account', '_sync_products_stock',
                 'bulk_delete_accounts', 'bulk_restore_accounts', 'bulk_permanent_delete_accounts', 'bulk_move_accounts'}
        source = Path(__file__).resolve().parents[1] / 'routes' / 'admin.py'
        nodes = [n for n in ast.parse(source.read_text(encoding='utf-8')).body
                 if isinstance(n, ast.FunctionDef) and n.name in names]
        for n in nodes:
            n.decorator_list = []
        ns = dict(db=db, Product=Product, AccountItem=AccountItem, request=request, flash=flash,
                  redirect=redirect, url_for=url_for, datetime=datetime, write_audit_log=self.audit,
                  fulfill_preorders_for_product=Mock())
        exec(compile(ast.Module(body=nodes, type_ignores=[]), str(source), 'exec'), ns)
        self.parse = ns['_parse_account_ids']
        self.app.add_url_rule('/edit/<int:product_id>', endpoint='admin.edit_product', view_func=lambda product_id: '')
        for name in names:
            if name.startswith('bulk_'):
                self.app.add_url_rule('/<int:product_id>/' + name, view_func=ns[name], methods=['POST'])
        self.client = self.app.test_client()

    def tearDown(self):
        db.session.remove()
        db.engine.dispose()
        self.context.pop()

    def test_delete_deduplicates_and_binds_integer_ids(self):
        bindings = []
        def record(conn, cursor, statement, parameters, context, many):
            if 'FROM account_items' in statement and ' IN (' in statement:
                bindings.append(tuple(parameters))
        event.listen(db.engine, 'before_cursor_execute', record)
        response = self.client.post('/1/bulk_delete_accounts', data={'account_ids': ['1', '1']})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(bindings[0], (1,))
        self.assertIs(type(bindings[0][0]), int)
        self.assertTrue(db.session.get(AccountItem, 1).is_deleted)
        self.assertFalse(db.session.get(AccountItem, 2).is_deleted)

    def test_restore(self):
        db.session.get(AccountItem, 1).is_deleted = True
        db.session.commit()
        self.assertEqual(self.client.post('/1/bulk_restore_accounts', data={'account_ids': ['1']}).status_code, 302)
        self.assertFalse(db.session.get(AccountItem, 1).is_deleted)

    def test_permanent_delete(self):
        db.session.get(AccountItem, 1).is_deleted = True
        db.session.commit()
        self.assertEqual(self.client.post('/1/bulk_permanent_delete_accounts', data={'account_ids': ['1']}).status_code, 302)
        self.assertIsNone(db.session.get(AccountItem, 1))
        self.assertIsNotNone(db.session.get(AccountItem, 2))

    def test_move(self):
        response = self.client.post('/1/bulk_move_accounts', data={'account_ids': ['1'], 'target_product_id': '2'})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(db.session.get(AccountItem, 1).product_id, 2)

    def test_invalid_or_foreign_ids_do_not_change_any_account(self):
        for action in ['bulk_delete_accounts', 'bulk_restore_accounts', 'bulk_permanent_delete_accounts', 'bulk_move_accounts']:
            for ids in [['1', 'bad'], ['1', '2147483648'], ['1', '2'], ['1', '999'], []]:
                with self.subTest(action=action, ids=ids):
                    r = self.client.post('/1/' + action, data={'account_ids': ids, 'target_product_id': '2'})
                    self.assertEqual(r.status_code, 302)
                    self.assertEqual(AccountItem.query.count(), 2)
                    self.assertEqual(db.session.get(AccountItem, 1).product_id, 1)
                    self.assertFalse(db.session.get(AccountItem, 1).is_deleted)

    def test_parser_rejects_non_ascii_negative_and_overflow_values(self):
        for value in ['-1', '0', '1.0', '²', '１', '2147483648', '9' * 10000]:
            with self.subTest(value=value[:20]):
                self.assertIsNone(self.parse(['1', value]))
