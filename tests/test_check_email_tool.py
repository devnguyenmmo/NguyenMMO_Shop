"""Check Email access, bounded input, safe classification and credential handling."""
from unittest.mock import patch
import json
import threading

import pytest

from tests.security_e2e_helpers import IsolatedShopApp, seed_user, get_csrf_token


@pytest.fixture
def shop():
    with IsolatedShopApp(config_overrides={'WTF_CSRF_ENABLED': False}) as isolated:
        user = seed_user(isolated.app, 'email_checker', 'checker@example.test', 'Fixture123!')
        from models import db, User
        with isolated.app.app_context():
            login_id = db.session.get(User, user['id']).get_id()
        with isolated.client.session_transaction() as session:
            session['_user_id'] = login_id
            session['_fresh'] = True
        yield isolated


def test_check_email_catalog_page_and_duplicate_input_order(shop):
    from models import db, User
    cid = '12345678-1234-1234-1234-123456789012'
    valid = 'a@example.test|secret|refresh-secret|' + cid + '|original-extra'
    lines = [valid, 'malformed', valid, 'b@example.test|refresh-secret|' + cid]
    with shop.app.app_context():
        before_balance = User.query.filter_by(username='email_checker').one().balance
    with patch('routes.tools.check_oauth2_accounts_headless', return_value={0:'live', 1:'die', 2:'retry'}) as checker:
        assert '/tools/check-email' in shop.client.get('/tools/').get_data(as_text=True)
        assert shop.client.get('/tools/check-email').status_code == 200
        response = shop.client.post('/tools/api/check-email', json={'lines':lines})
    assert response.status_code == 200
    assert response.headers['Cache-Control'] == 'no-store'
    data = response.get_json()
    assert data['results'] == [dict(index=i, status=s) for i,s in enumerate(['live','unknown','die','unknown'])]
    assert data['counts'] == {'live':1,'die':1,'unknown':2}
    assert checker.call_args.kwargs == {'max_workers':500,'deadline_seconds':30.0}
    assert len(checker.call_args.args[0]) == 3
    assert 'secret' not in response.get_data(as_text=True)
    with shop.app.app_context():
        assert User.query.filter_by(username='email_checker').one().balance == before_balance


def test_check_email_rejects_malformed_and_oversized_requests_before_network(shop):
    with patch('routes.tools.check_oauth2_accounts_headless') as checker:
        for body in [None, [], {'lines':[]}, {'lines':'abc'}, {'lines':[None]},
                     {'lines':[{'token':'secret'}]}, {'lines':['']}, {'lines':['a\nb']},
                     {'lines':['a'*16385]}, {'lines':['x']*5001}]:
            assert shop.client.post('/tools/api/check-email', json=body).status_code == 400
        assert shop.client.post('/tools/api/check-email', json={'lines':['x'*16000]*1100}).status_code == 413
        checker.assert_not_called()


def test_check_email_accepts_5000_lines_in_one_request_without_deduplication(shop):
    unique = [f'box{i}@example.test|secret|refresh|client' for i in range(50)]
    with patch('routes.tools.check_oauth2_accounts_headless', return_value=dict.fromkeys(range(5000),'live')) as checker:
        response = shop.client.post('/tools/api/check-email', json={'lines':unique*100})
    assert response.status_code == 200
    assert response.get_json()['counts'] == {'live':5000,'die':0,'unknown':0}
    submitted = checker.call_args.args[0]
    assert len(submitted) == 5000 and len(set(submitted)) == 50


def test_check_email_requires_auth_and_obeys_admin_disable(shop):
    from models import db, Setting
    with patch('routes.tools.check_oauth2_accounts_headless') as checker:
        anonymous = shop.app.test_client()
        assert anonymous.get('/tools/check-email').status_code == 302
        assert anonymous.post('/tools/api/check-email', json={'lines':['x']}).status_code == 401
        with shop.app.app_context():
            Setting.set_value('tool_enabled_check_email','0')
            db.session.commit()
        assert shop.client.get('/tools/check-email').status_code == 302
        assert shop.client.post('/tools/api/check-email',json={'lines':['x']}).status_code == 403
        checker.assert_not_called()


def test_check_email_csrf_is_required(shop):
    shop.app.config['WTF_CSRF_ENABLED'] = True
    with patch('routes.tools.check_oauth2_accounts_headless') as checker:
        assert shop.client.post('/tools/api/check-email',json={'lines':['x']}).status_code == 400
        token = get_csrf_token(shop.client, '/tools/check-email')
        assert shop.client.post('/tools/api/check-email',json={'lines':['x']},headers={'X-CSRFToken':token}).status_code == 200
        checker.assert_not_called()


def test_check_email_releases_capacity_after_failure_and_rejects_overload(shop):
    from routes.tools import _CHECK_EMAIL_SLOTS
    line = 'a@example.test|password|refresh|12345678-1234-1234-1234-123456789012'
    with patch('routes.tools.check_oauth2_accounts_headless', side_effect=RuntimeError('secret-upstream-token')):
        response = shop.client.post('/tools/api/check-email',json={'lines':[line]})
    assert response.status_code == 503
    assert 'secret' not in response.get_data(as_text=True)
    assert _CHECK_EMAIL_SLOTS.acquire(blocking=False)
    assert _CHECK_EMAIL_SLOTS.acquire(blocking=False)
    try:
        with patch('routes.tools.check_oauth2_accounts_headless') as checker:
            response = shop.client.post('/tools/api/check-email',json={'lines':[line]})
            assert response.status_code == 429
            assert response.headers['Retry-After'] == '5'
            checker.assert_not_called()
    finally:
        _CHECK_EMAIL_SLOTS.release()
        _CHECK_EMAIL_SLOTS.release()


def test_stream_delivers_results_before_checker_finishes_and_fills_deadline_gaps(shop):
    release=threading.Event()
    def check(lines,**kwargs):
        assert kwargs['max_workers']==500
        kwargs['on_result'](1,'live','')
        assert release.wait(3)
        return {0:'unknown',1:'live'}
    with patch('routes.tools.check_oauth2_accounts_headless',side_effect=check):
        response=shop.client.post('/tools/api/check-email',json={'lines':[
            'first@example.test|pw|rt|cid','second@example.test|pw|rt|cid']},
            headers={'Accept':'text/event-stream'},buffered=False)
        iterator=iter(response.response)
        assert b'"start"' in next(iterator)
        event=next(iterator)
        assert b'"index": 1' in event and b'"live"' in event
        assert not release.is_set()
        release.set()
        remaining=b''.join(iterator).decode()
    assert '"index": 0' in remaining and '"unknown"' in remaining
    assert '"done"' in remaining
    assert response.headers['X-Accel-Buffering']=='no'
    assert 'no-transform' in response.headers['Cache-Control']


def test_stream_failure_retains_emitted_result_and_releases_capacity(shop):
    from routes.tools import _CHECK_EMAIL_SLOTS
    def check(lines,**kwargs):
        kwargs['on_result'](0,'live','')
        raise RuntimeError('secret-upstream-fixture')
    with patch('routes.tools.check_oauth2_accounts_headless',side_effect=check):
        response=shop.client.post('/tools/api/check-email',json={'lines':['a@example.test|pw|rt|cid']},
            headers={'Accept':'text/event-stream'})
        body=response.get_data(as_text=True)
    assert '"live"' in body and '"error"' in body and 'secret' not in body
    assert _CHECK_EMAIL_SLOTS.acquire(blocking=False)
    assert _CHECK_EMAIL_SLOTS.acquire(blocking=False)
    _CHECK_EMAIL_SLOTS.release();_CHECK_EMAIL_SLOTS.release()
