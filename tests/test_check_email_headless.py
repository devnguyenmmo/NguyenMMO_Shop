"""Synthetic OAuth responses only; no Microsoft or mailbox traffic."""
import asyncio
import time
from types import SimpleNamespace
from unittest.mock import patch

import pytest
import check_email as checker


@pytest.mark.parametrize('http,payload,expected', [
    (200, {'access_token': 'fixture'}, 'live'),
    (400, {'error': 'invalid_grant'}, 'unknown'),
    (400, {'error': 'invalid_client'}, 'unknown'),
    (403, {'error': 'access_denied'}, 'unknown'),
    (400, {'error': 'invalid_grant', 'error_codes': [70000], 'error_description': 'service abuse mode'}, 'unknown'),
    (400, {'error': 'invalid_grant', 'error_codes': [50057]}, 'die'),
    (400, {'error': 'invalid_grant', 'error_codes': [50034]}, 'unknown'),
    (429, {}, 'retry'), (503, {}, 'retry'), (404, None, 'unknown'), (200, None, 'retry'),
    (400, {'error': ['unexpected']}, 'unknown'),
])
def test_classification_requires_definitive_evidence(http, payload, expected):
    assert checker._classify_token_response(http, payload)[0] == expected


class FakeConnector:
    def __init__(self, **kwargs):
        self.kwargs = kwargs


class FakeSession:
    def __init__(self, **kwargs):
        self.kwargs = kwargs
    async def __aenter__(self):
        return self
    async def __aexit__(self, *args):
        return False


def test_duplicate_lines_keep_independent_results_and_concurrency_is_bounded():
    active = 0
    peak = 0
    async def check(session, line, **kwargs):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(.001)
        active -= 1
        return ('die' if line == 'disabled' else 'live'), ''
    with patch.object(checker.aiohttp, 'TCPConnector', FakeConnector), patch.object(
            checker.aiohttp, 'ClientSession', FakeSession), patch.object(checker, '_async_check_one', check):
        result = checker.check_oauth2_accounts_headless(['same', 'same', 'disabled'] * 20, max_workers=3)
    assert peak == 3
    assert len(result) == 60
    assert all(result[i] == ('die' if i % 3 == 2 else 'live') for i in result)


def test_batch_deadline_cancels_workers_and_retains_unknown():
    stopped = []
    async def check(session, line, **kwargs):
        try:
            await asyncio.sleep(5)
        finally:
            stopped.append(line)
    started = time.monotonic()
    with patch.object(checker.aiohttp, 'TCPConnector', FakeConnector), patch.object(
            checker.aiohttp, 'ClientSession', FakeSession), patch.object(checker, '_async_check_one', check):
        result = checker.check_oauth2_accounts_headless(['a', 'b', 'c'], max_workers=2, deadline_seconds=.02)
    assert time.monotonic() - started < 1
    assert result == {0: 'unknown', 1: 'unknown', 2: 'unknown'}
    assert len(stopped) == 2


def test_requested_500_workers_are_not_silently_capped_at_250():
    active = peak = 0
    async def check(session,line,**kwargs):
        nonlocal active,peak
        active += 1
        peak = max(peak,active)
        await asyncio.sleep(.01)
        active -= 1
        return 'live',''
    with patch.object(checker.aiohttp,'TCPConnector',FakeConnector),patch.object(
            checker.aiohttp,'ClientSession',FakeSession),patch.object(checker,'_async_check_one',check):
        result=checker.check_oauth2_accounts_headless(['fixture']*600,max_workers=500)
    assert peak==500 and len(result)==600 and set(result.values())=={'live'}


def test_worker_exception_does_not_drop_or_kill_accounts():
    async def check(session, line, **kwargs):
        raise RuntimeError('synthetic worker failure')
    with patch.object(checker.aiohttp, 'TCPConnector', FakeConnector), patch.object(
            checker.aiohttp, 'ClientSession', FakeSession), patch.object(checker, '_async_check_one', check):
        assert checker.check_oauth2_accounts_headless(['a', 'b']) == {0: 'unknown', 1: 'unknown'}


def test_api_preserves_three_field_swapped_and_extra_field_inputs():
    import api
    cid = '12345678-1234-1234-1234-123456789012'
    source = ['a@example.test|rt|' + cid, 'b@example.test|pw|' + cid + '|rt',
              'c@example.test|pw|rt|' + cid + '|extra', 'malformed']
    def headless(lines, **kwargs):
        assert len(lines) == 3
        assert all(line.endswith('|rt|' + cid) for line in lines)
        return {0: 'live', 1: 'unknown', 2: 'live'}
    with patch.object(api, 'check_oauth2_accounts_headless', side_effect=headless):
        assert api.check_oauth2_accounts_live(source) == {0: 'live', 1: 'unknown', 2: 'live', 3: 'unknown'}


def test_graph_401_is_not_mailbox_death():
    class Response:
        def __init__(self, status, raw):
            self.status, self.raw, self.headers = status, raw, {}
        async def __aenter__(self):
            return self
        async def __aexit__(self, *args):
            return False
        async def read(self):
            return self.raw
    session = SimpleNamespace(post=lambda *a, **k: Response(200, b'{"access_token":"fixture"}'),
                              get=lambda *a, **k: Response(401, b'{}'))
    async def run():
        return await checker._async_check_one(session, 'a@example.test|pw|rt|cid',
            check_read_mail=True, async_cancel=asyncio.Event(), max_retries=0)
    assert asyncio.run(run())[0] == 'unknown'


def test_batch_resolves_proxy_once_and_keeps_explicit_proxy_credentials():
    from yarl import URL
    auth=checker.aiohttp.BasicAuth('fixture','fixture')
    proxy=URL('http://proxy.example.test:8080')
    async def check(session,line,**kwargs):
        assert session.kwargs['trust_env'] is False
        assert kwargs['request_options'][checker.TOKEN_URL] == {'proxy':proxy,'proxy_auth':auth}
        return 'live',''
    with patch.object(checker.aiohttp,'TCPConnector',FakeConnector),patch.object(
            checker.aiohttp,'ClientSession',FakeSession),patch.object(checker,'_async_check_one',check),patch(
            'aiohttp.helpers.netrc_from_env',return_value=None),patch(
            'aiohttp.helpers.get_env_proxy_for_url',return_value=(proxy,auth)) as resolve:
        result=checker.check_oauth2_accounts_headless(['fixture']*5000,max_workers=500)
    resolve.assert_called_once()
    assert len(result)==5000 and set(result.values())=={'live'}


def test_batch_netrc_and_no_proxy_behavior_are_preserved():
    from yarl import URL
    import netrc
    parsed=netrc.netrc.__new__(netrc.netrc)
    parsed.hosts={'login.microsoftonline.com':('fixture',None,'fixture')}
    with patch('aiohttp.helpers.netrc_from_env',return_value=parsed),patch(
            'aiohttp.helpers.get_env_proxy_for_url',side_effect=LookupError('bypassed')):
        options=checker._batch_request_options([checker.TOKEN_URL,checker.TOKEN_URL])
    assert len(options)==1
    assert options[checker.TOKEN_URL]['auth']==checker.aiohttp.BasicAuth('fixture','fixture')
    assert 'proxy' not in options[checker.TOKEN_URL]
