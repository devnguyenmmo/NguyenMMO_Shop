"""Unit & concurrency tests for M1 primitives: ip_helper, ip_quality, failover, and worker.mjs."""
import builtins
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from flask import Flask, g

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from utils import ip_helper, ip_quality
from utils.failover import init_failover


class IpHelperTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)

    def test_testing_mode_defaults_to_ignoring_proxy_headers(self):
        self.app.config['TESTING'] = True
        with self.app.test_request_context(
            '/',
            environ_base={'REMOTE_ADDR': '127.0.0.1'},
            headers={'CF-Connecting-IP': '203.0.113.50'},
        ):
            self.assertEqual(ip_helper.get_real_ip(), '127.0.0.1')

    def test_runtime_mode_trusts_loopback_proxy_and_rejects_untrusted_peer(self):
        self.app.config['TESTING'] = False
        with self.app.test_request_context(
            '/',
            environ_base={'REMOTE_ADDR': '127.0.0.1'},
            headers={'CF-Connecting-IP': '::ffff:203.0.113.99'},
        ):
            ip = ip_helper.get_real_ip()
            self.assertEqual(ip, '203.0.113.99')
            self.assertLessEqual(len(ip), 45)

        with self.app.test_request_context(
            '/',
            environ_base={'REMOTE_ADDR': '198.51.100.77'},
            headers={'CF-Connecting-IP': '203.0.113.99', 'X-Forwarded-For': '1.2.3.4'},
        ):
            self.assertEqual(ip_helper.get_real_ip(), '198.51.100.77')

    def test_rejects_malformed_ips_and_extracts_rightmost_untrusted_xff(self):
        self.app.config['TRUST_PROXY_HEADERS'] = True
        self.app.config['TRUSTED_PROXY_CIDRS'] = ['127.0.0.1/8', '10.0.0.0/8']

        with self.app.test_request_context(
            '/',
            environ_base={'REMOTE_ADDR': '127.0.0.1'},
            headers={
                'CF-Connecting-IP': 'not-an-ip;drop',
                'X-Real-IP': '999.999.999.999',
                'X-Forwarded-For': '1.1.1.1, 198.51.100.25, 10.0.0.4',
            },
        ):
            self.assertEqual(ip_helper.get_real_ip(), '198.51.100.25')

        # Zone IDs and oversized strings rejected
        with self.app.test_request_context(
            '/',
            environ_base={'REMOTE_ADDR': '127.0.0.1'},
            headers={'CF-Connecting-IP': 'fe80::1%eth0', 'X-Real-IP': 'a' * 80},
        ):
            self.assertEqual(ip_helper.get_real_ip(), '127.0.0.1')

    def test_verified_failover_trusts_headers_even_from_non_loopback_peer(self):
        self.app.config['TESTING'] = True
        with self.app.test_request_context(
            '/',
            environ_base={'REMOTE_ADDR': '172.16.0.10'},
            headers={'CF-Connecting-IP': '198.51.100.44'},
        ):
            g.failover_verified = True
            self.assertEqual(ip_helper.get_real_ip(), '198.51.100.44')

        # Unverified X-Failover-Key must NOT trust headers
        with patch.dict(os.environ, {'FAILOVER_ENABLED': '1', 'FAILOVER_ORIGIN_SECRET': 's' * 32}):
            with self.app.test_request_context(
                '/',
                environ_base={'REMOTE_ADDR': '172.16.0.10'},
                headers={'CF-Connecting-IP': '198.51.100.44', 'X-Failover-Key': 'wrong'},
            ):
                self.assertEqual(ip_helper.get_real_ip(), '172.16.0.10')

    def test_app_config_string_bool_flags_reject_falsy_and_garbage(self):
        for flag_val in ('0', 'false', 'garbage'):
            self.app.config['TRUST_PROXY_HEADERS'] = flag_val
            with self.app.test_request_context(
                '/',
                environ_base={'REMOTE_ADDR': '127.0.0.1'},
                headers={'CF-Connecting-IP': '203.0.113.50'},
            ):
                self.assertEqual(ip_helper.get_real_ip(), '127.0.0.1')

        with patch.dict(os.environ, {'FAILOVER_ORIGIN_SECRET': 's' * 32}):
            for flag_val in ('0', 'false', 'garbage'):
                self.app.config['TRUST_PROXY_HEADERS'] = True
                self.app.config['FAILOVER_ENABLED'] = flag_val
                with self.app.test_request_context(
                    '/',
                    environ_base={'REMOTE_ADDR': '172.16.0.10'},
                    headers={'CF-Connecting-IP': '198.51.100.44', 'X-Failover-Key': 's' * 32},
                ):
                    self.assertEqual(ip_helper.get_real_ip(), '172.16.0.10')


class IpQualityTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix='ipq_test_')
        self.checkip_path = os.path.join(self.tmpdir, 'checkip.txt')
        with open(self.checkip_path, 'w', encoding='utf-8') as f:
            f.write(
                '# header\n'
                '1.1.1.1|uid1|LIVE\n'
                '1.1.1.1|uid2|DIE\n'
                '2.2.2.2|uid1|DIE\n'
                '3.3.3.3||LIVE\n'
                'malformed_line\n'
            )
        ip_quality._CACHE.clear()

    def tearDown(self):
        ip_quality._CACHE.clear()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_outputs_match_dedup_and_stats_semantics(self):
        parsed = ip_quality.parse_checkip(self.checkip_path)
        self.assertEqual(
            parsed,
            [
                {'ip': '2.2.2.2', 'uid': 'uid1', 'status': 'DIE'},
                {'ip': '1.1.1.1', 'uid': 'uid2', 'status': 'DIE'},
                {'ip': '3.3.3.3', 'uid': None, 'status': 'LIVE'},
            ],
        )
        stats = ip_quality.load_ip_stats(self.checkip_path)
        self.assertNotIn('1.1.1.1', {k: v for k, v in stats.items() if v['live'] > 0})
        self.assertEqual(stats['2.2.2.2'], {'live': 0, 'die': 1})
        self.assertEqual(stats['1.1.1.1'], {'live': 0, 'die': 1})
        self.assertEqual(stats['3.3.3.3'], {'live': 1, 'die': 0})

        summary = ip_quality.compute_ip_quality_stats(1, 50, self.checkip_path)
        self.assertEqual(summary['data_lines'], 5)
        self.assertEqual(summary['total_ips'], 3)
        self.assertEqual(summary['good'], 1)
        self.assertEqual(summary['bad'], 2)

    def test_cache_hit_performs_zero_reads_and_noop_remove_performs_zero_writes(self):
        # Prime cache
        res1 = ip_quality.check_ip_from_file('3.3.3.3', 1, 50, file_path=self.checkip_path)
        self.assertEqual(res1['result'], 'GOOD')

        real_open = builtins.open
        open_calls = []

        def counting_open(file, mode='r', *args, **kwargs):
            if os.path.abspath(os.fspath(file)) == os.path.abspath(self.checkip_path):
                open_calls.append(mode)
            return real_open(file, mode, *args, **kwargs)

        with patch('builtins.open', side_effect=counting_open):
            res2 = ip_quality.check_ip_from_file('3.3.3.3', 1, 50, file_path=self.checkip_path)
            stats = ip_quality.load_ip_stats(self.checkip_path)
            summary = ip_quality.compute_ip_quality_stats(1, 50, self.checkip_path)
            ip_quality.remove_uid_from_file('nonexistent_uid', file_path=self.checkip_path)

        self.assertEqual(res2['live'], 1)
        self.assertEqual(stats['3.3.3.3']['live'], 1)
        self.assertEqual(summary['data_lines'], 5)
        self.assertEqual(open_calls, [])

    def test_append_line_injection_rejected_and_incremental_cache_updated(self):
        for bad in [
            ('1.2.3.4|evil', 'u', 'LIVE'),
            ('1.2.3.4', 'u\n1.2.3.4|x|LIVE', 'LIVE'),
            ('1.2.3.4', 'u', 'BAD'),
            ('#1.2.3.4', 'uid1', 'LIVE'),
            ('  #comment', 'uid1', 'DIE'),
        ]:
            with self.assertRaises(ValueError):
                ip_quality.append_record(*bad, file_path=self.checkip_path)

        ip_quality.append_record('4.4.4.4', 'uid4', 'LIVE', file_path=self.checkip_path)
        res = ip_quality.check_ip_from_file('4.4.4.4', 1, 50, file_path=self.checkip_path)
        self.assertEqual(res['live'], 1)
        self.assertEqual(res['result'], 'GOOD')

        ip_quality.remove_uid_from_file('uid4', file_path=self.checkip_path)
        res_after = ip_quality.check_ip_from_file('4.4.4.4', 1, 50, file_path=self.checkip_path)
        self.assertEqual(res_after['total'], 0)

    def test_lazy_compaction_and_max_bytes(self):
        # setUp already has 1 stale duplicate (uid1), so 4 dup_uid updates (5 total writes) trigger compaction at threshold 5.
        with patch.object(ip_quality, 'COMPACT_STALE_THRESHOLD', 5):
            for i in range(5):
                ip_quality.append_to_checkip('8.8.8.8', 'dup_uid', 'LIVE' if i % 2 == 0 else 'DIE', file_path=self.checkip_path)
        with open(self.checkip_path, 'r', encoding='utf-8') as f:
            lines = [ln for ln in f if ln.strip() and not ln.startswith('#')]
        dup_lines = [ln for ln in lines if '|dup_uid|' in ln]
        self.assertEqual(len(dup_lines), 1)
        self.assertEqual(len([ln for ln in lines if '|uid1|' in ln]), 1)

        with patch.dict(os.environ, {'CHECKIP_MAX_BYTES': '10'}):
            with self.assertRaises(ValueError):
                ip_quality.append_record('9.9.9.9', 'u99', 'LIVE', file_path=self.checkip_path)

    def test_concurrent_reads_and_writes(self):
        errors = []

        def writer(tid):
            try:
                for i in range(25):
                    ip_quality.append_record(f'198.51.100.{tid}', f't{tid}_{i}', 'LIVE', file_path=self.checkip_path)
                    if i % 5 == 0:
                        ip_quality.check_ip_from_file(f'198.51.100.{tid}', 1, 50, file_path=self.checkip_path)
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=writer, args=(t,)) for t in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        ip_quality._CACHE.clear()
        stats = ip_quality.load_ip_stats(self.checkip_path)
        for t in range(4):
            self.assertEqual(stats[f'198.51.100.{t}']['live'], 25)


class FailoverHardeningTests(unittest.TestCase):
    def test_whitespace_secret_rejected_and_g_failover_verified_set(self):
        app = Flask(__name__)
        app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://test'
        with patch.dict(os.environ, {'FAILOVER_ENABLED': '1', 'SECRET_KEY': 'shared', 'FAILOVER_ORIGIN_SECRET': ' ' * 32}):
            with self.assertRaises(RuntimeError):
                init_failover(app)

        app2 = Flask(__name__)
        app2.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://test'
        with patch.dict(os.environ, {'FAILOVER_ENABLED': '1', 'SECRET_KEY': 'shared', 'FAILOVER_ORIGIN_SECRET': 'k' * 32}):
            init_failover(app2)
        self.assertTrue(app2.config['FAILOVER_ENABLED'])

        verified_values = []

        @app2.route('/whoami')
        def whoami():
            verified_values.append(getattr(g, 'failover_verified', False))
            return 'ok'

        c = app2.test_client()
        self.assertEqual(c.get('/whoami').status_code, 403)
        self.assertEqual(c.get('/whoami', headers={'X-Failover-Key': 'k' * 32}).status_code, 200)
        self.assertEqual(verified_values, [True])


class WorkerEdgeGuardTests(unittest.TestCase):
    def test_worker_strips_spoofable_headers_and_enforces_edge_limits(self):
        script = r"""
import assert from 'node:assert/strict';
import { createFailover } from './cloudflare/worker.mjs';

const env = {
    PRIMARY_ORIGIN: 'https://local.example.com',
    BACKUP_ORIGIN: 'https://backup.onrender.com',
    ORIGIN_SECRET: 'z'.repeat(32),
    EDGE_RATE_LIMIT: '2',
    EDGE_RATE_WINDOW_MS: '60000',
};

let seenHeaders = null;
const handle = createFailover(async req => {
    const url = new URL(req.url);
    if (url.pathname === '/health/ready') return new Response('ready', { status: 200 });
    seenHeaders = Object.fromEntries(req.headers.entries());
    return new Response('ok', { status: 200 });
});

// 1. Strip spoofable headers & mirror valid CF-Connecting-IP -> X-Real-IP
{
    const req = new Request('https://nguyenmmo.store/auth/login', {
        method: 'GET',
        headers: {
            'CF-Connecting-IP': '203.0.113.10',
            'X-Real-IP': '127.0.0.1',
            'X-Forwarded-For': '10.0.0.1',
            'True-Client-IP': '10.0.0.2',
            'Client-IP': '10.0.0.3',
            'X-Original-URL': '/admin',
            'X-Rewrite-URL': '/admin',
            'X-Custom-IP-Authorization': '127.0.0.1',
            'Forwarded': 'for=127.0.0.1',
        },
    });
    const res = await handle(req, env);
    assert.equal(res.status, 200);
    assert.equal(seenHeaders['cf-connecting-ip'], '203.0.113.10');
    assert.equal(seenHeaders['x-real-ip'], '203.0.113.10');
    for (const h of ['x-forwarded-for', 'true-client-ip', 'client-ip', 'x-original-url', 'x-rewrite-url', 'x-custom-ip-authorization', 'forwarded']) {
        assert.equal(seenHeaders[h], undefined, `${h} must be stripped`);
    }
}

// 2. Method allowlist -> 405
assert.equal((await handle(new Request('https://nguyenmmo.store/', { method: 'PROPFIND' }), env)).status, 405);

// 3. URL > 4094 -> 414
assert.equal((await handle(new Request('https://nguyenmmo.store/' + 'a'.repeat(4095)), env)).status, 414);

// 4. Invalid Content-Length -> 400; > 32 MiB -> 413
assert.equal((await handle(new Request('https://nguyenmmo.store/api', { method: 'POST', headers: { 'Content-Length': 'abc' } }), env)).status, 400);
assert.equal((await handle(new Request('https://nguyenmmo.store/api', { method: 'POST', headers: { 'Content-Length': String(33 * 1024 * 1024) } }), env)).status, 413);

// 5. Edge rate limit -> 429 with Retry-After on 3rd request from same valid CF-Connecting-IP
{
    const req2 = new Request('https://nguyenmmo.store/p1', { headers: { 'CF-Connecting-IP': '203.0.113.10' } });
    assert.equal((await handle(req2, env)).status, 200);
    const req3 = new Request('https://nguyenmmo.store/p2', { headers: { 'CF-Connecting-IP': '203.0.113.10' } });
    const res3 = await handle(req3, env);
    assert.equal(res3.status, 429);
    assert.ok(Number(res3.headers.get('Retry-After')) >= 1);
}

// 6. Case-insensitive Upgrade: WebSocket must NOT replay GET 502 to backup
{
    let primaryHits = 0;
    let backupHits = 0;
    const wsHandle = createFailover(async req => {
        const url = new URL(req.url);
        if (url.pathname === '/health/ready') return new Response('ready', { status: 200 });
        if (url.origin === env.PRIMARY_ORIGIN) {
            primaryHits += 1;
            return new Response('bad gateway', { status: 502 });
        }
        backupHits += 1;
        return new Response('backup ok', { status: 200 });
    });
    const wsRes = await wsHandle(
        new Request('https://nguyenmmo.store/ws', {
            method: 'GET',
            headers: { Upgrade: 'WebSocket', 'CF-Connecting-IP': '203.0.113.11' },
        }),
        env,
    );
    assert.equal(wsRes.status, 502);
    assert.equal(primaryHits, 1);
    assert.equal(backupHits, 0);
}

console.log(JSON.stringify({ ok: true }));
"""
        proc = subprocess.run(
            ['node', '--input-type=module', '-e', script],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, msg=f'stdout={proc.stdout}\nstderr={proc.stderr}')
        self.assertEqual(json.loads(proc.stdout.strip()), {'ok': True})


if __name__ == '__main__':
    unittest.main()
