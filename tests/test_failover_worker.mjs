import assert from 'node:assert/strict';
import { createFailover } from '../cloudflare/worker.mjs';
const env = { PRIMARY_ORIGIN: 'https://local.example.com', BACKUP_ORIGIN: 'https://backup.onrender.com', ORIGIN_SECRET: 'x'.repeat(32) };
const request = (method = 'GET', path = '/') => new Request('https://nguyenmmo.store' + path, {
    method, ...(method === 'POST' ? { body: 'quantity=1' } : {}),
});

for (const online of [true, false]) {
    const calls = [];
    const handle = createFailover(async req => {
        const url = new URL(req.url);
        assert.equal(req.headers.get('X-Failover-Key'), env.ORIGIN_SECRET);
        if (url.pathname !== '/health/ready') assert.equal(req.headers.get('X-Forwarded-Host'), 'nguyenmmo.store');
        calls.push(url.host + url.pathname);
        if (url.pathname === '/health/ready') return new Response(online ? 'ready' : 'offline', { status: online ? 200 : 503 });
        return new Response(url.host);
    });
    const response = await handle(request('POST'), env);
    assert.equal(response.headers.get('X-Shop-Origin'), online ? 'local' : 'render');
    assert.equal(await response.text(), online ? 'local.example.com' : 'backup.onrender.com');
    assert.equal(calls.length, 2);
}
for (const method of ['GET', 'POST']) {
    let backupCalls = 0;
    const handle = createFailover(async req => {
        const url = new URL(req.url);
        if (url.pathname === '/health/ready') return new Response('ready');
        if (url.host === 'local.example.com') throw new Error('power lost');
        backupCalls++;
        return new Response('backup');
    });
    const response = await handle(request(method), env);
    assert.equal(response.status, method === 'GET' ? 200 : 503);
    if (method === 'GET') assert.equal(response.headers.get('X-Shop-Origin'), 'render');
    assert.equal(backupCalls, method === 'GET' ? 1 : 0);
}
{
    const handle = createFailover(async req => {
        const url = new URL(req.url);
        assert.equal(url.host, 'backup.onrender.com');
        assert.equal(await req.text(), 'quantity=1');
        return new Response('ok');
    });
    assert.equal((await handle(request('POST', '/telegram/webhook/test'), env)).status, 200);
}
{
    const handle = createFailover(async req => {
        const url = new URL(req.url);
        assert.equal(url.host, 'local.example.com'); // //evil must not become an upstream host.
        return new Response(url.pathname === '/health/ready' ? 'ready' : 'ok');
    });
    assert.equal((await handle(request('GET', '//evil.example/path'), env)).status, 200);
    assert.equal((await handle(request(), { ...env, PRIMARY_ORIGIN: 'https://nguyenmmo.store' })).status, 503);
}
{
    let probes = 0;
    let release;
    const gate = new Promise(resolve => { release = resolve; });
    const handle = createFailover(async req => {
        if (new URL(req.url).pathname === '/health/ready') {
            probes++;
            await gate;
            return new Response('ready');
        }
        return new Response('ok');
    });
    const first = handle(request(), env);
    const second = handle(request(), env);
    assert.equal(probes, 2, 'Pending probes must belong to separate requests');
    release();
    assert.equal((await first).status, 200);
    assert.equal((await second).status, 200);
    assert.equal((await handle(request(), env)).status, 200);
    assert.equal(probes, 2, 'Completed health results remain cached');
}
{
    const origSetTimeout = globalThis.setTimeout;
    const origClearTimeout = globalThis.clearTimeout;
    try {
        let nextId = 1;
        let timers = new Map();
        globalThis.setTimeout = (fn, ms) => {
            const id = nextId++;
            timers.set(id, { fn, ms });
            return id;
        };
        globalThis.clearTimeout = id => timers.delete(id);

        const advanceTo = async limitMs => {
            for (const [id, entry] of [...timers.entries()]) {
                if (entry.ms <= limitMs) {
                    timers.delete(id);
                    entry.fn();
                }
            }
            await Promise.resolve();
        };

        // Probe taking 3s (past old 2.5s limit) must not abort before 8s.
        {
            const handle = createFailover((req, init) => new Promise((resolve, reject) => {
                if (new URL(req.url).pathname === '/health/ready') {
                    init.signal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')));
                    Promise.resolve().then(async () => {
                        await advanceTo(2500);
                        if (!init.signal.aborted) resolve(new Response('ready'));
                    });
                    return;
                }
                resolve(new Response('ok'));
            }));
            const res = await handle(request(), env);
            assert.equal(res.headers.get('X-Shop-Origin'), 'local');
        }

        // Probe exceeding 8s must abort and fail over to Render.
        timers.clear();
        {
            const handle = createFailover((req, init) => new Promise((resolve, reject) => {
                if (new URL(req.url).pathname === '/health/ready') {
                    init.signal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')));
                    Promise.resolve().then(() => advanceTo(8000));
                    return;
                }
                resolve(new Response('backup'));
            }));
            const res = await handle(request(), env);
            assert.equal(res.headers.get('X-Shop-Origin'), 'render');
        }
    } finally {
        globalThis.setTimeout = origSetTimeout;
        globalThis.clearTimeout = origClearTimeout;
    }
}
{
    // Local mất điện: sau 1 lần probe lỗi, các request tiếp theo đi thẳng Render, không gọi local.
    const realNow = Date.now;
    let now = 1_000_000;
    Date.now = () => now;
    try {
        let localCalls = 0;
        let localUp = false;
        const handle = createFailover(async req => {
            const url = new URL(req.url);
            if (url.host === 'local.example.com') {
                localCalls++;
                if (!localUp) throw new Error('power lost');
                return new Response(url.pathname === '/health/ready' ? 'ready' : 'local');
            }
            return new Response('backup');
        });
        assert.equal((await handle(request(), env)).headers.get('X-Shop-Origin'), 'render');
        assert.equal(localCalls, 1, 'only the first request probes the dead machine');
        for (let i = 0; i < 5; i++) {
            now += 10_000;  // 50s later: still inside the down window
            assert.equal((await handle(request(), env)).headers.get('X-Shop-Origin'), 'render');
        }
        assert.equal(localCalls, 1, 'no calls to local while it is marked down');
        localUp = true;
        now += 15_000;  // past 60s: re-probe local, it is back
        assert.equal((await handle(request(), env)).headers.get('X-Shop-Origin'), 'local');
        assert.equal(localCalls, 3);
    } finally {
        Date.now = realNow;
    }
}
console.log('Worker failover checks passed');
