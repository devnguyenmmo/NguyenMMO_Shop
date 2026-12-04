// No scheduled pings: Render Free may sleep. Requests wake it on demand.
// Local healthy: re-check every 15s. Local down (power cut): skip local for 60s,
// so visitors go straight to Render instead of probing the dead machine each time.
const OK_CACHE_MS = 15000;
const DOWN_CACHE_MS = 60000;
const MAX_URL_LENGTH = 4094;
const MAX_BODY_BYTES = 32 * 1024 * 1024;
const MAX_EDGE_KEYS = 10000;
const DEFAULT_EDGE_RATE_LIMIT = 600;
const DEFAULT_EDGE_WINDOW_MS = 60000;
const ALLOWED_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);
const STRIPPED_HEADERS = [
    'Host',
    'Forwarded',
    'X-Real-IP',
    'X-Forwarded-For',
    'X-Forwarded-Host',
    'X-Forwarded-Proto',
    'X-Forwarded-Port',
    'X-Forwarded-Scheme',
    'True-Client-IP',
    'Client-IP',
    'X-Original-URL',
    'X-Rewrite-URL',
    'X-Custom-IP-Authorization',
];
const IPV4_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

function isValidIp(raw) {
    if (typeof raw !== 'string') return false;
    const value = raw.trim();
    if (!value || value.length > 45 || /[\s,]/.test(value)) return false;
    if (IPV4_RE.test(value)) return true;
    if (!value.includes(':')) return false;
    try {
        new URL(`http://[${value}]/`);
        return true;
    } catch {
        return false;
    }
}

function parsePositiveInt(raw, fallback) {
    if (raw === undefined || raw === null || raw === '') return fallback;
    const parsed = Number(raw);
    return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : fallback;
}

export function createFailover(fetchOrigin = fetch) {
    let health = { origin: '', until: 0, ok: false };
    const edgeBuckets = new Map();

    function checkEdgeRateLimit(ip, env) {
        if (!ip || env.EDGE_RATE_LIMIT === '0') return null;
        const limit = parsePositiveInt(env.EDGE_RATE_LIMIT, DEFAULT_EDGE_RATE_LIMIT);
        const windowMs = parsePositiveInt(env.EDGE_RATE_WINDOW_MS, DEFAULT_EDGE_WINDOW_MS);
        const now = Date.now();

        let entry = edgeBuckets.get(ip);
        if (entry && now - entry.start < windowMs) {
            edgeBuckets.delete(ip);
            edgeBuckets.set(ip, entry);
            if (entry.count >= limit) {
                const retryAfter = Math.max(1, Math.ceil((entry.start + windowMs - now) / 1000));
                return new Response('Too Many Requests', {
                    status: 429,
                    headers: {
                        'Retry-After': String(retryAfter),
                        'Cache-Control': 'no-store',
                    },
                });
            }
            entry.count += 1;
            return null;
        }

        if (entry) {
            edgeBuckets.delete(ip);
        } else if (edgeBuckets.size >= MAX_EDGE_KEYS) {
            for (const [k, b] of edgeBuckets.entries()) {
                if (now - b.start >= windowMs) edgeBuckets.delete(k);
                if (edgeBuckets.size < MAX_EDGE_KEYS) break;
            }
            while (edgeBuckets.size >= MAX_EDGE_KEYS) {
                const oldestKey = edgeBuckets.keys().next().value;
                edgeBuckets.delete(oldestKey);
            }
        }

        edgeBuckets.set(ip, { start: now, count: 1 });
        return null;
    }

    async function timedFetch(request, timeout) {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeout);
        try {
            return await fetchOrigin(request, { signal: controller.signal, redirect: 'manual' });
        } finally {
            clearTimeout(timer);
        }
    }

    return async function handle(request, env) {
        const publicUrl = new URL(request.url);
        let primary, backup;
        try {
            primary = new URL(env.PRIMARY_ORIGIN);
            backup = new URL(env.BACKUP_ORIGIN);
            for (const origin of [primary, backup]) {
                if (origin.protocol !== 'https:' || origin.username || origin.password ||
                    origin.pathname !== '/' || origin.search || origin.hash ||
                    origin.hostname === publicUrl.hostname) throw new Error('Invalid origin');
            }
            if (primary.host === backup.host || !env.ORIGIN_SECRET || env.ORIGIN_SECRET.length < 32) {
                throw new Error('Invalid configuration');
            }
        } catch {
            return new Response('Failover configuration unavailable', { status: 503 });
        }

        const method = (request.method || 'GET').toUpperCase();
        if (!ALLOWED_METHODS.has(method)) {
            return new Response('Method Not Allowed', { status: 405, headers: { 'Cache-Control': 'no-store' } });
        }
        if (publicUrl.pathname.length + publicUrl.search.length > MAX_URL_LENGTH) {
            return new Response('URI Too Long', { status: 414, headers: { 'Cache-Control': 'no-store' } });
        }
        const clHeader = request.headers.get('Content-Length');
        if (clHeader !== null) {
            const clRaw = clHeader.trim();
            if (!/^\d+$/.test(clRaw)) {
                return new Response('Bad Request', { status: 400, headers: { 'Cache-Control': 'no-store' } });
            }
            const clBytes = Number(clRaw);
            if (!Number.isSafeInteger(clBytes) || clBytes > MAX_BODY_BYTES) {
                return new Response('Payload Too Large', { status: 413, headers: { 'Cache-Control': 'no-store' } });
            }
        }

        const rawCfIp = request.headers.get('CF-Connecting-IP');
        const validClientIp = rawCfIp && isValidIp(rawCfIp) ? rawCfIp.trim() : null;
        const rateLimited = checkEdgeRateLimit(validClientIp, env);
        if (rateLimited) return rateLimited;

        const headers = new Headers(request.headers);
        for (const name of STRIPPED_HEADERS) {
            headers.delete(name);
        }
        if (validClientIp) {
            headers.set('CF-Connecting-IP', validClientIp);
            headers.set('X-Real-IP', validClientIp);
        } else {
            headers.delete('CF-Connecting-IP');
        }
        headers.set('X-Forwarded-Host', publicUrl.host);
        headers.set('X-Forwarded-Proto', 'https');
        headers.set('X-Failover-Key', env.ORIGIN_SECRET);
        const originRequest = origin => {
            const url = new URL(origin);
            url.pathname = publicUrl.pathname;
            url.search = publicUrl.search;
            return new Request(new Request(url, request), { headers, redirect: 'manual' });
        };
        const unavailable = () => new Response(
            'Dịch vụ tạm gián đoạn. Nếu vừa mua hàng hoặc nạp tiền, kiểm tra lịch sử trước khi thử lại.',
            { status: 503, headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' } },
        );
        // One bot owner; do not send webhook updates to the local instance.
        const webhook = publicUrl.pathname.startsWith('/telegram/webhook/');
        let localReady = false;
        if (!webhook) {
            if (health.origin === primary.origin && Date.now() < health.until) {
                localReady = health.ok;
            } else {
                // Keep only completed results across requests. Pending fetch/body I/O
                // belongs to the request that created it in the Workers runtime.
                let ok = false;
                try {
                    const response = await timedFetch(new Request(new URL('/health/ready', primary), {
                        headers: { 'X-Failover-Key': env.ORIGIN_SECRET },
                    }), 8000);
                    ok = response.status === 200 && (await response.text()) === 'ready';
                } catch { /* Tunnel, app, or DB unavailable. */ }
                health = { origin: primary.origin, ok, until: Date.now() + (ok ? OK_CACHE_MS : DOWN_CACHE_MS) };
                localReady = ok;
            }
        }
        const safe = ['GET', 'HEAD'].includes(method) && (request.headers.get('Upgrade') || '').toLowerCase() !== 'websocket';
        const selected = localReady ? primary : backup;
        const tagOrigin = (response, origin) => {
            const tagged = new Response(response.body, response);
            tagged.headers.set('X-Shop-Origin', origin);
            return tagged;
        };
        try {
            const response = await timedFetch(originRequest(selected), localReady && safe ? 20000 : 65000);
            if (!localReady || !safe || ![502, 503, 504, 530].includes(response.status)) {
                return tagOrigin(response, localReady ? 'local' : 'render');
            }
            if (response.body) await response.body.cancel();
        } catch {
            if (!localReady || !safe) return unavailable(); // Never replay writes, even after a timeout.
        }
        health = { origin: primary.origin, ok: false, until: Date.now() + DOWN_CACHE_MS };
        try {
            return tagOrigin(await timedFetch(originRequest(backup), 65000), 'render');
        } catch {
            return unavailable();
        }
    };
}

export default { fetch: createFailover() };
