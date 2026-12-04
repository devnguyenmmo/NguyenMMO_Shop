"""Đo độ trễ web + Telegram bot (p50/p95/p99) có thể tái lập.

Ba lệnh con:

  serve      Chạy 1 instance benchmark của app (code ở --root) bằng Waitress, giống prod
             (threads=64) nhưng: DB = --database-url (nên dùng DB clone, vd shop_bench),
             rate limit tắt, không Cloudflare, không job nền, client Telegram bị stub
             (không gọi mạng), webhook secret cố định = BENCH_WEBHOOK_SECRET.

  web        Bắn tải HTTP vào --base-url: mỗi path chạy --requests request với
             --concurrency luồng (keep-alive). In p50/p95/p99/max (client-side,
             gồm cả TCP + Waitress) và p50/p95 của Server-Timing app;dur nếu có.

  telegram   Bắn update Telegram giả (đúng định dạng Bot API) vào webhook
             POST {base}/telegram/webhook/<secret> (reply inline trong response) và đo
             tương tự. Thời gian = toàn bộ xử lý phía server cho 1 update.

Ví dụ (xem docs/PERFORMANCE.md):
  python tools/perf_bench.py serve --root . --port 5100 --database-url postgresql://.../shop_bench?sslmode=disable
  python tools/perf_bench.py web --base-url http://127.0.0.1:5100 --concurrency 10 --requests 300
  python tools/perf_bench.py telegram --base-url http://127.0.0.1:5100 --concurrency 4 --requests 200
"""

import argparse
import importlib.util
import json
import os
import statistics
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

BENCH_WEBHOOK_SECRET = 'bench-webhook-secret-0123456789abcdef'
DEFAULT_WEB_PATHS = ['/', '/products/', '/policy', '/auth/']
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# --------------------------------------------------------------------- stats
def pct(sorted_xs, p):
    """Percentile nearest-rank (p trong [0,100])."""
    if not sorted_xs:
        return float('nan')
    k = max(0, min(len(sorted_xs) - 1, int(round(p / 100.0 * len(sorted_xs) + 0.5)) - 1))
    return sorted_xs[k]


def summarize(name, samples, server_ms, statuses, wall):
    xs = sorted(samples)
    sv = sorted(server_ms)
    ok = sum(c for s, c in statuses.items() if 200 <= s < 400)
    return {
        'name': name,
        'n': len(xs),
        'ok': ok,
        'errors': len(xs) - ok,
        'statuses': {str(k): v for k, v in sorted(statuses.items())},
        'rps': round(len(xs) / wall, 1) if wall > 0 else 0,
        'p50': round(pct(xs, 50), 2),
        'p95': round(pct(xs, 95), 2),
        'p99': round(pct(xs, 99), 2),
        'mean': round(statistics.fmean(xs), 2) if xs else None,
        'max': round(xs[-1], 2) if xs else None,
        'srv_p50': round(pct(sv, 50), 2) if sv else None,
        'srv_p95': round(pct(sv, 95), 2) if sv else None,
        'srv_p99': round(pct(sv, 99), 2) if sv else None,
    }


def print_table(rows, title):
    print(f'\n== {title} ==')
    hdr = (f"{'endpoint':<30}{'n':>6}{'err':>5}{'rps':>8}{'p50':>9}{'p95':>9}{'p99':>9}"
           f"{'max':>9}{'srv50':>8}{'srv95':>8}")
    print(hdr)
    print('-' * len(hdr))
    for r in rows:
        srv50 = '-' if r['srv_p50'] is None else f"{r['srv_p50']:.1f}"
        srv95 = '-' if r['srv_p95'] is None else f"{r['srv_p95']:.1f}"
        print(f"{r['name'][:29]:<30}{r['n']:>6}{r['errors']:>5}{r['rps']:>8}"
              f"{r['p50']:>9.2f}{r['p95']:>9.2f}{r['p99']:>9.2f}{r['max']:>9.2f}{srv50:>8}{srv95:>8}")
    print('(ms; p50/p95/p99/max = client-side round trip; srv = Server-Timing app;dur)')
    for r in rows:
        if r['errors']:
            print(f"  ! {r['name']}: statuses={r['statuses']}")


def _server_timing(resp):
    raw = resp.headers.get('Server-Timing', '')
    for part in raw.split(','):
        part = part.strip()
        if part.startswith('app') and 'dur=' in part:
            try:
                return float(part.split('dur=')[1].split(';')[0])
            except ValueError:
                return None
    return None


def run_load(name, make_request, total, concurrency, warmup):
    """make_request(session, i) -> requests.Response. Trả summary dict."""
    import requests

    local = threading.local()

    def session():
        s = getattr(local, 's', None)
        if s is None:
            s = local.s = requests.Session()
        return s

    for i in range(warmup):
        make_request(session(), -1 - i).content

    samples, server_ms, statuses = [], [], {}
    lock = threading.Lock()

    def one(i):
        s = session()
        t0 = time.perf_counter()
        try:
            r = make_request(s, i)
            r.content  # đọc hết body
            dt = (time.perf_counter() - t0) * 1000
            code = r.status_code
            st = _server_timing(r)
        except Exception:
            dt, code, st = (time.perf_counter() - t0) * 1000, 0, None
        with lock:
            samples.append(dt)
            statuses[code] = statuses.get(code, 0) + 1
            if st is not None:
                server_ms.append(st)

    t_start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=concurrency) as ex:
        list(ex.map(one, range(total)))
    wall = time.perf_counter() - t_start
    return summarize(name, samples, server_ms, statuses, wall)


def emit(rows, title, args):
    print_table(rows, title)
    if args.json_out:
        payload = {
            'title': title,
            'time': time.strftime('%Y-%m-%dT%H:%M:%S%z'),
            'args': {k: v for k, v in vars(args).items() if k != 'func'},
            'results': rows,
        }
        os.makedirs(os.path.dirname(os.path.abspath(args.json_out)), exist_ok=True)
        with open(args.json_out, 'w', encoding='utf-8') as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
        print(f'-> {args.json_out}')
    worst = max((r['p95'] for r in rows), default=0)
    errors = sum(r['errors'] for r in rows)
    if args.max_p95 is not None:
        verdict = 'PASS' if worst < args.max_p95 and errors == 0 else 'FAIL'
        print(f'\nVERDICT {verdict}: worst p95={worst:.2f}ms (limit {args.max_p95}ms), errors={errors}')
        return 0 if verdict == 'PASS' else 1
    return 0


# ----------------------------------------------------------------------- web
def cmd_web(args):
    base = args.base_url.rstrip('/')
    paths = args.paths or DEFAULT_WEB_PATHS
    rows = []
    for path in paths:
        url = base + path
        rows.append(run_load(f'GET {path}', lambda s, i, u=url: s.get(u, timeout=30, allow_redirects=False),
                             args.requests, args.concurrency, args.warmup))
    return emit(rows, f'WEB {base} c={args.concurrency} n={args.requests}/endpoint', args)


# ------------------------------------------------------------------ telegram
def _tg_user(uid):
    return {'id': uid, 'is_bot': False, 'first_name': f'Bench{uid}', 'username': f'bench{uid}'}


def _tg_message(uid, text, n):
    return {'update_id': n, 'message': {'message_id': n, 'from': _tg_user(uid), 'date': int(time.time()),
                                        'chat': {'id': uid, 'type': 'private'}, 'text': text}}


def _tg_callback(uid, data, n):
    return {'update_id': n, 'callback_query': {'id': f'cb{n}', 'from': _tg_user(uid), 'data': data,
                                               'message': {'message_id': 7, 'chat': {'id': uid, 'type': 'private'}}}}


def cmd_telegram(args):
    import requests

    base = args.base_url.rstrip('/')
    url = f'{base}/telegram/webhook/{args.secret}'
    headers = {'X-Telegram-Bot-Api-Secret-Token': args.secret}
    counter = {'n': 0}
    lock = threading.Lock()

    def next_id():
        with lock:
            counter['n'] += 1
            return counter['n']

    # Mỗi luồng 1 user Telegram riêng (lock theo chat -> không xếp hàng giả tạo).
    uids = [args.uid_base + k for k in range(max(1, args.concurrency))]
    s = requests.Session()
    for uid in uids:  # đăng ký user bench
        r = s.post(url, json=_tg_message(uid, '/start', next_id()), headers=headers, timeout=30)
        if r.status_code != 200:
            sys.exit(f'Webhook trả {r.status_code} - sai secret / bot chưa bật? ({url})')

    flows = [('cmd /start', lambda uid, n: _tg_message(uid, '/start', n)),
             ('cmd /menu', lambda uid, n: _tg_message(uid, '/menu', n)),
             ('cb nav:catalog', lambda uid, n: _tg_callback(uid, 'nav:catalog', n)),
             ('cb wal (wallet)', lambda uid, n: _tg_callback(uid, 'wal', n)),
             ('cb ord:0 (orders)', lambda uid, n: _tg_callback(uid, 'ord:0', n)),
             ('msg free text', lambda uid, n: _tg_message(uid, 'xin chao', n))]
    if args.category_id:
        flows.append((f'cb cat:{args.category_id}', lambda uid, n: _tg_callback(uid, f'cat:{args.category_id}:0', n)))
    if args.product_id:
        flows.append((f'cb prod:{args.product_id}', lambda uid, n: _tg_callback(uid, f'prod:{args.product_id}', n)))

    rows = []
    for name, build in flows:
        def make(sess, i, build=build):
            uid = uids[abs(i) % len(uids)]
            return sess.post(url, json=build(uid, next_id()), headers=headers, timeout=30)
        rows.append(run_load(name, make, args.requests, args.concurrency, args.warmup))
    return emit(rows, f'TELEGRAM webhook {base} c={args.concurrency} n={args.requests}/flow', args)


# --------------------------------------------------------------------- serve
def _stub_telegram_client():
    from telegram_bot import client as C

    def call(self, method, timeout=15, **params):
        return {'username': 'bench_bot'} if method == 'getMe' else {}

    C.TelegramClient.call = call
    C.TelegramClient.call_async = lambda self, method, lane_key=0, **params: None
    C.TelegramClient.submit = lambda self, lane_key, fn: None
    C.TelegramClient.send_document = lambda self, *a, **k: True
    C.TelegramClient.send_photo = lambda self, *a, **k: ('', 1)


def cmd_serve(args):
    root = os.path.abspath(args.root)
    if not args.database_url:
        sys.exit('--database-url (hoặc BENCH_DATABASE_URL) là bắt buộc; dùng DB clone, KHÔNG dùng DB prod.')
    os.chdir(root)
    sys.path.insert(0, root)
    from dotenv import load_dotenv
    load_dotenv(os.path.join(root, '.env'), override=False)
    # Worktree baseline (git) không có .env -> dùng chung .env của repo chứa tool để so sánh công bằng.
    load_dotenv(os.path.join(REPO_ROOT, '.env'), override=False)
    os.environ.update({
        'DATABASE_URL': args.database_url,
        'TELEGRAM_MODE': 'webhook',
        'TELEGRAM_WEBHOOK_BASE': 'https://bench.invalid',
        'TELEGRAM_WEBHOOK_SECRET': BENCH_WEBHOOK_SECRET,
        'RUN_BACKGROUND_JOBS': '0',
        'RATE_LIMIT_ENABLED': '0',
        'CLOUDFLARE_TUNNEL_ENABLED': '0',
        'FAILOVER_ENABLED': '0',
        'ENABLE_SERVER_TIMING': '1',
        'ACCESS_LOG_ENABLED': '1' if args.access_log else '0',
    })
    _stub_telegram_client()
    spec = importlib.util.spec_from_file_location('bench_shop_app', os.path.join(root, 'app.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    app = module.create_app()
    app.config['RATE_LIMIT_ENABLED'] = False

    import telegram_bot
    print(f'[bench] root={root} port={args.port} bot={"yes" if telegram_bot.get_bot() else "no"}', flush=True)
    from waitress import serve
    serve(app, host='127.0.0.1', port=args.port, threads=64, channel_timeout=120,
          connection_limit=1000, backlog=1024, _quiet=True)


# ---------------------------------------------------------------------- main
def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest='cmd', required=True)

    def common(sp):
        sp.add_argument('--base-url', default='http://127.0.0.1:5000')
        sp.add_argument('--concurrency', type=int, default=10)
        sp.add_argument('--requests', type=int, default=200, help='số request đo cho MỖI endpoint/flow')
        sp.add_argument('--warmup', type=int, default=10)
        sp.add_argument('--json-out')
        sp.add_argument('--max-p95', type=float, help='ngưỡng p95 (ms) -> in VERDICT, exit 1 nếu vượt/có lỗi')

    w = sub.add_parser('web')
    common(w)
    w.add_argument('--paths', nargs='*')
    w.set_defaults(func=cmd_web)

    t = sub.add_parser('telegram')
    common(t)
    t.add_argument('--secret', default=BENCH_WEBHOOK_SECRET)
    t.add_argument('--uid-base', type=int, default=990_000_001)
    t.add_argument('--category-id', type=int)
    t.add_argument('--product-id', type=int)
    t.set_defaults(func=cmd_telegram)

    s = sub.add_parser('serve')
    s.add_argument('--root', default='.')
    s.add_argument('--port', type=int, default=5100)
    s.add_argument('--database-url', default=os.environ.get('BENCH_DATABASE_URL'))
    s.add_argument('--access-log', action='store_true')
    s.set_defaults(func=cmd_serve)

    args = p.parse_args(argv)
    return args.func(args) or 0


if __name__ == '__main__':
    sys.exit(main())
