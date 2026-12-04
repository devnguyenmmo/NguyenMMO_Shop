"""Measure real OAuth checks against a read-only inventory sample; never save tokens."""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dotenv import dotenv_values
from sqlalchemy import create_engine, text
from app.utils.database import postgres_config
from api import parse_oauth2_account_line
from check_email import check_oauth2_accounts_headless


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--count', type=int, default=5000)
    parser.add_argument('--unique-count', type=int)
    parser.add_argument('--workers', type=int, default=80)
    parser.add_argument('--deadline', type=float, default=90)
    parser.add_argument('--product', type=int, default=11)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if not 1 <= args.count <= 10000 or not 1 <= args.workers <= 500:
        parser.error('count must be 1..10000; workers must be 1..500')
    unique_count = args.unique_count or args.count
    if not 1 <= unique_count <= args.count or args.count % unique_count:
        parser.error('unique-count must divide count exactly')
    cfg = dotenv_values(ROOT / '.env')
    url, options = postgres_config(cfg['DATABASE_URL'])
    if cfg.get('LOCAL_POSTGRES_ENABLED') != '1' or url.host != '127.0.0.1':
        raise RuntimeError('This benchmark requires the configured local inventory.')
    engine = create_engine(url, **options)
    load_start = time.perf_counter()
    try:
        with engine.connect() as connection:
            connection.execute(text('SET TRANSACTION READ ONLY'))
            rows = connection.execute(text('''SELECT account_data FROM account_items
                WHERE product_id=:product AND is_deleted=FALSE
                ORDER BY is_sold,id LIMIT :count'''),
                {'product': args.product, 'count': unique_count}).scalars().all()
    finally:
        engine.dispose()
    if len(rows) != unique_count:
        raise RuntimeError('Not enough accounts for the requested benchmark.')
    parsed = [parse_oauth2_account_line(row) for row in rows]
    if not all(parsed):
        raise RuntimeError('The sample contains malformed input; refusing a misleading benchmark.')
    if len({p['email'].lower() for p in parsed}) != unique_count:
        raise RuntimeError('The source sample does not contain distinct accounts.')
    lines = [f"{p['email']}|x|{p['refresh_token']}|{p['client_id']}" for p in parsed] * (args.count // unique_count)
    sample_digest = hashlib.sha256('\n'.join(p['email'].lower() for p in parsed).encode()).hexdigest()
    load_seconds = time.perf_counter() - load_start
    completed = []
    categories = Counter()
    started = time.perf_counter()

    def receive(index, status, detail):
        elapsed = time.perf_counter() - started
        completed.append(elapsed)
        category = status
        if status == 'unknown':
            category = next((key for key in ('invalid_grant', 'invalid_client', 'HTTP 429', 'HTTP 503')
                             if key in detail), 'other_unknown')
        categories[category] += 1
        if len(completed) in (1, 1000, 3000, args.count):
            print(json.dumps({'completed': len(completed), 'seconds': round(elapsed, 3)}), flush=True)

    results = check_oauth2_accounts_headless(lines, max_workers=args.workers,
        deadline_seconds=args.deadline, on_result=receive)
    seconds = time.perf_counter() - started
    counts = Counter(results.values())
    report = dict(timestamp=datetime.now(timezone.utc).isoformat(), count=args.count,
        workers=args.workers, unique_accounts=unique_count, repetitions=args.count//unique_count,
        sample_sha256=sample_digest, sample_load_seconds=round(load_seconds, 3),
        checker_seconds=round(seconds, 3), completed=len(completed), counts=dict(counts),
        response_categories=dict(categories), accounts_per_second=round(args.count/seconds, 2),
        all_responses_under_3_seconds=seconds < 3 and len(completed) == args.count,
        all_definitive_under_3_seconds=seconds < 3 and counts['live']+counts['die'] == args.count,
        inventory_updates=0, cache_used=False)
    if args.output:
        args.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report), flush=True)


if __name__ == '__main__':
    main()
