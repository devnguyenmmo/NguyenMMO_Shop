import pathlib as _pathlib, sys as _sys
_PROJECT_ROOT = str(_pathlib.Path(__file__).resolve().parent.parent)
if _PROJECT_ROOT not in _sys.path:
    _sys.path.insert(0, _PROJECT_ROOT)
"""Synchronize schema, rows, and SERIAL sequences from source PostgreSQL to target Neon PostgreSQL.

Reads source DATABASE_URL from .env and target SG_DATABASE_URL_DIRECT from .env.singapore by default.
Never modifies the source database. Supports --check (read-only verification) and --resync (atomic
truncate + re-copy inside a single transaction for final cutover sync).
"""

import argparse
import os
from pathlib import Path
import sys
import time

from dotenv import dotenv_values
from sqlalchemy import String, create_engine, func, inspect, literal, select, text
from sqlalchemy.exc import SQLAlchemyError

from app.utils.database import postgres_config
from migrate_to_neon import copy_tables, fingerprint, verify_tables
from models import db

ROOT = Path(__file__).resolve().parent.parent


def _load_urls(env_file: Path, sg_env_file: Path):
    src_vals = dotenv_values(env_file) if env_file.exists() else {}
    sg_vals = dotenv_values(sg_env_file) if sg_env_file.exists() else {}
    source_url = (
        os.environ.get('SOURCE_DATABASE_URL')
        or src_vals.get('DATABASE_URL_UNPOOLED')
        or src_vals.get('DATABASE_URL')
    )
    target_direct_url = (
        os.environ.get('SG_DATABASE_URL_DIRECT')
        or sg_vals.get('SG_DATABASE_URL_DIRECT')
    )
    target_pooled_url = (
        os.environ.get('SG_DATABASE_URL')
        or sg_vals.get('SG_DATABASE_URL')
    )
    return source_url, target_direct_url, target_pooled_url


def validate_postgres_source(connection):
    inspector = inspect(connection)
    actual = set(inspector.get_table_names())
    expected = set(db.metadata.tables)
    if actual != expected:
        raise ValueError(
            f'Source table mismatch: missing={sorted(expected - actual)}, extra={sorted(actual - expected)}'
        )
    counts = {}
    for table in db.metadata.sorted_tables:
        columns = {c['name'] for c in inspector.get_columns(table.name)}
        if columns != set(table.c.keys()):
            raise ValueError(f'Source column mismatch in table {table.name}.')
        counts[table.name] = fingerprint(connection, table)[0]
    return counts


def resync_existing_target(source, target):
    """Truncate and re-import all tables inside the caller's transaction."""
    quoted_tables = [
        target.dialect.identifier_preparer.quote(t.name)
        for t in reversed(db.metadata.sorted_tables)
    ]
    target.exec_driver_sql(f"TRUNCATE TABLE {', '.join(quoted_tables)} RESTART IDENTITY CASCADE")

    sequences = []
    for table in db.metadata.sorted_tables:
        query = select(table).order_by(*table.primary_key.columns)
        with source.execute(query) as rows:
            for batch in rows.mappings().partitions(500):
                target.execute(table.insert().values([dict(row) for row in batch]))
        for column in table.primary_key.columns:
            quoted_table = target.dialect.identifier_preparer.quote(table.name)
            sequence = func.pg_get_serial_sequence(
                literal(str(quoted_table), type_=String),
                literal(str(column.name), type_=String),
            )
            maximum = select(func.max(column)).scalar_subquery()
            statement = select(
                func.setval(
                    sequence,
                    func.greatest(func.coalesce(maximum, 1), 1),
                    func.coalesce(maximum >= 1, False),
                )
            )
            sequences.append(
                str(statement.compile(dialect=target.dialect, compile_kwargs={'literal_binds': True}))
            )
    if sequences:
        target.exec_driver_sql(';\n'.join(sequences))
    return verify_tables(source, target)


def benchmark_ping(engine, rounds=4):
    samples = []
    with engine.connect() as conn:
        conn.execute(text('SELECT 1')).scalar()  # warm connection/TLS
        for _ in range(rounds):
            t0 = time.perf_counter()
            conn.execute(text('SELECT 1')).scalar()
            samples.append((time.perf_counter() - t0) * 1000.0)
    return min(samples), sum(samples) / len(samples)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--env-file', type=Path, default=ROOT / '.env')
    parser.add_argument('--sg-env-file', type=Path, default=ROOT / '.env.singapore')
    parser.add_argument('--check', action='store_true', help='Verify parity and latency without writing.')
    parser.add_argument('--resync', action='store_true', help='Re-sync rows into an already initialized target DB.')
    args = parser.parse_args()

    source_url, target_direct_url, target_pooled_url = _load_urls(args.env_file, args.sg_env_file)
    if not source_url:
        parser.error('Missing source DATABASE_URL in .env.')
    if not target_direct_url:
        parser.error('Missing SG_DATABASE_URL_DIRECT in .env.singapore.')

    src_u, src_opts = postgres_config(source_url)
    tgt_u, tgt_opts = postgres_config(target_direct_url)
    if src_u.host == tgt_u.host and src_u.database == tgt_u.database:
        raise ValueError('Source and target point to the same database; aborting.')
    if '-pooler' in tgt_u.host.split('.')[0]:
        raise ValueError('Target migration URL must be direct (non-pooler).')

    source_engine = create_engine(src_u, **src_opts)
    target_engine = create_engine(tgt_u, **tgt_opts)
    pooled_engine = None
    if target_pooled_url:
        pool_u, pool_opts = postgres_config(target_pooled_url)
        pooled_engine = create_engine(pool_u, **pool_opts)

    try:
        with source_engine.connect() as src_conn:
            src_conn.execute(text('SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY'))
            src_counts = validate_postgres_source(src_conn)
            non_empty = {k: v for k, v in src_counts.items() if v > 0}
            print(f'Source ({src_u.host}): {len(src_counts)} tables, {sum(src_counts.values())} rows -> {non_empty}')

            if args.check:
                with target_engine.connect() as tgt_conn:
                    tgt_tables = inspect(tgt_conn).get_table_names()
                    if not tgt_tables:
                        print(f'Target ({tgt_u.host}): empty (0 tables).')
                    else:
                        verified = verify_tables(src_conn, tgt_conn)
                        print(f'Target ({tgt_u.host}) parity OK: {len(verified)} tables, {sum(verified.values())} rows.')
            else:
                with target_engine.begin() as tgt_tx:
                    tgt_tx.execute(text("SET LOCAL statement_timeout = '60s'"))
                    tgt_tx.execute(text("SET LOCAL lock_timeout = '10s'"))
                    tgt_tx.execute(text('SELECT pg_advisory_xact_lock(734018252)'))
                    existing = inspect(tgt_tx).get_table_names()
                    if existing:
                        if not args.resync:
                            raise ValueError(
                                'Target database already has tables. Re-run with --check to verify or --resync to refresh.'
                            )
                        copied = resync_existing_target(src_conn, tgt_tx)
                    else:
                        copied = copy_tables(src_conn, tgt_tx)

                with target_engine.connect() as tgt_conn:
                    verify_tables(src_conn, tgt_conn)
                if pooled_engine is not None:
                    with pooled_engine.connect() as pool_conn:
                        verify_tables(src_conn, pool_conn)
                print(f'Target ({tgt_u.host}) committed & verified: {len(copied)} tables, {sum(copied.values())} rows.')

        us_min, us_avg = benchmark_ping(source_engine)
        sg_min, sg_avg = benchmark_ping(target_engine)
        print(f'Latency SELECT 1 (warm): US-East min={us_min:.1f}ms avg={us_avg:.1f}ms | SG Direct min={sg_min:.1f}ms avg={sg_avg:.1f}ms')
        if pooled_engine is not None:
            sgp_min, sgp_avg = benchmark_ping(pooled_engine)
            print(f'Latency SELECT 1 (warm): SG Pooled min={sgp_min:.1f}ms avg={sgp_avg:.1f}ms')
    finally:
        source_engine.dispose()
        target_engine.dispose()
        if pooled_engine is not None:
            pooled_engine.dispose()


if __name__ == '__main__':
    try:
        main()
    except SQLAlchemyError as exc:
        print(f'Database operation failed ({type(exc).__name__}). Check connectivity and credentials.', file=sys.stderr)
        sys.exit(1)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)
