"""Copy the shop SQLite database into an empty Neon PostgreSQL database.

Run --check first. Imports run in one transaction and never alter the source.
"""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import time

from dotenv import load_dotenv
from sqlalchemy import Boolean, String, create_engine, func, inspect, literal, select, text, union_all
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.schema import CreateIndex, CreateTable

from app.utils.database import postgres_config
from models import db

ROOT = Path(__file__).resolve().parent


def snapshot_source(source, destination):
    source = Path(source).resolve(strict=True)
    connection = sqlite3.connect(source.as_uri() + '?mode=ro', uri=True, timeout=5)
    backup = sqlite3.connect(str(destination), timeout=5)
    try:
        deadline = time.monotonic() + 10

        def check_timeout(status, remaining, total):
            if time.monotonic() > deadline:
                raise TimeoutError('SQLite backup timed out; source was not changed.')

        connection.backup(backup, pages=256, progress=check_timeout)
        if backup.execute('PRAGMA quick_check').fetchone()[0] != 'ok':
            raise ValueError('SQLite integrity check failed.')
        if backup.execute('PRAGMA foreign_key_check').fetchone():
            raise ValueError('SQLite contains invalid foreign keys.')
    finally:
        backup.close()
        connection.close()


def source_engine(path):
    uri = Path(path).resolve().as_uri() + '?mode=ro'
    return create_engine('sqlite://', creator=lambda: sqlite3.connect(uri, uri=True, timeout=5))


def validate_source(connection):
    inspector = inspect(connection)
    actual = set(inspector.get_table_names()) - {'sqlite_sequence'}
    expected = set(db.metadata.tables)
    if actual != expected:
        raise ValueError(f'Source table mismatch: missing={sorted(expected-actual)}, extra={sorted(actual-expected)}')
    counts = {}
    for table in db.metadata.sorted_tables:
        columns = {c['name'] for c in inspector.get_columns(table.name)}
        if columns != set(table.c.keys()):
            raise ValueError(f'Source schema mismatch in table {table.name}.')
        # SQLite does not enforce VARCHAR lengths or boolean values.
        for column in table.columns:
            quoted = connection.dialect.identifier_preparer.quote(column.name)
            name = connection.dialect.identifier_preparer.quote(table.name)
            if isinstance(column.type, Boolean):
                bad = connection.exec_driver_sql(
                    f'SELECT 1 FROM {name} WHERE {quoted} NOT IN (0, 1) LIMIT 1'
                ).first()
                if bad:
                    raise ValueError(f'Invalid boolean in {table.name}.{column.name}.')
            if isinstance(column.type, String) and column.type.length:
                bad = connection.exec_driver_sql(
                    f'SELECT 1 FROM {name} WHERE length({quoted}) > ? LIMIT 1',
                    (column.type.length,),
                ).first()
                if bad:
                    raise ValueError(f'Value too long in {table.name}.{column.name}.')
        counts[table.name] = fingerprint(connection, table)[0]
    return counts


def fingerprint(connection, table):
    digest = hashlib.sha256()
    count = 0
    query = select(table).order_by(*table.primary_key.columns)
    with connection.execute(query) as rows:
        for row in rows:
            encoded = json.dumps(list(row), default=str, ensure_ascii=True,
                                 separators=(',', ':'), allow_nan=False).encode('utf-8')
            digest.update(encoded + b'\n')
            count += 1
    return count, digest.hexdigest()


def verify_tables(source, target):
    tables = db.metadata.sorted_tables
    # One count query also verifies empty tables, avoiding a round trip per table.
    counts = dict(target.execute(union_all(*[
        select(literal(table.name), func.count()).select_from(table) for table in tables
    ])).all())
    for table in tables:
        expected = fingerprint(source, table)
        if counts[table.name] != expected[0]:
            raise ValueError(f'Row count verification failed for {table.name}.')
        if expected[0] and fingerprint(target, table) != expected:
            raise ValueError(f'Content verification failed for {table.name}.')
    return counts


def copy_tables(source, target):
    """Caller owns the transaction so any failure rolls back the whole import."""
    if inspect(target).get_table_names():
        raise ValueError('Target database is not empty. No existing tables will be overwritten.')
    if target.dialect.name == 'postgresql':
        # The target is empty and these models have no FK cycles. Batch the
        # dependency-ordered DDL into one request without changing its schema.
        ddl = []
        for table in db.metadata.sorted_tables:
            ddl.append(str(CreateTable(table).compile(dialect=target.dialect)))
            ddl.extend(str(CreateIndex(index).compile(dialect=target.dialect))
                       for index in sorted(table.indexes, key=lambda value: value.name))
        target.exec_driver_sql(';\n'.join(ddl))
    else:
        db.metadata.create_all(target)
    sequences = []
    for table in db.metadata.sorted_tables:
        query = select(table).order_by(*table.primary_key.columns)
        with source.execute(query) as rows:
            for batch in rows.mappings().partitions(500):
                # pg8000 executemany sends each row separately. A parameterized
                # multi-value INSERT transfers this bounded batch in one request.
                target.execute(table.insert().values([dict(row) for row in batch]))
        if target.dialect.name == 'postgresql':
            # Preserve imported IDs and advance SERIAL sequences for new rows.
            for column in table.primary_key.columns:
                quoted_table = target.dialect.identifier_preparer.quote(table.name)
                sequence = func.pg_get_serial_sequence(literal(str(quoted_table), type_=String),
                                                       literal(str(column.name), type_=String))
                maximum = select(func.max(column)).scalar_subquery()
                statement = select(func.setval(sequence, func.greatest(func.coalesce(maximum, 1), 1),
                                               func.coalesce(maximum >= 1, False)))
                sequences.append(str(statement.compile(dialect=target.dialect,
                                                       compile_kwargs={'literal_binds': True})))
    if sequences:
        target.exec_driver_sql(';\n'.join(sequences))
    return verify_tables(source, target)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, default=ROOT / 'instance' / 'shop.db')
    parser.add_argument('--check', action='store_true', help='Validate a temporary snapshot without connecting to Neon.')
    args = parser.parse_args()
    load_dotenv(ROOT / '.env', override=False)
    database_url = os.environ.get('DATABASE_URL_UNPOOLED') or os.environ.get('DATABASE_URL')
    if not args.check and not database_url:
        parser.error('DATABASE_URL_UNPOOLED is missing. Add the Neon direct connection string to .env.')

    with tempfile.TemporaryDirectory(prefix='shop-migration-') as directory:
        snapshot = Path(directory) / 'shop.db'
        snapshot_source(args.source, snapshot)
        source = source_engine(snapshot)
        target = None
        try:
            with source.connect() as connection:
                counts = validate_source(connection)
                print(f'Source verified: {len(counts)} tables, {sum(counts.values())} rows.')
                if args.check:
                    return
                url, options = postgres_config(database_url)
                if not url.host.endswith('.neon.tech'):
                    raise ValueError('Expected a Neon host ending in .neon.tech.')
                if '-pooler' in url.host.split('.')[0]:
                    raise ValueError('Migration requires DATABASE_URL_UNPOOLED (a direct Neon connection).')
                backup_dir = ROOT / 'instance' / 'backups'
                backup_dir.mkdir(parents=True, exist_ok=True)
                stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
                backup = backup_dir / f'shop-before-neon-{stamp}.db'
                backup.write_bytes(snapshot.read_bytes())
                print(f'Backup saved: {backup.relative_to(ROOT)}')
                target = create_engine(url, **options)
                with target.begin() as destination:
                    destination.execute(text("SET LOCAL statement_timeout = '30s'"))
                    destination.execute(text("SET LOCAL lock_timeout = '5s'"))
                    destination.execute(text('SELECT pg_advisory_xact_lock(734018251)'))
                    copied = copy_tables(connection, destination)
                with target.connect() as destination:
                    verify_tables(connection, destination)
                print(f'Import committed and verified: {len(copied)} tables, {sum(copied.values())} rows.')
        finally:
            source.dispose()
            if target is not None:
                target.dispose()


if __name__ == '__main__':
    try:
        main()
    except SQLAlchemyError as error:
        # Driver errors can contain row values or credentials; do not log them.
        print(f'Database operation failed ({type(error).__name__}). Check connectivity, credentials and schema.', file=sys.stderr)
        sys.exit(1)
    except (ValueError, OSError, sqlite3.Error) as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
