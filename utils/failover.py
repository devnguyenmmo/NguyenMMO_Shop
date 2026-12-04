"""Optional authenticated Worker ingress and database readiness check.

Security note:
    When ``FAILOVER_ENABLED=1``, direct origin traffic without a valid
    ``X-Failover-Key`` header is rejected with HTTP 403. Production deployments
    MUST provision a high-entropy ``FAILOVER_ORIGIN_SECRET`` (at least 32
    characters, e.g. generated with ``secrets.token_urlsafe(32)``) and a strong
    shared ``SECRET_KEY``.
"""
import atexit
import hmac
import os

from flask import Response, g, request
from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from werkzeug.middleware.proxy_fix import ProxyFix

from models import db


def _build_pg8000_health_engine(app):
    """Create a lightweight autocommit engine so /health/ready uses 1 RTT."""
    uri = app.config.get('SQLALCHEMY_DATABASE_URI')
    if not uri or not str(uri).startswith('postgresql+pg8000'):
        return None
    opts = dict(app.config.get('SQLALCHEMY_ENGINE_OPTIONS') or {})
    connect_args = dict(opts.get('connect_args') or {})
    timeout = connect_args.get('timeout')
    connect_args['timeout'] = min(6, int(timeout)) if timeout else 6
    engine = create_engine(
        uri,
        connect_args=connect_args,
        pool_size=1,
        max_overflow=0,
        pool_timeout=3,
        pool_recycle=240,
        pool_pre_ping=False,
        isolation_level='AUTOCOMMIT',
        hide_parameters=True,
    )
    atexit.register(engine.dispose)
    return engine


def init_failover(app):
    if os.environ.get('FAILOVER_ENABLED') != '1':
        app.config['FAILOVER_ENABLED'] = False
        return
    secret = os.environ.get('FAILOVER_ORIGIN_SECRET', '')
    if len(secret.strip()) < 32:
        raise RuntimeError('FAILOVER_ORIGIN_SECRET must contain at least 32 non-whitespace characters.')
    if not os.environ.get('SECRET_KEY', '').strip():
        raise RuntimeError('Failover requires a shared SECRET_KEY.')
    if not str(app.config['SQLALCHEMY_DATABASE_URI']).startswith('postgresql'):
        # Test/local dùng SQLite: failover Worker chỉ có ý nghĩa với PostgreSQL dùng chung.
        app.config['FAILOVER_ENABLED'] = False
        return

    app.config['FAILOVER_ENABLED'] = True

    # Forwarded host/protocol are trusted only for requests authenticated below.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=0, x_proto=1, x_host=1)
    health_engine = _build_pg8000_health_engine(app)

    @app.before_request
    def authenticate_origin():
        supplied = request.headers.get('X-Failover-Key', '')
        if not hmac.compare_digest(supplied.encode('utf-8'), secret.encode('utf-8')):
            return Response('Forbidden', status=403, headers={'Cache-Control': 'no-store'})
        g.failover_verified = True

    @app.get('/health/ready')
    def ready():
        try:
            if health_engine is not None:
                for attempt in range(2):
                    had_idle = health_engine.pool.checkedin() > 0
                    try:
                        with health_engine.connect() as conn:
                            conn.execute(text('SELECT 1'))
                        break
                    except SQLAlchemyError:
                        if attempt == 0 and had_idle:
                            health_engine.dispose()
                            continue
                        raise
            else:
                db.session.execute(db.text('SELECT 1'))
            return Response('ready', headers={'Cache-Control': 'no-store'})
        except SQLAlchemyError:
            if health_engine is None:
                db.session.rollback()
            return Response('unavailable', status=503, headers={'Cache-Control': 'no-store'})
