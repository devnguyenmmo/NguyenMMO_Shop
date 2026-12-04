"""PostgreSQL connection settings shared by the app and data import."""

import ssl

from sqlalchemy.engine import make_url


def postgres_config(value):
    url = make_url(value)
    if url.drivername not in ('postgres', 'postgresql', 'postgresql+pg8000'):
        raise ValueError('DATABASE_URL must use PostgreSQL.')
    if not url.host or not url.database or not url.username or not url.password:
        raise ValueError('DATABASE_URL must include host, database, username and password.')
    # Neon supplies libpq options. pg8000 uses an SSLContext instead and
    # verifies both the certificate and hostname on every TLS connection.
    query = dict(url.query)
    local_plaintext = query.get('sslmode') == 'disable' and url.host in ('127.0.0.1', 'localhost', '::1')
    query.pop('sslmode', None)
    query.pop('channel_binding', None)
    query.pop('connect_timeout', None)
    url = url.set(drivername='postgresql+pg8000', query=query)
    # Cache bước parse SQL thuần Python của pg8000 (~1.5ms/câu) - xem pg8000_speedups.
    from app.utils.pg8000_speedups import install as _install_pg8000_speedups
    _install_pg8000_speedups()
    return url, {
        'connect_args': {'ssl_context': False if local_plaintext else ssl.create_default_context(), 'timeout': 10},
        'pool_pre_ping': True,
        'pool_recycle': 240,
        'pool_size': 10,
        'max_overflow': 10,
        'pool_timeout': 5,
        'hide_parameters': True,
    }
