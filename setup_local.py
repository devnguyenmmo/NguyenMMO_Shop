"""Create a private local configuration without replacing an existing .env."""
from pathlib import Path
import secrets
import subprocess
import os
from dotenv import dotenv_values


def start_local_postgres(root):
    config = dotenv_values(root / '.env')
    if config.get('LOCAL_POSTGRES_ENABLED') != '1':
        return
    from sqlalchemy.engine import make_url
    url = make_url(config.get('DATABASE_URL', ''))
    if url.host != '127.0.0.1' or url.port != 55432:
        raise RuntimeError('Local PostgreSQL requires DATABASE_URL at 127.0.0.1:55432.')
    runtime = root / '.venv-local' / 'postgres-runtime'
    control = runtime / 'pgsql' / 'bin' / 'pg_ctl.exe'
    data = runtime / 'data-shop'
    if not control.exists() or not (data / 'PG_VERSION').exists():
        raise RuntimeError('Local PostgreSQL files are missing. Restore the local DB backup first.')
    options = {'creationflags': subprocess.CREATE_NO_WINDOW} if os.name == 'nt' else {}
    status = subprocess.run([str(control), '-D', str(data), 'status'],
                            capture_output=True, **options)
    if status.returncode != 0:
        print('[startup] Starting local PostgreSQL...', flush=True)
        with (runtime / 'control.log').open('a') as log:
            subprocess.run([str(control), '-D', str(data), '-l', str(runtime / 'postgres.log'),
                            '-w', 'start'], check=True, stdout=log, stderr=log, **options)
    print('[startup] Local PostgreSQL is running at 127.0.0.1:55432.', flush=True)


def main():
    root = Path(__file__).resolve().parent
    target = root / '.env'
    if target.exists():
        print('[startup] Using existing .env.')
        start_local_postgres(root)
        return
    config = (root / '.env.example').read_text(encoding='utf-8')
    replacements = {
        'SECRET_KEY=': 'SECRET_KEY=' + secrets.token_hex(32),
        'TELEGRAM_MODE=auto': 'TELEGRAM_MODE=off',
        'RUN_BACKGROUND_JOBS=1': 'RUN_BACKGROUND_JOBS=0',
        'CLOUDFLARE_TUNNEL_ENABLED=1': 'CLOUDFLARE_TUNNEL_ENABLED=0',
    }
    config = '\n'.join(replacements.get(line, line) for line in config.splitlines()) + '\n'
    with target.open('x', encoding='utf-8') as handle:
        handle.write(config)
    print('[startup] Created .env. Set DATABASE_URL to your Neon connection string before starting.')
    raise SystemExit(1)


if __name__ == '__main__':
    main()
