"""Create a private PostgreSQL backup of this machine's shop database."""
from pathlib import Path
from datetime import datetime
import os
import subprocess
from dotenv import dotenv_values
from sqlalchemy.engine import make_url


def main():
    root = Path(__file__).resolve().parent.parent
    config = dotenv_values(root / '.env')
    url = make_url(config.get('DATABASE_URL', ''))
    if config.get('LOCAL_POSTGRES_ENABLED') != '1' or url.host != '127.0.0.1':
        raise RuntimeError('This command requires the configured local PostgreSQL database.')
    runtime = root / '.venv-local' / 'postgres-runtime'
    target = runtime / ('local-' + datetime.now().strftime('%Y%m%d-%H%M%S-%f') + '.dump')
    env = dict(os.environ, PGHOST=url.host, PGPORT=str(url.port), PGUSER=url.username,
               PGPASSWORD=url.password, PGDATABASE=url.database, PGSSLMODE='disable')
    subprocess.run([str(runtime / 'pgsql' / 'bin' / 'pg_dump.exe'), '-Fc',
                    '--no-owner', '--no-acl', '-f', str(target)], env=env, check=True)
    print('Backup saved:', target)


if __name__ == '__main__':
    main()
