"""Render entry point for the existing shop and its migrated PostgreSQL database."""

import importlib.util
import os
from pathlib import Path
import sys

from dotenv import load_dotenv

from app.utils.database import postgres_config


ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / '.env', override=False)
for name in ('DATABASE_URL', 'SECRET_KEY'):
    if not os.environ.get(name, '').strip():
        raise RuntimeError(f'{name} must be configured for Render.')
postgres_config(os.environ['DATABASE_URL'])

# Import app.py explicitly: "import app" resolves to the app/ package instead.
spec = importlib.util.spec_from_file_location('shop_entrypoint', ROOT / 'app.py')
shop = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = shop
spec.loader.exec_module(shop)
app = shop.create_app()
