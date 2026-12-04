"""Compile translations/en|vi/LC_MESSAGES/messages.po -> messages.mo."""
from pathlib import Path
from babel.messages.pofile import read_po
from babel.messages.mofile import write_mo

ROOT = Path(__file__).resolve().parents[1]
for lang in ('en', 'vi'):
    po_path = ROOT / 'translations' / lang / 'LC_MESSAGES' / 'messages.po'
    mo_path = po_path.with_suffix('.mo')
    with po_path.open('rb') as fh:
        catalog = read_po(fh)
    with mo_path.open('wb') as fh:
        write_mo(fh, catalog)
    print(f'compiled {mo_path.relative_to(ROOT)} ({len(catalog)} entries)')
