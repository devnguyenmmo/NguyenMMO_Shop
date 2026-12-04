# -*- coding: utf-8 -*-
import pathlib as _pathlib, sys as _sys
_PROJECT_ROOT = str(_pathlib.Path(__file__).resolve().parent.parent)
if _PROJECT_ROOT not in _sys.path:
    _sys.path.insert(0, _PROJECT_ROOT)
"""
Bơm dữ liệu checkip vào bảng ip_quality_records của shop.

Đặt file dữ liệu (mặc định: checkip.txt) cùng thư mục này, mỗi dòng dạng:
    ip|uid|LIVE
    ip|uid|DIE

Cách chạy:
    python scripts/import_checkip.py                 # đọc checkip.txt
    python scripts/import_checkip.py duong_dan.txt   # đọc file khác

Quy tắc:
- Bỏ qua dòng sai format / status không phải LIVE|DIE.
- Tự xóa trùng theo uid: mỗi uid chỉ giữ 1 record MỚI NHẤT trong file
  (giống logic API /api/ip-quality/push). uid rỗng thì luôn thêm mới.
"""
import os
import sys
import importlib.util
from datetime import datetime, timezone

BASE_DIR = _PROJECT_ROOT


def _load_app_module():
    """Load app.py theo đường dẫn (tránh đụng package app/)."""
    path = os.path.join(BASE_DIR, 'app.py')
    spec = importlib.util.spec_from_file_location('shop_app_file', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def parse_file(file_path):
    """Đọc file -> list record hợp lệ, đã khử trùng uid (giữ dòng cuối)."""
    rows = []
    with open(file_path, 'r', encoding='utf-8-sig', errors='ignore') as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith('#'):
                continue
            parts = [p.strip() for p in line.split('|')]
            if len(parts) != 3:
                continue
            ip, uid, status = parts
            status = status.upper()
            if not ip or len(ip) > 45 or status not in {'LIVE', 'DIE'}:
                continue
            rows.append({'ip': ip, 'uid': uid or None, 'status': status})

    # Khử trùng theo uid: giữ record xuất hiện SAU (mới nhất) trong file.
    dedup = {}
    order = []
    no_uid = []
    for r in rows:
        if r['uid']:
            if r['uid'] not in dedup:
                order.append(r['uid'])
            dedup[r['uid']] = r
        else:
            no_uid.append(r)
    return [dedup[u] for u in order] + no_uid


def main():
    file_arg = sys.argv[1] if len(sys.argv) > 1 else 'checkip.txt'
    file_path = file_arg if os.path.isabs(file_arg) else os.path.join(BASE_DIR, file_arg)

    if not os.path.exists(file_path):
        print('[X] Khong tim thay file: {}'.format(file_path))
        sys.exit(1)

    records = parse_file(file_path)
    if not records:
        print('[!] File khong co dong hop le nao.')
        return

    app_mod = _load_app_module()
    from models import db, IpQualityRecord

    app = app_mod.create_app()
    now = datetime.now(timezone.utc)
    inserted = 0
    replaced = 0

    with app.app_context():
        # Đảm bảo bảng tồn tại (giống migrate_db khi app khởi động)
        IpQualityRecord.__table__.create(bind=db.engine, checkfirst=True)
        for r in records:
            if r['uid']:
                deleted = IpQualityRecord.query.filter_by(uid=r['uid']).delete(
                    synchronize_session=False)
                if deleted:
                    replaced += deleted
            db.session.add(IpQualityRecord(
                ip=r['ip'],
                uid=r['uid'],
                status=r['status'],
                recorded_at=now,
            ))
            inserted += 1
        db.session.commit()

    print('[OK] Da bom {} record vao ip_quality_records '
          '(xoa trung uid cu trong DB: {}).'.format(inserted, replaced))


if __name__ == '__main__':
    main()
