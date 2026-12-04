"""Đo độ trễ DB thật (CHỈ ĐỌC) và dự báo thời gian phản hồi của bot.

    python -m telegram_bot.bench

Dùng DATABASE_URL hiện hành (Neon/Postgres hoặc SQLite). Không ghi gì vào DB, không chạy bot.
Kết quả: RTT một truy vấn, thời gian dựng snapshot danh mục, và dự báo cho từng thao tác
(menu/danh mục/sản phẩm ~1 truy vấn, đơn hàng ~3, thanh toán ~12 vòng truy vấn+commit).
"""

import importlib.util
import os
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ['TELEGRAM_MODE'] = 'off'  # không khởi động bot, không tạo bảng


def timed(fn, n=15):
    fn()
    xs = []
    for _ in range(n):
        t = time.perf_counter()
        fn()
        xs.append((time.perf_counter() - t) * 1000)
    return statistics.median(xs), max(xs)


def main():
    spec = importlib.util.spec_from_file_location('shop_bench', ROOT / 'app.py')
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    app = module.create_app()
    from models import db, Product
    from telegram_bot import cache, services as S
    with app.app_context():
        dialect = db.engine.dialect.name
        rtt, rtt_max = timed(lambda: db.session.execute(db.text('SELECT 1')).scalar())
        cold, _ = timed(lambda: (cache.clear(), S.catalog()), n=5)
        warm, _ = timed(S.catalog)
        prods = Product.query.filter_by(is_deleted=False).count()
        print(f'DB: {dialect} | {prods} sản phẩm')
        print(f'RTT 1 truy vấn      : {rtt:6.1f} ms (max {rtt_max:.1f})')
        print(f'Snapshot danh mục   : {cold:6.1f} ms khi cache trống, {warm:.2f} ms khi có cache')
        for name, trips in (('Menu/danh mục/sản phẩm', 1), ('Đơn hàng của tôi', 3), ('THANH TOÁN', 12)):
            est = trips * rtt + 8  # ~8ms xử lý Python
            flag = 'ĐẠT' if est < 100 else 'CHƯA ĐẠT'
            print(f'Dự báo {name:<24}: ~{est:6.1f} ms  [{flag} <100ms]')
        if rtt * 12 + 8 >= 100:
            print(f'=> Thanh toán cần RTT <= ~{(100 - 8) / 12:.1f} ms. Đặt Render và Neon cùng region (Singapore).')


if __name__ == '__main__':
    main()
