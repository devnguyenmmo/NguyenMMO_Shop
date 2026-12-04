"""Midnight (Vietnam time) OAuth inventory checks, independent of sales checks."""
from datetime import datetime, time, timedelta, timezone
import atexit
import os
import threading

from flask import current_app
from sqlalchemy.exc import IntegrityError

from app.utils.datetime_utils import VN_TZ, utc_now
from api import parse_oauth2_account_line
from check_email import check_oauth2_accounts_headless
from models import db, Category, CategoryEmailCheckRun, Product, AccountItem

CHECK_WORKERS = 500
CHECK_BATCH_SIZE = 5000


def next_vietnam_midnight(now=None):
    now = now or utc_now()
    aware = now.replace(tzinfo=timezone.utc) if now.tzinfo is None else now
    tomorrow = aware.astimezone(VN_TZ).date() + timedelta(days=1)
    return datetime.combine(tomorrow, time.min, VN_TZ).astimezone(timezone.utc).replace(tzinfo=None)


def _eligible_inventory(category_id):
    return AccountItem.query.join(Product, Product.id == AccountItem.product_id).filter(
        Product.category_id == category_id, Product.is_deleted.is_(False),
        AccountItem.is_deleted.is_(False), ~AccountItem.has_delivery_evidence())


def _run_category(run_id):
    run = db.session.get(CategoryEmailCheckRun, run_id)
    category_id = run.category_id
    upper_id = _eligible_inventory(category_id).with_entities(db.func.max(AccountItem.id)).scalar() or 0
    db.session.rollback()
    cursor = 0
    while cursor < upper_id:
        category = db.session.get(Category, category_id)
        if not category or not category.check_oauth2_daily_enabled:
            return 'cancelled'
        rows = _eligible_inventory(category_id).filter(
            AccountItem.id > cursor, AccountItem.id <= upper_id
        ).with_entities(AccountItem.id, AccountItem.product_id, AccountItem.account_data).order_by(
            AccountItem.id).limit(CHECK_BATCH_SIZE).all()
        # No inventory or product locks, or open DB transaction, during Microsoft calls.
        db.session.rollback()
        if not rows:
            break
        cursor = rows[-1].id
        statuses = {row.id: 'unknown' for row in rows}
        pending = []
        for row in rows:
            parsed = parse_oauth2_account_line(row.account_data)
            if parsed:
                pending.append((row.id, f"{parsed['email']}|x|{parsed['refresh_token']}|{parsed['client_id']}"))
        if pending:
            checked = check_oauth2_accounts_headless(
                [line for _, line in pending], max_workers=CHECK_WORKERS, deadline_seconds=60.0)
            for index, (aid, _) in enumerate(pending):
                result = checked.get(index, 'unknown')
                statuses[aid] = result if result in ('live', 'die') else 'unknown'
        # Lock only this batch's products, then recheck ownership and data after network I/O.
        products = Product.query.filter(Product.id.in_({r.product_id for r in rows})).order_by(
            Product.id).with_for_update().all()
        category = db.session.get(Category, category_id)
        if not category or not category.check_oauth2_daily_enabled:
            db.session.rollback()
            return 'cancelled'
        current = {a.id: a for a in _eligible_inventory(category_id).filter(
            AccountItem.id.in_([r.id for r in rows])).with_for_update(of=AccountItem).all()}
        run = db.session.get(CategoryEmailCheckRun, run_id)
        checked_at = utc_now()
        for row in rows:
            account = current.get(row.id)
            if account is None or account.account_data != row.account_data:
                run.skipped_count += 1
                continue
            status = statuses[row.id]
            account.live_status = status
            account.live_checked_at = checked_at if status in ('live', 'die') else None
            run.checked_count += 1
            if status == 'die':
                account.is_deleted, account.deleted_at = True, checked_at
                run.die_count += 1
            elif status == 'live':
                run.live_count += 1
            else:
                run.unknown_count += 1
        for product in products:
            product.sync_stock()
        db.session.commit()
    return 'completed'


def run_due_email_inventory_checks(now=None):
    now = now or utc_now()
    if now.tzinfo is not None:
        now = now.astimezone(timezone.utc).replace(tzinfo=None)
    run_date = now.replace(tzinfo=timezone.utc).astimezone(VN_TZ).date()
    category_ids = [cid for cid, in db.session.query(Category.id).filter(
        Category.check_oauth2_daily_enabled.is_(True), Category.check_oauth2_daily_next_at <= now
    ).order_by(Category.id).all()]
    db.session.rollback()
    runs = []
    for cid in category_ids:
        # Atomic claim + unique day constraint also protect multiple app processes/restarts.
        claimed = Category.query.filter(Category.id == cid,
            Category.check_oauth2_daily_enabled.is_(True), Category.check_oauth2_daily_next_at <= now
        ).update({Category.check_oauth2_daily_next_at: next_vietnam_midnight(now)}, synchronize_session=False)
        if not claimed:
            db.session.rollback()
            continue
        run = CategoryEmailCheckRun(category_id=cid, run_date=run_date, started_at=now)
        db.session.add(run)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            Category.query.filter(Category.id == cid,
                Category.check_oauth2_daily_next_at <= now).update(
                {Category.check_oauth2_daily_next_at: next_vietnam_midnight(now)}, synchronize_session=False)
            db.session.commit()
            continue
        run_id = run.id
        db.session.rollback()
        try:
            status = _run_category(run_id)
        except Exception:
            db.session.rollback()
            current_app.logger.error('Daily email inventory check failed for category %s', cid)
            status = 'failed'
        run = db.session.get(CategoryEmailCheckRun, run_id)
        if run:
            run.status, run.finished_at = status, utc_now()
            db.session.commit()
        runs.append(run_id)
    if runs:
        from routes.main import invalidate_home_cache
        invalidate_home_cache()
    return runs


def start_email_inventory_scheduler(app):
    if os.environ.get('RUN_BACKGROUND_JOBS', '1') != '1':
        return None
    existing = app.extensions.get('email_inventory_scheduler')
    if existing:
        return existing
    stop = threading.Event()

    def loop():
        while not stop.is_set():
            with app.app_context():
                try:
                    run_due_email_inventory_checks()
                except Exception:
                    db.session.rollback()
                    app.logger.error('Daily email inventory scheduler failed')
                finally:
                    db.session.remove()
            stop.wait(15)

    thread = threading.Thread(target=loop, name='email-inventory-midnight', daemon=True)
    app.extensions['email_inventory_scheduler'] = thread
    atexit.register(stop.set)
    thread.start()
    return thread
