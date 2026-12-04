"""Real home-page layout checks; uses the existing Playwright/Chromium installation.

Run: py -3.12 -m pytest tests/test_price_box_browser.py -q
Screenshots and measurements: %TEMP%/nguyen-price-box-audit.
No production data, Telegram traffic, or additional dependencies are required.
"""
import json
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from tests.security_e2e_helpers import IsolatedShopApp, LiveWaitressServer, seed_category_and_product


GEOMETRY = r"""box => {
    const rect = el => {
        const r = el.getBoundingClientRect();
        return {x:r.x, y:r.y, width:r.width, height:r.height, right:r.right, bottom:r.bottom};
    };
    const selectors = ['.price-box-grid', '.price-icon', '.price-box-main',
        '.price-value-content', '.product-sale-original', '.price-box-timer',
        '.product-sale-countdown', '.sale-cd-num', '.sale-cd-suffix'];
    const outer = rect(box), errors = [], measurements = {box:outer};
    for (const selector of selectors) {
        const el = box.querySelector(selector);
        if (!el) continue;
        const r = rect(el), style = getComputedStyle(el);
        measurements[selector] = {...r, fontSize:style.fontSize, fontFamily:style.fontFamily,
            columns:style.gridTemplateColumns, decoration:style.textDecorationLine,
            thickness:style.textDecorationThickness};
    }
    const nodes = [...box.querySelectorAll('.price-icon,.price-value-content,del,.sale-cd-num,.sale-cd-suffix')];
    for (const el of nodes) {
        const r = rect(el);
        const parent = el.closest('.price-box-main,.product-sale-countdown') || box;
        const bounds = rect(parent);
        if (r.x < bounds.x - 0.5 || r.right > bounds.right + 0.5 ||
            r.y < outer.y - 0.5 || r.bottom > outer.bottom + 0.5) errors.push('outside: ' + el.className);
    }
    for (let i = 0; i < nodes.length; i++) for (let j = i + 1; j < nodes.length; j++) {
        const a = rect(nodes[i]), b = rect(nodes[j]);
        if (Math.min(a.right,b.right) - Math.max(a.x,b.x) > 0.5 &&
            Math.min(a.bottom,b.bottom) - Math.max(a.y,b.y) > 0.5)
            errors.push('overlap: ' + nodes[i].className + '/' + nodes[j].className);
    }
    if (box.scrollWidth > box.clientWidth + 1) errors.push('horizontal overflow');
    return {errors, measurements};
}"""


def test_price_box_responsive_and_countdown_stability():
    playwright = pytest.importorskip('playwright.sync_api')
    output = Path(tempfile.gettempdir()) / 'nguyen-price-box-audit'
    output.mkdir(exist_ok=True)
    results = []
    with IsolatedShopApp(config_overrides={'RATE_LIMIT_ENABLED': False}) as shop:
        from models import Product, db
        from app.utils.datetime_utils import utc_now

        standard = seed_category_and_product(shop.app, prod_name='Sale standard', price=1100)
        long_sale = seed_category_and_product(shop.app, prod_name='Sale long hours', price=1100)
        seed_category_and_product(shop.app, prod_name='Ordinary product', price=1100)
        with shop.app.app_context():
            for fixture, hours in [(standard, 6), (long_sale, 8760)]:
                product = db.session.get(Product, fixture['product_id'])
                product.original_price = 1299
                product.sale_duration_hours = hours
                product.sale_started_at = utc_now() - timedelta(seconds=2251)
                product.sale_repeat = True
            db.session.commit()

        with LiveWaitressServer(shop.app) as server, playwright.sync_playwright() as pw:
            browser = pw.chromium.launch(args=['--disable-quic'])
            page = browser.new_page(viewport={'width': 1920, 'height': 1080}, device_scale_factor=1)
            errors = []
            page.on('pageerror', lambda error: errors.append(str(error)))
            page.on('console', lambda message: errors.append(message.text) if message.type == 'error' else None)
            page.clock.install()
            page.clock.pause_at(datetime.now() + timedelta(seconds=1))
            page.goto(server.url('/'), wait_until='networkidle')
            page.evaluate('document.fonts.ready')
            assert page.evaluate("document.fonts.check('700 16px Inter')")

            def box_for(name):
                return page.locator('.product-card-horizontal').filter(
                    has=page.get_by_role('link', name=name, exact=True),
                ).locator('.price-box')

            standard_box = box_for('Sale standard')
            for viewport in (1920, 390):
                page.set_viewport_size({'width': viewport, 'height': 1080})
                for name in ('Sale standard', 'Sale long hours'):
                    box = box_for(name)
                    for width in (280, 300, 320, 340, 360, 380, 400, 420, 480):
                        for price in ('99', '999', '1.100', '9.999', '10.000', '99.999',
                                      '100.000', '999.999', '1.000.000'):
                            original = '1.299' if price == '1.100' else f"{int(price.replace('.', '')) + 1000000:,}".replace(',', '.')
                            box.evaluate("""(el, data) => {
                                el.style.width = data.width + 'px';
                                el.querySelector('.price-value-content').textContent = data.price;
                                el.querySelector('del').textContent = data.original + 'đ';
                            }""", {'width': width, 'price': price, 'original': original})
                            result = box.evaluate(GEOMETRY)
                            result.update(viewport=viewport, width=width, price=price, name=name)
                            results.append(result)
                            assert not result['errors'], result
                    box.evaluate("""el => {
                        el.style.removeProperty('width');
                        el.querySelector('.price-value-content').textContent = '1.100';
                        el.querySelector('del').textContent = '1.299đ';
                    }""")
                    assert not box.evaluate(GEOMETRY)['errors']
                page.screenshot(path=str(output / f'verified-page-{viewport}.png'), full_page=True)

            page.set_viewport_size({'width': 1920, 'height': 1080})
            standard_box.evaluate("el => el.style.width = '360px'")
            standard_box.scroll_into_view_if_needed()
            page.mouse.move(0, 0)
            page.clock.run_for(1000)
            sample = standard_box.evaluate(GEOMETRY)['measurements']
            assert sample['.price-box-grid']['height'] == 74
            assert 28 <= float(sample['.price-value-content']['fontSize'][:-2]) <= 32
            assert sample['.sale-cd-num']['fontSize'] == '22px'
            assert sample['.sale-cd-suffix']['fontSize'] == '13px'
            assert sample['.product-sale-original']['decoration'] == 'line-through'
            assert sample['.product-sale-original']['thickness'] == '1.5px'
            assert standard_box.locator('.price-box-values').evaluate("el => getComputedStyle(el).alignItems") == 'baseline'
            assert standard_box.locator('.sale-cd-unit').first.evaluate("el => getComputedStyle(el).alignItems") == 'baseline'
            assert sample['.product-sale-original']['y'] < sample['.price-value-content']['bottom']

            # Drive the unchanged production interval with a virtual browser clock.
            # The timer values below are test-only; production timestamps are untouched.
            positions = []
            states = (21599, 18000, 17999, 3599, 600, 599, 10, 9, 1)
            for remaining in states:
                standard_box.locator('[role="timer"]').evaluate("""(timer, seconds) => {
                    timer.dataset.saleObserved = String(performance.now());
                    timer.dataset.saleNow = '0';
                    timer.dataset.saleEnd = String(seconds + 1);
                }""", remaining)
                page.clock.run_for(1000)
                values = standard_box.locator('[data-sale-part]').all_text_contents()
                expected = [f'{remaining // 3600:02}', f'{remaining // 60 % 60:02}', f'{remaining % 60:02}']
                assert values == expected, (values, expected)
                geometry = standard_box.evaluate(GEOMETRY)
                assert not geometry['errors'], geometry
                positions.append({key: {dim: val[dim] for dim in ('x', 'y', 'width', 'height')}
                                  for key, val in geometry['measurements'].items()})
            assert all(position == positions[0] for position in positions), positions

            # 00:00:00 is not a persistent production state: repeat restarts immediately.
            standard_box.locator('[role="timer"]').evaluate("""timer => {
                timer.dataset.saleObserved = String(performance.now());
                timer.dataset.saleNow = '0'; timer.dataset.saleEnd = '1';
            }""")
            page.clock.run_for(1000)
            assert standard_box.locator('[data-sale-part]').all_text_contents() == ['06', '00', '00']
            # Check the requested zero glyphs without changing the production timer logic.
            standard_box.locator('[data-sale-part]').evaluate_all("els => els.forEach(el => el.textContent = '00')")
            zero = standard_box.evaluate(GEOMETRY)
            assert not zero['errors']
            assert all({dim: val[dim] for dim in ('x', 'y', 'width', 'height')} == positions[0][key]
                       for key, val in zero['measurements'].items())

            long_positions = []
            long_box = box_for('Sale long hours')
            for hours in (8760, 100, 99, 9, 0):
                long_box.locator('[role="timer"]').evaluate("""(timer, hours) => {
                    timer.dataset.saleObserved = String(performance.now());
                    timer.dataset.saleNow = '0'; timer.dataset.saleEnd = String(hours * 3600 + 60);
                }""", hours)
                page.clock.run_for(1000)
                layout = long_box.evaluate(GEOMETRY)
                assert not layout['errors'], layout
                long_positions.append({key: {dim: val[dim] for dim in ('x', 'y', 'width', 'height')}
                                       for key, val in layout['measurements'].items()})
            assert all(position == long_positions[0] for position in long_positions)

            standard_box.locator('[data-sale-part]').evaluate_all("els => els.forEach((el,i) => el.textContent = ['05','22','29'][i])")
            standard_box.screenshot(path=str(output / 'verified-360.png'), animations='allow')
            # Price-only/original-only variants and normal cards still fit their box.
            for selector in ('.product-sale-original', '.price-box-timer'):
                saved = standard_box.locator(selector).evaluate('el => el.outerHTML')
                standard_box.locator(selector).evaluate('el => el.remove()')
                assert not standard_box.evaluate(GEOMETRY)['errors']
                parent = '.price-box-values' if selector == '.product-sale-original' else '.price-box-grid'
                standard_box.locator(parent).evaluate("(el, html) => el.insertAdjacentHTML('beforeend', html)", saved)
            assert not box_for('Ordinary product').evaluate(GEOMETRY)['errors']

            # Non-repeating expiry must still reload and render the regular price.
            with shop.app.app_context():
                product = db.session.get(Product, standard['product_id'])
                product.sale_repeat = False
                product.sale_started_at = utc_now() - timedelta(hours=7)
                db.session.commit()
            standard_box.locator('[role="timer"]').evaluate("""timer => {
                timer.dataset.saleObserved = String(performance.now());
                timer.dataset.saleNow = '0'; timer.dataset.saleEnd = '1'; timer.dataset.saleRepeat = '0';
            }""")
            with page.expect_navigation(wait_until='networkidle'):
                page.clock.run_for(1000)
            expired = box_for('Sale standard')
            assert expired.locator('[role="timer"]').count() == 0
            assert expired.locator('.price-value-content').inner_text() == '1.299'
            assert not errors, errors
            (output / 'verified-results.json').write_text(json.dumps({
                'cases': len(results), 'sample': sample, 'responsive': results,
                'countdown_states': len(states) + 1, 'layout_shift': 0,
                'repeat': 'passed', 'expiry': 'passed', 'console_errors': errors,
            }, ensure_ascii=False, indent=2), encoding='utf-8')
            browser.close()
