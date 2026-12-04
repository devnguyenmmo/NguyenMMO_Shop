(() => {
    if (window.__productSaleTimer) return;

    function tick() {
        for (const timer of document.querySelectorAll('[data-sale-end]')) {
            // Server time avoids early expiry/reload loops when device clocks differ.
            if (!timer.dataset.saleObserved) timer.dataset.saleObserved = String(performance.now());
            const now = Number(timer.dataset.saleNow) + (performance.now() - Number(timer.dataset.saleObserved)) / 1000;
            const duration = Number(timer.dataset.saleDuration);
            let remaining = Number(timer.dataset.saleEnd) - now;
            if (!Number.isFinite(remaining) || !(duration > 0)) continue;
            if (remaining <= 0) {
                if (timer.dataset.saleRepeat !== '1') {
                    // Reload prices and purchase forms together, including user discounts.
                    window.location.reload();
                    return;
                }
                remaining = ((remaining % duration) + duration) % duration || duration;
            }
            const seconds = Math.ceil(remaining);
            const h = String(Math.floor(seconds / 3600)).padStart(2, '0');
            const m = String(Math.floor(seconds / 60) % 60).padStart(2, '0');
            const s = String(seconds % 60).padStart(2, '0');
            const hEl = timer.querySelector('[data-sale-part="h"]');
            if (hEl) {
                const mEl = timer.querySelector('[data-sale-part="m"]');
                const sEl = timer.querySelector('[data-sale-part="s"]');
                const srEl = timer.querySelector('[data-sale-sr]');
                hEl.textContent = h;
                if (mEl) mEl.textContent = m;
                if (sEl) sEl.textContent = s;
                if (srEl) srEl.textContent = `${h}:${m}:${s}`;
            } else {
                timer.textContent = `${h}:${m}:${s}`;
            }
        }
    }

    window.__productSaleTimer = window.setInterval(tick, 1000);
    tick();
})();
