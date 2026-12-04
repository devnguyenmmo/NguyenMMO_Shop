/* Chuyển nền sáng / tối. Theme được áp sớm trong <head> (base.html); file này chỉ xử lý nút bấm. */
(function () {
    'use strict';
    var root = document.documentElement;
    var btn = document.getElementById('themeToggle');
    if (!btn) return;
    var targetTheme = current();
    var activeTransition = null;

    function current() {
        return root.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
    }

    function sync() {
        var light = current() === 'light';
        btn.setAttribute('aria-pressed', light ? 'true' : 'false');
        btn.title = light ? 'Chuyển sang nền tối' : 'Chuyển sang nền sáng';
    }

    function setTheme(next) {
        targetTheme = next;
        if (activeTransition) activeTransition.skipTransition();

        function update() {
            root.setAttribute('data-theme', targetTheme);
            sync();
        }

        if (!document.startViewTransition || window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
            activeTransition = null;
            root.classList.remove('theme-switching');
            update();
            return;
        }

        root.classList.add('theme-switching');
        var transition = document.startViewTransition(update);
        activeTransition = transition;
        function cleanup() {
            if (activeTransition === transition) {
                activeTransition = null;
                root.classList.remove('theme-switching');
            }
        }
        transition.finished.then(cleanup, cleanup);
    }

    btn.addEventListener('click', function () {
        var next = targetTheme === 'light' ? 'dark' : 'light';
        setTheme(next);
        try { localStorage.setItem('theme', next); } catch (e) { /* chế độ riêng tư: chỉ đổi cho trang hiện tại */ }
    });

    // Đồng bộ khi đổi theme ở tab khác.
    window.addEventListener('storage', function (e) {
        if (e.key === 'theme' && (e.newValue === 'light' || e.newValue === 'dark')) {
            setTheme(e.newValue);
        }
    });

    sync();
})();
