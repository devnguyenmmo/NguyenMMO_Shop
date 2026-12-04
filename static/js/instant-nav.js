/* Chuyển trang nhanh: tải trước trang khi rê chuột / chạm vào link.
   - Chrome/Edge/Cốc Cốc: dùng Speculation Rules (khai báo trong base.html) để prerender -> mở gần như tức thì.
   - Trình duyệt khác: chèn <link rel="prefetch"> khi rê chuột để HTML có sẵn trong cache.
   Bỏ qua link có tác dụng phụ (đăng xuất, xuất file, xoá, huỷ) và link khác domain. */
(function () {
    'use strict';
    if (HTMLScriptElement.supports && HTMLScriptElement.supports('speculationrules')) return;

    var SKIP = /\/auth\/logout|export|delete|cancel|download|\/static\//i;
    var done = Object.create(null);
    var timer = null;

    function eligible(a) {
        if (!a || !a.href || a.target === '_blank' || a.hasAttribute('download') || a.hasAttribute('data-no-prefetch')) return false;
        var url;
        try { url = new URL(a.href, location.href); } catch (e) { return false; }
        if (url.origin !== location.origin || url.hash && url.pathname === location.pathname) return false;
        if (SKIP.test(url.pathname + url.search)) return false;
        return url.href;
    }

    function prefetch(href) {
        if (done[href]) return;
        done[href] = true;
        var link = document.createElement('link');
        link.rel = 'prefetch';
        link.href = href;
        document.head.appendChild(link);
    }

    document.addEventListener('mouseover', function (e) {
        var a = e.target.closest && e.target.closest('a[href]');
        var href = eligible(a);
        if (!href) return;
        clearTimeout(timer);
        timer = setTimeout(function () { prefetch(href); }, 65);
    }, { passive: true });

    document.addEventListener('mouseout', function () { clearTimeout(timer); }, { passive: true });

    document.addEventListener('touchstart', function (e) {
        var a = e.target.closest && e.target.closest('a[href]');
        var href = eligible(a);
        if (href) prefetch(href);
    }, { passive: true });
})();
