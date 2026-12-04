/* Ambient particle network background (ported from api.ahwuoc.site look).
   Fixed, non-interactive canvas behind page content: no layout impact. */
(function () {
    'use strict';
    if (window.__ahParticles) return;
    window.__ahParticles = true;

    var DENSITY = 1.3;
    var LINK = 130;            // max link distance (px)
    var COLOR = '134, 134, 146'; // hsl(240 5% 55%) — đọc lại từ CSS var --c-particle theo theme

    function readColor() {
        var v = getComputedStyle(document.documentElement).getPropertyValue('--c-particle').trim();
        if (v) COLOR = v;
    }
    readColor();
    new MutationObserver(function () {
        readColor();
        if (reduced()) frame(false);
    }).observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });

    var canvas = document.createElement('canvas');
    canvas.className = 'ah-particles';
    canvas.setAttribute('aria-hidden', 'true');
    document.body.insertBefore(canvas, document.body.firstChild);
    var ctx = canvas.getContext('2d');
    if (!ctx) return;

    var motionQuery = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : null;
    var reduced = function () { return !!(motionQuery && motionQuery.matches); };

    var w = 0, h = 0, dots = [], sparks = [], raf = 0;
    var mouse = { x: -9999, y: -9999, active: false };

    function resize() {
        var dpr = Math.min(window.devicePixelRatio || 1, 2);
        w = canvas.clientWidth;
        h = canvas.clientHeight;
        canvas.width = Math.floor(w * dpr);
        canvas.height = Math.floor(h * dpr);
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        var n = Math.min(120, Math.round(w * h / 15000 * DENSITY));
        dots = [];
        for (var i = 0; i < n; i++) {
            dots.push({
                x: Math.random() * w, y: Math.random() * h,
                vx: (Math.random() - 0.5) * 0.35, vy: (Math.random() - 0.5) * 0.35,
                r: Math.random() * 1.6 + 0.6
            });
        }
    }

    function frame(move) {
        ctx.clearRect(0, 0, w, h);
        var i, j, d;
        for (i = 0; i < dots.length; i++) {
            d = dots[i];
            if (move) {
                if (mouse.active) {
                    var mx = mouse.x - d.x, my = mouse.y - d.y, md = Math.hypot(mx, my);
                    if (md < 180 && md > 1) { d.vx += mx / md * 0.012; d.vy += my / md * 0.012; }
                }
                d.vx *= 0.995; d.vy *= 0.995;
                var sp = Math.hypot(d.vx, d.vy);
                if (sp < 0.08) { d.vx += (Math.random() - 0.5) * 0.04; d.vy += (Math.random() - 0.5) * 0.04; }
                if (sp > 1.2) { d.vx *= 0.9; d.vy *= 0.9; }
                d.x += d.vx; d.y += d.vy;
                if (d.x < -10) d.x = w + 10; else if (d.x > w + 10) d.x = -10;
                if (d.y < -10) d.y = h + 10; else if (d.y > h + 10) d.y = -10;
            }
            ctx.beginPath();
            ctx.arc(d.x, d.y, d.r, 0, Math.PI * 2);
            ctx.fillStyle = 'rgba(' + COLOR + ', 0.55)';
            ctx.fill();
        }
        ctx.lineWidth = 0.6;
        for (i = 0; i < dots.length; i++) {
            for (j = i + 1; j < dots.length; j++) {
                var dx = dots[i].x - dots[j].x, dy = dots[i].y - dots[j].y, dd = dx * dx + dy * dy;
                if (dd < LINK * LINK) {
                    ctx.strokeStyle = 'rgba(' + COLOR + ', ' + (1 - Math.sqrt(dd) / LINK) * 0.22 + ')';
                    ctx.beginPath();
                    ctx.moveTo(dots[i].x, dots[i].y);
                    ctx.lineTo(dots[j].x, dots[j].y);
                    ctx.stroke();
                }
            }
            if (mouse.active) {
                var cd = Math.hypot(dots[i].x - mouse.x, dots[i].y - mouse.y);
                if (cd < 160) {
                    ctx.strokeStyle = 'rgba(' + COLOR + ', ' + (1 - cd / 160) * 0.45 + ')';
                    ctx.beginPath();
                    ctx.moveTo(dots[i].x, dots[i].y);
                    ctx.lineTo(mouse.x, mouse.y);
                    ctx.stroke();
                }
            }
        }
        for (i = sparks.length - 1; i >= 0; i--) {
            var s = sparks[i];
            s.x += s.vx; s.y += s.vy; s.vy += 0.04; s.vx *= 0.97; s.life -= 0.022;
            if (s.life <= 0) { sparks.splice(i, 1); continue; }
            ctx.beginPath();
            ctx.arc(s.x, s.y, 1.8 * s.life + 0.4, 0, Math.PI * 2);
            ctx.fillStyle = 'hsla(' + s.hue + ', 90%, 65%, ' + s.life + ')';
            ctx.fill();
        }
    }

    function loop() { frame(true); raf = window.requestAnimationFrame(loop); }

    function sync() {
        window.cancelAnimationFrame(raf);
        if (reduced() || document.visibilityState === 'hidden') { frame(false); return; }
        raf = window.requestAnimationFrame(loop);
    }

    window.addEventListener('pointermove', function (e) {
        mouse.x = e.clientX; mouse.y = e.clientY; mouse.active = true;
    }, { passive: true });
    document.addEventListener('pointerleave', function () { mouse.active = false; });
    window.addEventListener('pointerdown', function (e) {
        if (reduced()) return;
        var hue = 250 + Math.random() * 60;
        for (var k = 0; k < 18; k++) {
            var a = Math.PI * 2 * k / 18 + Math.random() * 0.3, v = 1.4 + Math.random() * 2.2;
            sparks.push({ x: e.clientX, y: e.clientY, vx: Math.cos(a) * v, vy: Math.sin(a) * v - 0.6, life: 1, hue: hue + Math.random() * 40 - 20 });
        }
    }, { passive: true });
    document.addEventListener('visibilitychange', sync);
    if (motionQuery && motionQuery.addEventListener) motionQuery.addEventListener('change', sync);

    resize();
    sync();
    if (typeof ResizeObserver !== 'undefined') {
        new ResizeObserver(function () { resize(); if (reduced()) frame(false); }).observe(canvas);
    } else {
        window.addEventListener('resize', resize);
    }
})();
