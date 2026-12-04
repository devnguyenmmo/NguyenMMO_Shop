// Runs the real payment-page script with deterministic network and timer boundaries.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const template = fs.readFileSync(path.join(__dirname, '../templates/wallet/deposit_confirm.html'), 'utf8');
const script = template.match(/{% block scripts %}\s*<script>([\s\S]*?)<\/script>/)[1];

function page() {
    const elements = new Map();
    for (const id of ['countdown', 'countdown-alert', 'transaction-status-badge', 'payment-status-container']) {
        elements.set(id, { className: '', textContent: '', innerHTML: '' });
    }
    const title = { textContent: '' };
    const requests = [];
    const intervals = new Map();
    const timeouts = new Map();
    let timerId = 0;
    const context = vm.createContext({
        Intl, AbortController, console,
        document: {
            getElementById: id => elements.get(id),
            querySelector: selector => selector === '#payment-status-container .status-title' ? title : null,
        },
        fetch(url, options) {
            return new Promise((resolve, reject) => {
                requests.push({ url, options, resolve, reject });
                options.signal.addEventListener('abort', () => reject(new Error('aborted')));
            });
        },
        setInterval: fn => { intervals.set(++timerId, fn); return timerId; },
        clearInterval: id => intervals.delete(id),
        setTimeout: fn => { timeouts.set(++timerId, fn); return timerId; },
        clearTimeout: id => timeouts.delete(id),
    });
    // Zero local time must still query the server for a pending payment.
    const rendered = script.replace(/{{\s*transaction.time_remaining[^}]*}}/, '0')
        .replace(/{{\s*transaction.id\s*}}/, '42')
        .replace(/{{\s*\(transaction.status == 'pending'\)\|tojson\s*}}/, 'true')
        .replace(/    checkPaymentStatus\(\);\s*}\s*$/, '    globalThis.initialPaymentCheck = checkPaymentStatus();\n}');
    assert(!rendered.includes('{{'));
    vm.runInContext(rendered, context);
    const check = () => vm.runInContext('checkPaymentStatus()', context);
    const flush = async () => { await context.initialPaymentCheck; };
    const respond = async (request, data, ok = true) => {
        request.resolve({ ok, json: async () => data });
        await flush();
    };
    return { context, elements, title, requests, intervals, timeouts, check, respond, flush };
}

async function run() {
    const first = page();
    assert.equal(first.requests.length, 1);
    await first.check();
    assert.equal(first.requests.length, 1, 'overlapping poll must be skipped');
    assert.equal(first.requests[0].url, '/wallet/api/check-payment/42');
    assert.equal(first.requests[0].options.cache, 'no-store');
    await first.respond(first.requests[0], { status: 'pending', time_remaining: 10, bank_available: false });
    assert(first.title.textContent.includes('thử lại'));
    assert.equal(first.timeouts.size, 0);
    const completed = first.check();
    await first.respond(first.requests[1], { status: 'completed', amount: 500000, balance: 510000 });
    await completed;
    assert.equal(first.elements.get('transaction-status-badge').textContent, 'Thành công');
    assert(first.elements.get('payment-status-container').innerHTML.includes('510.000'));
    assert.equal(first.intervals.size, 0);
    await first.check();
    assert.equal(first.requests.length, 2, 'terminal result must stop further polls');
    console.log('PASS: one request at a time, zero-countdown check, outage recovery and completed state');

    const retry = page();
    [...retry.timeouts.values()][0]();
    await retry.flush();
    assert.equal(retry.timeouts.size, 0);
    assert(retry.title.textContent.includes('thử lại'));
    const afterTimeout = retry.check();
    await retry.respond(retry.requests[1], { status: 'pending', bank_available: true, time_remaining: 50 });
    await afterTimeout;
    assert.equal(retry.title.textContent, 'Hệ thống đang tự động kiểm tra thanh toán');
    const httpFailure = retry.check();
    await retry.respond(retry.requests[2], {}, false);
    await httpFailure;
    assert(retry.title.textContent.includes('thử lại'));
    const afterFailure = retry.check();
    await retry.respond(retry.requests[3], { status: 'expired' });
    await afterFailure;
    assert.equal(retry.elements.get('transaction-status-badge').textContent, 'Hết hạn');
    assert.equal(retry.intervals.size, 0);
    console.log('PASS: timeout and HTTP error release request lock; expiry stops polling');

    const cancelled = page();
    await cancelled.respond(cancelled.requests[0], { status: 'cancelled' });
    assert.equal(cancelled.elements.get('transaction-status-badge').textContent, 'Đã hủy');
    assert(cancelled.elements.get('countdown-alert').innerHTML.includes('đã bị hủy'));
    assert.equal(cancelled.intervals.size, 0);
    console.log('PASS: cancellation stops polling and updates countdown box');

    const expiredSession = page();
    expiredSession.requests[0].resolve({ ok: true, redirected: true, status: 200, json: async () => ({}) });
    await expiredSession.flush();
    assert.equal(expiredSession.intervals.size, 0);
    assert(expiredSession.title.textContent.includes('Phiên đăng nhập'));
    console.log('PASS: session-expiry redirect stops polling cleanly');
}

run().catch(error => { console.error(error); process.exitCode = 1; });
