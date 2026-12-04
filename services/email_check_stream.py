"""Stream bounded OAuth results without carrying a Flask/DB context into workers."""
import json
import queue
import threading

from flask import Response


def email_check_stream(pending, statuses, slots, checker, logger):
    events = queue.Queue()

    def produce():
        reported = set()

        def emit(index, status):
            if index in reported:
                return
            status = status if status in ('live', 'die') else 'unknown'
            reported.add(index)
            statuses[index] = status
            events.put({'type': 'result', 'index': index, 'status': status})

        def receive(local_index, status, detail):
            emit(pending[local_index][0], status)

        try:
            valid_ids = {index for index, _ in pending}
            for index in range(len(statuses)):
                if index not in valid_ids:
                    emit(index, 'unknown')
            if pending:
                checked = checker([line for _, line in pending], max_workers=500,
                    deadline_seconds=30.0, on_result=receive)
                for local_index, (index, _) in enumerate(pending):
                    emit(index, checked.get(local_index, 'unknown'))
            terminal = {'type': 'done', 'success': True, 'total': len(statuses),
                'counts': {status: statuses.count(status) for status in ('live', 'die', 'unknown')}}
        except Exception:
            logger.warning('Email checker stream failed')
            terminal = {'type': 'error', 'message': 'Kiểm tra bị gián đoạn. Vui lòng thử lại các dòng chưa có kết quả.'}
        finally:
            slots.release()
        events.put(terminal)

    def generate():
        yield 'data: ' + json.dumps({'type': 'start', 'total': len(statuses)}) + '\n\n'
        while True:
            try:
                event = events.get(timeout=1)
            except queue.Empty:
                yield ': keep-alive\n\n'
                continue
            yield 'data: ' + json.dumps(event, ensure_ascii=False) + '\n\n'
            if event['type'] in ('done', 'error'):
                return

    try:
        threading.Thread(target=produce, name='email-check-stream', daemon=True).start()
    except Exception:
        slots.release()
        raise
    return Response(generate(), mimetype='text/event-stream', headers={
        'Cache-Control': 'no-cache, no-store, no-transform',
        'X-Accel-Buffering': 'no', 'Content-Encoding': 'identity',
    })
