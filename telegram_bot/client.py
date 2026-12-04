"""Client Telegram Bot API tối giản (requests + keep-alive), gửi nền theo thứ tự từng chat."""

import logging
import threading
from concurrent.futures import ThreadPoolExecutor

import requests
from requests.adapters import HTTPAdapter

log = logging.getLogger('telegram_bot')


class TelegramError(Exception):
    pass


class TelegramClient:
    LANES = 8

    def __init__(self, token):
        self._base = f'https://api.telegram.org/bot{token}'
        self._file_base = f'https://api.telegram.org/file/bot{token}'
        self._session = requests.Session()
        adapter = HTTPAdapter(pool_connections=4, pool_maxsize=32)
        self._session.mount('https://', adapter)
        # Mỗi lane 1 thread => tin nhắn cùng chat luôn đúng thứ tự.
        self._lanes = [ThreadPoolExecutor(max_workers=1, thread_name_prefix=f'tg-out{i}') for i in range(self.LANES)]
        self._lock = threading.Lock()

    def call(self, method, timeout=15, **params):
        # `timeout` là timeout HTTP; long-poll của getUpdates truyền qua `poll_timeout` -> tham số `timeout` của Telegram.
        if 'poll_timeout' in params:
            params['timeout'] = params.pop('poll_timeout')
        try:
            resp = self._session.post(f'{self._base}/{method}', json=params, timeout=timeout)
            data = resp.json()
        except (requests.RequestException, ValueError) as exc:
            raise TelegramError(f'{method}: {type(exc).__name__}') from exc
        if not data.get('ok'):
            raise TelegramError(f"{method}: {data.get('description', 'error')}")
        return data.get('result')

    def call_async(self, method, lane_key=0, **params):
        def run():
            try:
                self.call(method, **params)
            except TelegramError as exc:
                msg = str(exc)
                if 'not modified' not in msg and 'query is too old' not in msg:
                    log.warning('Telegram %s', msg)
        self._lanes[abs(int(lane_key or 0)) % self.LANES].submit(run)

    def submit(self, lane_key, fn):
        self._lanes[abs(int(lane_key or 0)) % self.LANES].submit(fn)

    def send_document(self, chat_id, filename, content, caption=None):
        files = {'document': (filename, content)}
        data = {'chat_id': chat_id}
        if caption:
            data['caption'] = caption
            data['parse_mode'] = 'HTML'
        try:
            resp = self._session.post(f'{self._base}/sendDocument', data=data, files=files, timeout=60)
            return resp.json().get('ok', False)
        except requests.RequestException:
            return False

    def send_photo(self, chat_id, filename, content, caption=None, reply_markup=None):
        """Gửi ảnh dạng file (multipart). Trả (mô tả lỗi hoặc '', message_id hoặc None)."""
        import json
        data = {'chat_id': chat_id}
        if caption:
            data['caption'] = caption
            data['parse_mode'] = 'HTML'
        if reply_markup:
            data['reply_markup'] = json.dumps(reply_markup)
        try:
            body = self._session.post(f'{self._base}/sendPhoto', data=data, files={'photo': (filename, content)},
                                      timeout=30).json()
        except (requests.RequestException, ValueError) as exc:
            return type(exc).__name__, None
        if not body.get('ok'):
            return body.get('description', 'error'), None
        return '', (body.get('result') or {}).get('message_id')

    def download_file(self, file_id, max_bytes=5_000_000):
        info = self.call('getFile', file_id=file_id)
        if (info.get('file_size') or 0) > max_bytes:
            raise TelegramError('file quá lớn')
        resp = self._session.get(f"{self._file_base}/{info['file_path']}", timeout=60)
        resp.raise_for_status()
        return resp.content
