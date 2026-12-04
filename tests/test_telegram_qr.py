"""QR Telegram phải là mã thật nền trắng, không dùng ảnh xanh 1x1 khi thiếu segno."""
import struct
import unittest
from unittest.mock import Mock, patch

from telegram_bot.qr import vietqr_png


class TelegramQRTest(unittest.TestCase):
    def test_qr_is_opaque_black_and_white(self):
        png = vietqr_png(50000, 'NDA123456')
        self.assertIsNotNone(png)
        self.assertEqual(png[:8], b'\x89PNG\r\n\x1a\n')
        width, height, depth, color = struct.unpack('>IIBB', png[16:26])
        self.assertGreater(width, 100)
        self.assertEqual(width, height)
        self.assertEqual((depth, color), (1, 0))  # grayscale 1-bit: đen/trắng
        offset = 8
        while offset < len(png):
            length = struct.unpack('>I', png[offset:offset + 4])[0]
            self.assertNotEqual(png[offset + 4:offset + 8], b'tRNS')
            offset += length + 12

    def test_missing_segno_does_not_return_fake_qr(self):
        with patch.dict('sys.modules', {'segno': None}):
            self.assertIsNone(vietqr_png(50000, 'NDA123456'))

    def test_missing_qr_sends_transfer_details_and_remembers_message(self):
        from telegram_bot.bot import _send_photo_or_text
        client = Mock()
        client.call.return_value = {'message_id': 123}
        remember = Mock()
        markup = {'inline_keyboard': []}
        _send_photo_or_text(client, {
            'chat_id': 42, 'filename': 'qr.png', 'content': None,
            'caption': 'STK: 123 • NDA123456', 'markup': markup,
            'fallback': None, 'on_sent': remember,
        })
        client.send_photo.assert_not_called()
        client.call.assert_called_once_with(
            'sendMessage', chat_id=42, parse_mode='HTML',
            text='STK: 123 • NDA123456', reply_markup=markup,
        )
        remember.assert_called_once_with(123)
