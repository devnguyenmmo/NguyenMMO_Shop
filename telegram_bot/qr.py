"""Ảnh QR VietQR (PNG) tự tạo: img.vietqr.io luôn trả SVG mà Telegram sendPhoto không nhận."""

import io


def _tlv(tag, value):
    return f'{tag}{len(value):02d}{value}'


def _crc16(data):
    crc = 0xFFFF
    for byte in data.encode('utf-8'):
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) if crc & 0x8000 else crc << 1
            crc &= 0xFFFF
    return f'{crc:04X}'


def vietqr_payload(bank_bin, account_no, amount, description):
    """Chuỗi EMVCo/NAPAS 247 chuyển khoản tới tài khoản (quét được bằng mọi app ngân hàng)."""
    beneficiary = _tlv('00', bank_bin) + _tlv('01', account_no)
    merchant = _tlv('00', 'A000000727') + _tlv('01', beneficiary) + _tlv('02', 'QRIBFTTA')
    body = (_tlv('00', '01') + _tlv('01', '12') + _tlv('38', merchant) + _tlv('53', '704')
            + _tlv('54', str(int(amount))) + _tlv('58', 'VN') + _tlv('62', _tlv('08', description)) + '6304')
    return body + _crc16(body)


def vietqr_png(amount, description):
    from routes.wallet import MB_BANK_ID, MB_ACCOUNT_NO
    try:
        import segno
    except ImportError:
        return None
    buf = io.BytesIO()
    segno.make(vietqr_payload(MB_BANK_ID, MB_ACCOUNT_NO, amount, description), error='m').save(
        buf, kind='png', scale=10, border=4, dark='black', light='white')
    return buf.getvalue()
