"""Shared per-order limits for web, API and Telegram checkout."""

MAX_ORDER_QUANTITY = 50_000


def parse_order_quantity(value):
    if type(value) is int:
        quantity = value
    elif isinstance(value, str):
        value = value.strip()
        if not value or len(value) > 64 or not value.isascii() or not value.isdigit():
            return None
        value = value.lstrip('0') or '0'
        if len(value) > len(str(MAX_ORDER_QUANTITY)):
            return None
        quantity = int(value)
    else:
        return None
    return quantity if 1 <= quantity <= MAX_ORDER_QUANTITY else None
