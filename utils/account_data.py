"""Preserve OAuth delivery fields while separating optional supplier timestamps."""
import re
from datetime import datetime, timezone

_CLIENT_ID = re.compile(r'^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$')
_UNIX_TIME = re.compile(r'^[0-9]{10}(?:[0-9]{3})?$')


def split_oauth_account_timestamp(account_data):
    if not isinstance(account_data, str):
        return account_data, None
    body, separator, tail = account_data.rpartition('|')
    fields = body.split('|')
    if (not separator or len(fields) < 4 or '@' not in fields[0]
            or not _CLIENT_ID.fullmatch(fields[3].strip()) or not _UNIX_TIME.fullmatch(tail.strip())):
        return account_data, None
    timestamp = int(tail.strip()) / (1000 if len(tail.strip()) == 13 else 1)
    try:
        datetime.fromtimestamp(timestamp, timezone.utc)
    except (ValueError, OverflowError, OSError):
        return account_data, None
    return body, timestamp


def without_oauth_timestamp(account_data):
    return split_oauth_account_timestamp(account_data)[0]
