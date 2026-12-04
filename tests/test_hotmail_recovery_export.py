"""Incident utility rejects malformed or ambiguous exports before DB access."""
from unittest.mock import patch
from pathlib import Path
import pytest
from scripts.recover_hotmail_20261130 import load_export


def test_export_validation_and_digest_are_deterministic(tmp_path):
    path = tmp_path / 'fixture.txt'
    path.write_text('a@example.test|password|refresh|client|extra\nb@example.test|password|refresh|client|extra', encoding='utf-8-sig')
    with patch('scripts.recover_hotmail_20261130.EXPORT_COUNT', 2):
        lines, keys, digest = load_export(path)
        assert len(lines) == 2
        assert keys == ['a@example.test', 'b@example.test']
        assert len(digest) == 64
        assert load_export(path)[2] == digest


@pytest.mark.parametrize('content,error', [
    ('a@example.test|password|refresh|client|extra', 'count'),
    ('a@example.test|password|refresh|client|extra\nA@example.test|password|other|client|extra', 'duplicated'),
    ('|password|refresh|client|extra\nb@example.test|password|refresh|client|extra', 'Empty'),
    ('a@example.test|password\nb@example.test|password', 'layout'),
])
def test_export_rejects_partial_duplicate_empty_and_wrong_layout(tmp_path, content, error):
    path = tmp_path / 'fixture.txt'
    path.write_text(content, encoding='utf-8')
    with patch('scripts.recover_hotmail_20261130.EXPORT_COUNT', 2), pytest.raises(RuntimeError, match=error):
        load_export(path)
