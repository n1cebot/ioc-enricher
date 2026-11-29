"""Tests for extractor.py."""

from extractor import refang_text


def test_refang_text_replaces_uppercase_hxxps():
    text = "HXXPS://cdn.example.net"
    assert refang_text(text) == "https://cdn.example.net"


def test_refang_text_replaces_hxxp():
    text = "hxxp://evil.example.com/login"
    assert refang_text(text) == "http://evil.example.com/login"


def test_refang_text_replaces_bracketed_dot():
    text = "evil[.]example[.]com"
    assert refang_text(text) == "evil.example.com"


def test_refang_text_replaces_bracketed_colon():
    text = "https[:]//files.example.org"
    assert refang_text(text) == "https://files.example.org"


def test_refang_text_ignores_case():
    text = "hXXp://example.com"
    assert refang_text(text) == "http://example.com"


def test_refang_text_leaves_plain_text_unchanged():
    text = "Seen at http://example.com and 192.0.2.1"
    assert refang_text(text) == text
