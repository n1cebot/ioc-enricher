"""Tests for extractor.py."""

import ipaddress

from extractor import extract_ips, refang_text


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


def test_extract_ips_splits_valid_and_invalid():
    text = "Seen 8.8.8.8 and 999.1.1.1"
    valid_ips, invalid_ips = extract_ips(text)
    assert valid_ips == [ipaddress.ip_address("8.8.8.8")]
    assert invalid_ips == ["999.1.1.1"]


def test_extract_ips_removes_duplicates():
    text = "1.1.1.1 then 1.1.1.1 again"
    valid_ips, _ = extract_ips(text)
    assert valid_ips == [ipaddress.ip_address("1.1.1.1")]


def test_extract_ips_sorts_by_value():
    text = "10.0.0.5 and 8.8.8.8"
    valid_ips, _ = extract_ips(text)
    assert valid_ips == [
        ipaddress.ip_address("8.8.8.8"),
        ipaddress.ip_address("10.0.0.5"),
    ]


def test_extract_ips_skips_non_ip_numbers():
    text = "Version 1.2.3 and 172.16.5.1234"
    valid_ips, invalid_ips = extract_ips(text)
    assert valid_ips == []
    assert invalid_ips == []
