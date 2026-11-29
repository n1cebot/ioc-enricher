"""Tests for extractor.py."""

import ipaddress

from extractor import (
    extract_domains,
    extract_hashes,
    extract_iocs,
    extract_ips,
    extract_urls,
    refang_text,
)

# Hashes of the harmless EICAR test file, the same as in sample.txt.
EICAR_MD5 = "44d88612fea8a8f36de82e1278abb02f"
EICAR_SHA1 = "3395856ce81f2b7382dee72602f798b642f14140"
EICAR_SHA256 = (
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
)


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


def test_extract_urls_finds_http_and_https():
    text = "Go to http://a.example.com and https://b.example.org/x"
    assert extract_urls(text) == [
        "http://a.example.com",
        "https://b.example.org/x",
    ]


def test_extract_urls_strips_final_period():
    text = "Visit https://example.com/login."
    assert extract_urls(text) == ["https://example.com/login"]


def test_extract_urls_removes_duplicates():
    text = "https://example.com and https://example.com"
    assert extract_urls(text) == ["https://example.com"]


def test_extract_urls_ignores_case_of_scheme():
    text = "See HTTPS://example.com"
    assert extract_urls(text) == ["HTTPS://example.com"]


def test_extract_domains_lowercases_and_removes_duplicates():
    text = "Example.COM and example.com"
    assert extract_domains(text) == ["example.com"]


def test_extract_domains_skips_file_names():
    text = "Open Invoice.PDF and report.pdf from files.example.org"
    assert extract_domains(text) == ["files.example.org"]


def test_extract_domains_finds_domains_in_urls_and_emails():
    text = "From billing@payroll.example.net via https://cdn.example.org/a"
    assert extract_domains(text) == ["cdn.example.org", "payroll.example.net"]


def test_extract_hashes_groups_by_type():
    text = f"{EICAR_MD5} {EICAR_SHA1} {EICAR_SHA256}"
    assert extract_hashes(text) == {
        "MD5": [EICAR_MD5],
        "SHA1": [EICAR_SHA1],
        "SHA256": [EICAR_SHA256],
    }


def test_extract_hashes_lowercases_and_removes_duplicates():
    text = f"{EICAR_MD5} {EICAR_MD5.upper()}"
    assert extract_hashes(text) == {
        "MD5": [EICAR_MD5],
        "SHA1": [],
        "SHA256": [],
    }


def test_extract_hashes_does_not_split_longer_hashes():
    text = EICAR_SHA256
    assert extract_hashes(text) == {
        "MD5": [],
        "SHA1": [],
        "SHA256": [EICAR_SHA256],
    }


def test_extract_iocs_refangs_before_extracting():
    text = "hxxp://evil[.]example[.]com"
    iocs = extract_iocs(text)
    assert iocs["urls"] == ["http://evil.example.com"]
    assert iocs["domains"] == ["evil.example.com"]
