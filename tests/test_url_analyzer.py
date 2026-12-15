"""Unit tests for the URL lexical and brand-impersonation risk analyzer."""

from __future__ import annotations

import pytest

from backend.services.url_analyzer import analyze_url


def test_detects_punycode_homograph_and_credential_path() -> None:
    res = analyze_url("https://xn--pypal-4ve.com/signin/verify-account?urgent=true")
    assert res.threat_score >= 65
    assert res.verdict == "Phishing"
    assert res.features["has_punycode"] is True
    assert any("Punycode" in item.title for item in res.indicators)


def test_detects_ipv4_and_ipv6_literal_urls() -> None:
    ipv4_res = analyze_url("http://198.51.100.77:8080/owa/auth/logon.aspx?verify=password")
    assert ipv4_res.threat_score >= 65
    assert ipv4_res.verdict == "Phishing"
    assert ipv4_res.features["is_ip_literal"] is True

    ipv6_res = analyze_url("http://[2001:db8::1]/login/verify")
    assert ipv6_res.threat_score >= 65
    assert ipv6_res.verdict == "Phishing"
    assert ipv6_res.features["is_ip_literal"] is True


def test_detects_brand_typosquatting_and_subdomain_spoof() -> None:
    typo_res = analyze_url("https://www.paypa1-security-center.com/verify-card")
    assert typo_res.threat_score >= 65
    assert typo_res.verdict == "Phishing"
    assert typo_res.features["matched_brand"] == "paypal"

    sub_res = analyze_url(
        "https://login.microsoftonline.com.auth-portal.m1crosoft-secure.top/sso/update"
    )
    assert sub_res.threat_score >= 65
    assert sub_res.verdict == "Phishing"
    assert sub_res.features["subdomain_count"] >= 3


def test_detects_userinfo_at_host_deception() -> None:
    res = analyze_url("https://accounts.google.com@auth-verify-node.ru/signin")
    assert res.threat_score >= 65
    assert res.verdict == "Phishing"
    assert res.domain == "auth-verify-node.ru"
    assert any("Userinfo" in item.title for item in res.indicators)


@pytest.mark.parametrize(
    "safe_url",
    [
        "https://docs.python.org/3/library/email.parser.html",
        "https://github.com/octocat/Hello-World/pulls",
        "https://accounts.google.com/ServiceLogin",
        "https://www.microsoft.com/en-us/security",
    ],
)
def test_scores_benign_https_urls_safely(safe_url: str) -> None:
    res = analyze_url(safe_url)
    assert res.threat_score < 30
    assert res.verdict == "Safe"


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "javascript:alert(1)",
        "https://bad url.com/login",
        "https://example.com:99999/login",
    ],
)
def test_rejects_malformed_or_executable_urls(bad_url: str) -> None:
    with pytest.raises(ValueError):
        analyze_url(bad_url)
