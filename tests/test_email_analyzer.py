"""Unit tests for RFC email header and content phishing analyzer."""

from __future__ import annotations

from backend.schemas import EmailAnalysisRequest
from backend.services.email_analyzer import analyze_email


def test_detects_reply_to_spoofing_and_auth_failures() -> None:
    req = EmailAnalysisRequest(
        raw_headers=(
            'From: "Microsoft 365 Security" <security@microsoft.com>\n'
            "Reply-To: support@m1crosoft-verify-login.xyz\n"
            "Return-Path: <bounce@mailer-node-88.top>\n"
            "Subject: URGENT: Your password expires in 2 hours\n"
            "Authentication-Results: mx.campus.edu; spf=fail; dkim=fail; dmarc=fail"
        ),
        body=(
            "Your account will be suspended unless you verify your credentials immediately: "
            "https://login.microsoftonline.com.verify.m1crosoft-verify-login.xyz/auth/login"
        ),
    )
    res = analyze_email(req)
    assert res.threat_score >= 65
    assert res.verdict == "Phishing"
    assert res.extracted_headers["authentication"] == {
        "spf": "fail",
        "dkim": "fail",
        "dmarc": "fail",
    }
    assert any("Reply-To" in item.title for item in res.indicators)
    assert any("Return-Path" in item.title for item in res.indicators)
    assert len(res.embedded_urls) == 1
    assert res.embedded_urls[0].verdict == "Phishing"


def test_detects_display_name_embedded_email_spoof() -> None:
    req = EmailAnalysisRequest(
        from_header='"PayPal Security <security@paypal.com>" <alerts.billing99@gmail.com>',
        reply_to="alerts.billing99@gmail.com",
        return_path="alerts.billing99@gmail.com",
        authentication_results="spf=pass; dkim=pass; dmarc=pass",
        subject="Action Required: Account limited",
        body="Verify your account within 2 hours via https://bit.ly/3xVerifyInvoice",
    )
    res = analyze_email(req)
    assert res.threat_score >= 30
    assert res.verdict in {"Suspicious", "Phishing"}
    assert any("Display Name" in item.title for item in res.indicators)


def test_scores_legitimate_authenticated_email_safely() -> None:
    req = EmailAnalysisRequest(
        raw_headers=(
            "From: GitHub <notifications@github.com>\n"
            "Reply-To: reply@github.com\n"
            "Return-Path: <noreply@github.com>\n"
            "Subject: [security-lab] Pull request #42 merged\n"
            "Authentication-Results: mx.example.org; spf=pass; dkim=pass; dmarc=pass\n"
            "Date: Mon, 14 Dec 2026 11:20:00 +0000\n"
            "Message-ID: <pr-42-merged@github.com>"
        ),
        body="View commit diff at https://github.com/octocat/Hello-World/pulls",
    )
    res = analyze_email(req)
    assert res.threat_score < 30
    assert res.verdict == "Safe"
    assert res.embedded_urls[0].verdict == "Safe"


def test_detects_multiple_from_headers_and_received_spf_fail() -> None:
    req = EmailAnalysisRequest(
        raw_headers=(
            "From: IT Helpdesk <support@campus.edu>\n"
            "From: Attacker <evil@phish-domain.xyz>\n"
            "Received-SPF: fail (domain of campus.edu does not designate 198.51.100.2 as permitted sender)\n"
            "Subject: Urgent password reset"
        ),
        body="Please confirm your password immediately.",
    )
    res = analyze_email(req)
    assert any("Multiple From" in item.title for item in res.indicators)
    assert res.extracted_headers["authentication"]["spf"] == "fail"
    assert res.threat_score >= 50
