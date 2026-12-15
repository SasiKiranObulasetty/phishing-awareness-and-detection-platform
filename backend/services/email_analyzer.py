"""RFC-style email header, authentication, content, and embedded-URL analyzer."""

from __future__ import annotations

import email
import email.policy
import re
from email.utils import parseaddr
from typing import Any

from backend.schemas import (
    EmailAnalysisRequest,
    EmailAnalysisResponse,
    IndicatorItem,
    UrlAnalysisResponse,
    VerdictType,
)
from backend.services.url_analyzer import (
    PROTECTED_BRANDS,
    _extract_registrable_domain,
    _is_official_domain,
    analyze_url,
    score_to_verdict,
)

URL_REGEX = re.compile(r"https?://[^\s<>'\"()\[\]]+", re.IGNORECASE)
EMAIL_IN_TEXT_REGEX = re.compile(r"[a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})")

URGENCY_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("account suspension threat", re.compile(r"\b(account\s+(?:will\s+be\s+)?(?:suspended|locked|limited|terminated|disabled))\b", re.I)),
    ("artificial time pressure", re.compile(r"\b(urgent|immediately|within\s+\d+\s+(?:hour|hours|minute|minutes)|expires?\s+(?:in|today|soon)|action\s+required)\b", re.I)),
    ("credential verification lure", re.compile(r"\b(verify\s+your\s+(?:account|identity|credentials?|password)|confirm\s+your\s+(?:account|password)|reset\s+your\s+password|unusual\s+sign[- ]?in)\b", re.I)),
    ("BEC financial/secrecy pressure", re.compile(r"\b(wire\s+transfer|gift\s+card|confidential\s+board|do\s+not\s+call|bypass\s+(?:standard|normal)\s+approval)\b", re.I)),
]


def _parse_address_parts(header_val: str | None) -> dict[str, str]:
    """Extract display name, email address, and registrable domain from an email header."""
    if not header_val or not header_val.strip():
        return {"raw": "", "display_name": "", "address": "", "domain": "", "registrable_domain": ""}
    display_name, addr = parseaddr(header_val.strip())
    addr_lower = addr.strip().lower()
    domain = ""
    reg_domain = ""
    if "@" in addr_lower:
        domain = addr_lower.split("@", 1)[1].strip(">").strip()
        reg_domain, _, _ = _extract_registrable_domain(domain)
    return {
        "raw": header_val.strip(),
        "display_name": display_name.strip(),
        "address": addr_lower,
        "domain": domain,
        "registrable_domain": reg_domain,
    }


def _parse_auth_results(auth_headers: list[str], received_spf: list[str]) -> dict[str, str]:
    """Parse SPF, DKIM, and DMARC status values from Authentication-Results / Received-SPF headers."""
    combined = " ; ".join(auth_headers)
    results = {"spf": "missing", "dkim": "missing", "dmarc": "missing"}

    for protocol in ("spf", "dkim", "dmarc"):
        matches = re.findall(rf"\b{protocol}\s*=\s*([a-zA-Z_-]+)", combined, flags=re.IGNORECASE)
        if matches:
            # Take the most severe or latest status present
            normalized = [m.lower() for m in matches]
            for severity_val in ("fail", "softfail", "permerror", "temperror", "none", "neutral", "bestguesspass", "pass"):
                if severity_val in normalized:
                    results[protocol] = severity_val
                    break

    if results["spf"] == "missing" and received_spf:
        spf_text = " ".join(received_spf).lower()
        for status in ("fail", "softfail", "permerror", "temperror", "neutral", "none", "pass"):
            if re.search(rf"\b{status}\b", spf_text):
                results["spf"] = status
                break

    return results


def _extract_body_urls(body_text: str) -> list[str]:
    """Extract unique HTTP/HTTPS URLs from email body text."""
    seen: set[str] = set()
    urls: list[str] = []
    for match in URL_REGEX.findall(body_text):
        cleaned = match.rstrip(".,;:!?)\"'")
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            urls.append(cleaned)
        if len(urls) >= 10:
            break
    return urls


def analyze_email(payload: EmailAnalysisRequest) -> EmailAnalysisResponse:
    """Analyze RFC email headers, authentication signals, lure language, and embedded URLs."""
    parsed_msg = None
    if payload.raw_headers and payload.raw_headers.strip():
        parsed_msg = email.parser.Parser(policy=email.policy.default).parsestr(
            payload.raw_headers.strip() + "\n\n"
        )

    def pick_header(explicit: str | None, header_name: str) -> str | None:
        if explicit and explicit.strip():
            return explicit.strip()
        if parsed_msg is not None:
            val = parsed_msg.get(header_name)
            return str(val).strip() if val else None
        return None

    from_raw = pick_header(payload.from_header, "From")
    reply_to_raw = pick_header(payload.reply_to, "Reply-To")
    return_path_raw = pick_header(payload.return_path, "Return-Path")
    subject_raw = pick_header(payload.subject, "Subject") or ""
    body_raw = (payload.body or "").strip()

    auth_headers: list[str] = []
    if payload.authentication_results and payload.authentication_results.strip():
        auth_headers.append(payload.authentication_results.strip())
    elif parsed_msg is not None:
        auth_headers.extend(str(h) for h in parsed_msg.get_all("Authentication-Results", []))

    received_spf: list[str] = []
    if parsed_msg is not None:
        received_spf.extend(str(h) for h in parsed_msg.get_all("Received-SPF", []))

    from_info = _parse_address_parts(from_raw)
    reply_info = _parse_address_parts(reply_to_raw)
    return_info = _parse_address_parts(return_path_raw)
    auth_status = _parse_auth_results(auth_headers, received_spf)

    indicators: list[IndicatorItem] = []
    score = 0

    def add_indicator(category: str, severity: str, points: int, title: str, detail: str) -> None:
        nonlocal score
        score += points
        indicators.append(
            IndicatorItem(
                category=category,
                severity=severity,  # type: ignore[arg-type]
                points=points,
                title=title,
                detail=detail,
            )
        )

    # 1. Multiple From headers check (RFC header smuggling)
    if parsed_msg is not None and len(parsed_msg.get_all("From", [])) > 1:
        add_indicator(
            "Header Integrity",
            "high",
            25,
            "Multiple From Headers Detected",
            "Message contains multiple 'From' headers, an evasion technique used to confuse mail clients.",
        )

    # 2. From vs Reply-To domain mismatch
    if (
        from_info["registrable_domain"]
        and reply_info["registrable_domain"]
        and from_info["registrable_domain"] != reply_info["registrable_domain"]
    ):
        add_indicator(
            "Header Spoofing",
            "critical",
            32,
            "From vs Reply-To Domain Mismatch",
            f"Visible From domain '{from_info['registrable_domain']}' differs from Reply-To domain '{reply_info['registrable_domain']}', redirecting victim replies.",
        )

    # 3. From vs Return-Path mismatch
    if (
        from_info["registrable_domain"]
        and return_info["registrable_domain"]
        and from_info["registrable_domain"] != return_info["registrable_domain"]
    ):
        auth_all_pass = (
            auth_status["spf"] == "pass"
            and auth_status["dkim"] == "pass"
            and auth_status["dmarc"] == "pass"
        )
        points = 10 if auth_all_pass else 24
        severity = "low" if auth_all_pass else "high"
        add_indicator(
            "Envelope Alignment",
            severity,
            points,
            "From vs Return-Path Domain Mismatch",
            f"Header From domain '{from_info['registrable_domain']}' does not match envelope Return-Path '{return_info['registrable_domain']}'.",
        )

    # 4. Display-name spoofing (embedded email or impersonated brand)
    if from_info["display_name"] and from_info["registrable_domain"]:
        embedded_emails = EMAIL_IN_TEXT_REGEX.findall(from_info["display_name"])
        spoofed_display_email = False
        for embedded_dom in embedded_emails:
            emb_reg, _, _ = _extract_registrable_domain(embedded_dom.lower())
            if emb_reg != from_info["registrable_domain"]:
                spoofed_display_email = True
                add_indicator(
                    "Display Name Spoofing",
                    "critical",
                    36,
                    "Embedded Email Mismatch in Display Name",
                    f"Display name embeds '{embedded_dom}' while actual sender domain is '{from_info['registrable_domain']}'.",
                )
                break

        if not spoofed_display_email and not _is_official_domain(from_info["registrable_domain"]):
            dn_lower = from_info["display_name"].lower()
            for brand, official_set in PROTECTED_BRANDS.items():
                if len(brand) >= 5 and re.search(rf"\b{re.escape(brand)}\b", dn_lower):
                    if from_info["registrable_domain"] not in official_set:
                        add_indicator(
                            "Brand Impersonation",
                            "high",
                            28,
                            "Display Name Impersonates Protected Brand",
                            f"Display name '{from_info['display_name']}' references '{brand}', but sender domain is '{from_info['registrable_domain']}'.",
                        )
                        break

    # 5. Email authentication (SPF / DKIM / DMARC)
    spf_val = auth_status["spf"]
    if spf_val == "fail":
        add_indicator("Email Authentication", "high", 22, "SPF Authentication Failed", "Sending IP is not authorized by the sender domain's SPF record (spf=fail).")
    elif spf_val == "softfail":
        add_indicator("Email Authentication", "medium", 14, "SPF Softfail", "Sender IP failed strict SPF authorization (spf=softfail).")
    elif spf_val in {"none", "neutral", "permerror", "temperror"}:
        add_indicator("Email Authentication", "low", 10, f"SPF Weak/Missing ({spf_val})", f"SPF check returned '{spf_val}', providing no sender IP authorization.")

    dkim_val = auth_status["dkim"]
    if dkim_val == "fail":
        add_indicator("Email Authentication", "high", 20, "DKIM Signature Verification Failed", "Cryptographic DKIM signature failed validation (dkim=fail).")
    elif dkim_val == "none":
        add_indicator("Email Authentication", "low", 10, "Missing DKIM Signature", "No valid DKIM cryptographic signature was present (dkim=none).")

    dmarc_val = auth_status["dmarc"]
    if dmarc_val == "fail":
        add_indicator("Email Authentication", "critical", 26, "DMARC Policy Alignment Failed", "Message failed DMARC alignment/authentication (dmarc=fail).")
    elif dmarc_val == "none":
        add_indicator("Email Authentication", "low", 10, "No DMARC Policy Alignment", "Message did not pass DMARC verification (dmarc=none).")

    if spf_val == "pass" and dkim_val == "pass" and dmarc_val == "pass":
        indicators.append(
            IndicatorItem(
                category="Email Authentication",
                severity="info",
                points=0,
                title="SPF, DKIM, and DMARC Passed",
                detail="Cryptographic authentication and domain alignment checks passed.",
            )
        )

    # 6. Urgency / social engineering language in subject + body
    text_blob = f"{subject_raw}\n{body_raw}".strip()
    matched_lures: list[str] = []
    if text_blob:
        for label, pattern in URGENCY_PATTERNS:
            if pattern.search(text_blob):
                matched_lures.append(label)
    if matched_lures:
        lure_points = 18 if len(matched_lures) >= 2 else 10
        add_indicator(
            "Social Engineering",
            "medium" if lure_points >= 15 else "low",
            lure_points,
            "Urgency / Credential Lure Language",
            f"Detected social engineering patterns: {', '.join(matched_lures)}.",
        )

    # 7. Embedded URL extraction & risk correlation
    extracted_url_strings = _extract_body_urls(body_raw)
    embedded_url_results: list[UrlAnalysisResponse] = []
    for url_str in extracted_url_strings:
        try:
            embedded_url_results.append(analyze_url(url_str))
        except ValueError:
            continue

    if embedded_url_results:
        highest_url = max(embedded_url_results, key=lambda item: item.threat_score)
        if highest_url.threat_score >= 65:
            add_indicator(
                "Embedded Payload",
                "critical",
                25,
                "High-Risk Phishing URL in Body",
                f"Embedded URL '{highest_url.normalized_url}' scored {highest_url.threat_score}/100 ({highest_url.verdict}).",
            )
        elif highest_url.threat_score >= 30:
            add_indicator(
                "Embedded Payload",
                "medium",
                14,
                "Suspicious URL in Body",
                f"Embedded URL '{highest_url.normalized_url}' scored {highest_url.threat_score}/100 ({highest_url.verdict}).",
            )

    final_score = max(0, min(100, score))
    verdict = score_to_verdict(final_score)

    if not indicators:
        indicators.append(
            IndicatorItem(
                category="Baseline Verification",
                severity="info",
                points=0,
                title="No Email Spoofing Indicators Detected",
                detail="No header mismatches, authentication failures, or social engineering lures were found.",
            )
        )

    reasons = [f"[{item.severity.upper()}] {item.title}: {item.detail}" for item in indicators]
    recommendations = _build_email_recommendations(verdict, auth_status)

    extracted_headers: dict[str, Any] = {
        "from": from_info,
        "reply_to": reply_info,
        "return_path": return_info,
        "subject": subject_raw,
        "authentication": auth_status,
        "message_id": pick_header(None, "Message-ID") or "",
        "date": pick_header(None, "Date") or "",
        "received_hops": len(parsed_msg.get_all("Received", [])) if parsed_msg is not None else 0,
        "embedded_url_count": len(embedded_url_results),
    }

    return EmailAnalysisResponse(
        threat_score=final_score,
        verdict=verdict,
        extracted_headers=extracted_headers,
        indicators=indicators,
        reasons=reasons,
        embedded_urls=embedded_url_results,
        recommendations=recommendations,
    )


def _build_email_recommendations(verdict: VerdictType, auth_status: dict[str, str]) -> list[str]:
    if verdict == "Phishing":
        recs = [
            "Quarantine the message immediately and purge matching Message-IDs across user mailboxes.",
            "Do not reply, download attachments, or follow embedded links; block sender and lure domains.",
        ]
        if auth_status["dmarc"] == "fail" or auth_status["spf"] == "fail":
            recs.append("Verify gateway DMARC enforcement policy (p=quarantine/reject) for spoofed inbound mail.")
        return recs
    if verdict == "Suspicious":
        return [
            "Hold for analyst review and verify the sender via a known out-of-band contact channel.",
            "Avoid interacting with embedded links or urgent payment/credential requests until confirmed.",
        ]
    return [
        "Headers and content appear low-risk; continue standard verification before taking sensitive actions.",
    ]
