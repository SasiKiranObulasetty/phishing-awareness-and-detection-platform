"""URL lexical, structural, and brand-impersonation risk analyzer."""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

import idna

from backend.schemas import IndicatorItem, UrlAnalysisResponse, VerdictType

# Curated high-value target brands -> official apex domains
PROTECTED_BRANDS: dict[str, set[str]] = {
    "microsoft": {"microsoft.com", "microsoftonline.com", "office.com", "live.com", "outlook.com"},
    "microsoftonline": {"microsoftonline.com", "microsoft.com"},
    "office365": {"office.com", "microsoft.com", "microsoftonline.com"},
    "google": {"google.com", "gmail.com", "googleapis.com", "youtube.com"},
    "paypal": {"paypal.com", "paypalobjects.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "aws.amazon.com"},
    "netflix": {"netflix.com"},
    "github": {"github.com", "githubusercontent.com"},
    "okta": {"okta.com"},
    "linkedin": {"linkedin.com"},
    "dropbox": {"dropbox.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "chase": {"chase.com"},
    "bankofamerica": {"bankofamerica.com"},
    "wellsfargo": {"wellsfargo.com"},
    "stripe": {"stripe.com"},
    "cloudflare": {"cloudflare.com"},
    "adobe": {"adobe.com"},
    "zoom": {"zoom.us", "zoom.com"},
    "slack": {"slack.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
}

SUSPICIOUS_TLDS: set[str] = {
    "xyz", "top", "click", "tk", "ml", "ga", "cf", "gq",
    "zip", "mov", "icu", "cam", "rest", "work", "support",
    "pw", "su", "ru", "buzz", "surf", "monster",
}

URL_SHORTENERS: set[str] = {
    "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rebrand.ly",
    "is.gd", "rb.gy", "ow.ly", "buff.ly", "shorturl.at",
}

CREDENTIAL_URGENCY_KEYWORDS: set[str] = {
    "login", "signin", "sign-in", "verify", "verification", "secure",
    "security", "update", "password", "passwd", "credential", "credentials",
    "sso", "oauth", "auth", "webscr", "billing", "invoice", "suspend",
    "suspended", "urgent", "locked", "unlock", "confirm", "account",
    "recovery", "reset", "wallet", "banking", "logon", "owa",
}

KNOWN_SECOND_LEVEL_SUFFIXES: set[str] = {
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "edu.au", "gov.au",
    "co.in", "ac.in", "gov.in",
    "co.jp", "ne.jp", "ac.jp",
    "com.br", "com.mx", "co.za",
}

HOMOGLYPH_MAP: dict[int, str] = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
    "@": "a",
    "$": "s",
})


def score_to_verdict(score: int) -> VerdictType:
    """Map a 0-100 threat score to a SOC verdict."""
    if score >= 65:
        return "Phishing"
    if score >= 30:
        return "Suspicious"
    return "Safe"


def _damerau_levenshtein(a: str, b: str) -> int:
    """Compute Damerau-Levenshtein edit distance between two short strings."""
    len_a, len_b = len(a), len(b)
    if a == b:
        return 0
    if len_a == 0:
        return len_b
    if len_b == 0:
        return len_a

    dp = [[0] * (len_b + 1) for _ in range(len_a + 1)]
    for i in range(len_a + 1):
        dp[i][0] = i
    for j in range(len_b + 1):
        dp[0][j] = j

    for i in range(1, len_a + 1):
        for j in range(1, len_b + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost,
            )
            if (
                i > 1
                and j > 1
                and a[i - 1] == b[j - 2]
                and a[i - 2] == b[j - 1]
            ):
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + cost)
    return dp[len_a][len_b]


def _normalize_homoglyphs(label: str) -> str:
    """Normalize common leetspeak/visual substitutions for brand comparison."""
    cleaned = label.lower().translate(HOMOGLYPH_MAP)
    cleaned = cleaned.replace("rn", "m").replace("vv", "w").replace("cl", "d")
    return cleaned


def _extract_registrable_domain(host: str) -> tuple[str, list[str], str]:
    """Return (registrable_domain, subdomain_labels, tld) for a hostname."""
    labels = [part for part in host.lower().split(".") if part]
    if len(labels) < 2:
        return host.lower(), [], ""
    last_two = f"{labels[-2]}.{labels[-1]}"
    if len(labels) >= 3 and last_two in KNOWN_SECOND_LEVEL_SUFFIXES:
        reg_domain = f"{labels[-3]}.{last_two}"
        subdomains = labels[:-3]
        tld = last_two
    else:
        reg_domain = last_two
        subdomains = labels[:-2]
        tld = labels[-1]
    return reg_domain, subdomains, tld


def _is_ip_literal(host: str) -> bool:
    """Check whether host is a raw IPv4, IPv6, or integer-encoded IP literal."""
    stripped = host.strip("[]")
    try:
        ipaddress.ip_address(stripped)
        return True
    except ValueError:
        pass
    # Decimal or hex IP representation (e.g., 3232235777 or 0x7f000001)
    if re.fullmatch(r"(?:0x[0-9a-f]+|\d{7,10})", stripped, re.IGNORECASE):
        return True
    return False


def _is_official_domain(reg_domain: str) -> bool:
    """Check if registrable domain belongs to a known protected brand's official domains."""
    for official_set in PROTECTED_BRANDS.values():
        if reg_domain in official_set:
            return True
    return False


def _detect_brand_impersonation(
    reg_domain: str,
    subdomains: list[str],
    has_punycode: bool,
) -> tuple[str | None, str | None, str | None]:
    """
    Detect brand typosquatting, combo-squatting, or subdomain spoofing.
    Returns (matched_brand, technique, explanation).
    """
    if _is_official_domain(reg_domain):
        return None, None, None

    sld = reg_domain.split(".")[0]
    sld_tokens = [tok for tok in re.split(r"[-_]", sld) if tok]
    sld_compact = re.sub(r"[^a-z0-9]", "", sld)
    sld_norm = _normalize_homoglyphs(sld_compact)

    # 1. Check subdomains impersonating an entire brand domain (e.g. login.microsoftonline.com.evil.xyz)
    sub_joined = ".".join(subdomains).lower()
    for brand, official_domains in PROTECTED_BRANDS.items():
        if len(brand) < 4:
            continue
        if brand in sub_joined or any(od in sub_joined for od in official_domains):
            return (
                brand,
                "subdomain_spoof",
                f"Subdomain embeds trusted brand '{brand}' while actual registrable domain is '{reg_domain}'.",
            )

    # 2. Check exact brand substring inside hyphenated/combo-squatted domain (e.g., paypal-verify-center.com)
    for brand in PROTECTED_BRANDS:
        if len(brand) < 4:
            continue
        if brand in sld_tokens and sld != brand:
            return (
                brand,
                "combo_squatting",
                f"Domain '{reg_domain}' combines target brand '{brand}' with deceptive trust/action tokens.",
            )
        if brand in sld_compact and sld_compact != brand:
            return (
                brand,
                "combo_squatting",
                f"Domain '{reg_domain}' embeds target brand '{brand}' inside a non-official domain.",
            )

    # 3. Check homoglyph / typosquatting edit distance against normalized tokens first
    candidates = [sld_norm, *[_normalize_homoglyphs(t) for t in sld_tokens], sld_compact, *sld_tokens]
    for brand in PROTECTED_BRANDS:
        if len(brand) < 4:
            continue
        for cand in candidates:
            if not cand or len(cand) < 4:
                continue
            # Check homoglyph normalization exact match (e.g., paypa1 -> paypal, rnicrosoft -> microsoft)
            if cand == brand and sld_compact != brand:
                return (
                    brand,
                    "homoglyph_typosquat",
                    f"Domain '{reg_domain}' uses character/homoglyph substitution to mimic '{brand}'.",
                )
            max_dist = 1 if len(brand) <= 6 else 2
            dist = _damerau_levenshtein(cand, brand)
            if 1 <= dist <= max_dist:
                return (
                    brand,
                    "typosquatting",
                    f"Domain '{reg_domain}' is {dist} edit(s) away from protected brand '{brand}'.",
                )

    # 4. Punycode IDN decode check against protected brands
    if has_punycode:
        try:
            decoded_host = idna.decode(reg_domain).lower()
        except idna.IDNAError:
            decoded_host = reg_domain
        if decoded_host != reg_domain:
            return (
                decoded_host,
                "idn_homograph",
                f"IDN Punycode '{reg_domain}' decodes to '{decoded_host}', indicating potential homograph deception.",
            )

    return None, None, None


def analyze_url(raw_url: str) -> UrlAnalysisResponse:
    """Analyze a URL using lexical, structural, and brand-impersonation heuristics."""
    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("URL cannot be empty.")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("URL must not contain whitespace characters.")

    lowered = cleaned.lower()
    if lowered.startswith(("javascript:", "data:", "vbscript:")):
        raise ValueError("Executable or inline URI schemes are unsafe and not valid HTTP/HTTPS URLs.")

    normalized = cleaned if "://" in cleaned else f"https://{cleaned}"
    parsed = urlparse(normalized)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError(f"Unsupported URL scheme '{parsed.scheme}'. Only HTTP and HTTPS are supported.")
    if not parsed.hostname:
        raise ValueError("Unable to extract a valid hostname from the provided URL.")

    host = parsed.hostname.lower().rstrip(".")
    if "." not in host and not _is_ip_literal(host) and host != "localhost":
        raise ValueError("Hostname must include a valid domain suffix or IP address.")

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

    is_ip = _is_ip_literal(host)
    has_punycode = any(label.startswith("xn--") for label in host.split("."))
    has_non_ascii = any(ord(ch) > 127 for ch in host)
    reg_domain, subdomains, tld = ("", [], "") if is_ip else _extract_registrable_domain(host)
    official_domain = False if is_ip else _is_official_domain(reg_domain)

    # 1. Userinfo '@' deception
    if parsed.username is not None or "@" in parsed.netloc:
        add_indicator(
            "URI Obfuscation",
            "critical",
            36,
            "Userinfo '@' Host Deception",
            f"Authority section '{parsed.netloc}' uses '@' to mask the real destination host '{host}'.",
        )

    # 2. Raw IP literal host
    if is_ip:
        add_indicator(
            "Infrastructure",
            "critical",
            42,
            "Raw IP Literal Host",
            f"URL targets IP literal '{host}' instead of a registered domain name.",
        )

    # 3. Punycode / IDN homograph
    if has_punycode or has_non_ascii:
        add_indicator(
            "IDN Homograph",
            "high",
            40,
            "Punycode / Internationalized Domain",
            f"Hostname '{host}' contains Punycode ('xn--') or non-ASCII characters commonly used in lookalike attacks.",
        )

    # 4. Brand typosquatting / combo-squatting / subdomain spoofing
    matched_brand: str | None = None
    impersonation_type: str | None = None
    if not is_ip:
        matched_brand, impersonation_type, brand_detail = _detect_brand_impersonation(
            reg_domain, subdomains, has_punycode
        )
        if matched_brand and brand_detail:
            points = 45 if impersonation_type in {"homoglyph_typosquat", "typosquatting"} else 34
            severity = "critical" if points >= 40 else "high"
            add_indicator(
                "Brand Impersonation",
                severity,
                points,
                f"Lookalike / {impersonation_type.replace('_', ' ').title()}",
                brand_detail,
            )

    # 5. Excessive subdomains
    if len(subdomains) >= 3:
        add_indicator(
            "Domain Structure",
            "medium",
            18,
            "Excessive Subdomain Depth",
            f"Hostname contains {len(subdomains)} subdomain levels ({'.'.join(subdomains)}), often used to bury the real domain.",
        )

    # 6. Suspicious TLD
    if tld in SUSPICIOUS_TLDS:
        add_indicator(
            "Domain Reputation",
            "medium",
            18,
            f"High-Risk TLD (.{tld})",
            f"Top-level domain '.{tld}' has elevated abuse frequency in credential phishing campaigns.",
        )

    # 7. URL shortener
    if reg_domain in URL_SHORTENERS:
        add_indicator(
            "Obfuscation",
            "medium",
            24,
            "URL Shortener Service",
            f"Link relies on URL shortener '{reg_domain}', concealing the final landing page.",
        )

    # 8. Unencrypted HTTP scheme
    if parsed.scheme.lower() == "http" and host not in {"localhost", "127.0.0.1"}:
        add_indicator(
            "Transport Security",
            "medium",
            15,
            "Unencrypted HTTP Transport",
            "URL uses plaintext HTTP rather than HTTPS; sensitive forms or credentials can be intercepted.",
        )

    # 9. Non-standard port
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Malformed port number in URL.") from exc
    if port is not None and port not in {80, 443}:
        add_indicator(
            "Infrastructure",
            "medium",
            14,
            f"Non-Standard Port (:{port})",
            f"URL connects over unusual port :{port} rather than standard web ports 80/443.",
        )

    # 10. Excessive hyphens in registrable domain
    if not is_ip and reg_domain.count("-") >= 3:
        add_indicator(
            "Lexical Pattern",
            "low",
            12,
            "Multi-Hyphenated Domain",
            f"Registrable domain '{reg_domain}' contains {reg_domain.count('-')} hyphens, common in throwaway phishing domains.",
        )

    # 11. Credential / urgency keywords in domain/path/query (skip penalizing official brand domains)
    lure_surface = f"{'' if official_domain else reg_domain} {parsed.path} {parsed.query}".lower()
    matched_keywords = sorted(
        kw for kw in CREDENTIAL_URGENCY_KEYWORDS if re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", lure_surface)
    )
    if matched_keywords and not official_domain:
        kw_points = 20 if len(matched_keywords) >= 2 else 12
        add_indicator(
            "Credential Lure",
            "medium" if kw_points >= 18 else "low",
            kw_points,
            "Credential / Urgency Keywords in URL",
            f"URL contains sensitive lure terms: {', '.join(matched_keywords[:6])}.",
        )

    # 12. Excessive URL length
    if len(normalized) > 120:
        add_indicator(
            "Lexical Pattern",
            "low",
            10,
            "Abnormally Long URL",
            f"URL length is {len(normalized)} characters, which can obscure deceptive query parameters.",
        )

    final_score = max(0, min(100, score))
    verdict = score_to_verdict(final_score)

    if not indicators:
        indicators.append(
            IndicatorItem(
                category="Baseline Verification",
                severity="info",
                points=0,
                title="No Phishing Heuristics Triggered",
                detail="URL uses clean HTTPS structure with no detected typosquatting, punycode, IP literal, or credential lure anomalies.",
            )
        )

    reasons = [f"[{item.severity.upper()}] {item.title}: {item.detail}" for item in indicators]

    recommendations = _build_url_recommendations(verdict, is_ip, has_punycode, reg_domain in URL_SHORTENERS)
    features: dict[str, Any] = {
        "scheme": parsed.scheme.lower(),
        "host": host,
        "registrable_domain": reg_domain or host,
        "subdomains": subdomains,
        "subdomain_count": len(subdomains),
        "tld": tld or "n/a",
        "is_ip_literal": is_ip,
        "has_punycode": has_punycode,
        "is_official_brand_domain": official_domain,
        "matched_brand": matched_brand,
        "impersonation_type": impersonation_type,
        "matched_keywords": matched_keywords,
        "url_length": len(normalized),
        "port": port,
    }

    return UrlAnalysisResponse(
        normalized_url=normalized,
        domain=reg_domain or host,
        threat_score=final_score,
        verdict=verdict,
        indicators=indicators,
        reasons=reasons,
        features=features,
        recommendations=recommendations,
    )


def _build_url_recommendations(
    verdict: VerdictType,
    is_ip: bool,
    has_punycode: bool,
    is_shortener: bool,
) -> list[str]:
    if verdict == "Phishing":
        recs = [
            "Do NOT click the link or enter credentials; block the domain/IP in your secure web gateway.",
            "Report the artifact to your SOC / IT Security team for IOC extraction and tenant-wide sweep.",
        ]
        if is_ip:
            recs.append("Inspect proxy logs for outbound HTTP/HTTPS connections to this IP address.")
        if has_punycode:
            recs.append("Enable Punycode display in browser/email security policies to expose IDN homographs.")
        return recs
    if verdict == "Suspicious":
        recs = [
            "Treat with caution: verify the destination out-of-band via an official bookmark rather than clicking.",
        ]
        if is_shortener:
            recs.append("Expand shortened URLs in an isolated sandbox or URL expander before visiting.")
        return recs
    return [
        "No lexical phishing indicators detected. Still confirm context if the link arrived unexpectedly.",
    ]
