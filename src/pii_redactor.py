"""Deterministic checksum-verified PII & Cloud/API Secret detector and redactor.

Implements exact mathematical checksums to crush false positives:
- Credit/Debit cards: Luhn Mod-10 checksum
- IBAN: ISO 7064 Mod-97-10 checksum
- Chinese 18-digit Resident ID (身份证号): GB 11643-1999 ISO 7064 Mod 11-2 checksum + valid birth date
- US SSN: SSA area/group/serial validity rules
- Cloud & AI secrets: Provider prefixes + Shannon entropy check for generic assignments

Zero external dependencies; fail-safe by default (raw secrets are NOT echoed in findings).
"""
from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass
from datetime import date
from typing import Any

REDACTION_MODES = frozenset({"placeholder", "mask", "hash", "detect_only"})

SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}

# Standard IBAN lengths by ISO 3166-1 alpha-2 country code (major global economies)
IBAN_LENGTHS: dict[str, int] = {
    "AT": 20, "BE": 16, "CH": 21, "CZ": 24, "DE": 22, "DK": 18, "ES": 24,
    "FI": 18, "FR": 27, "GB": 22, "IE": 22, "IT": 27, "LU": 20, "NL": 18,
    "NO": 15, "PL": 28, "PT": 25, "SE": 24, "SG": 20, "AE": 23,
}

CN_ID_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
CN_ID_CHECK_MAP = "10X98765432"

_PLACEHOLDER_SECRETS = frozenset({
    "your_api_key", "your-api-key", "changeme", "change_me", "example",
    "test_key", "dummy", "placeholder", "xxxxxxxx", "12345678", "redacted",
    "none", "null", "false", "true", "secret_here", "token_here",
})


def is_valid_luhn(digits_only: str) -> bool:
    """Validate payment card digit string using the exact Luhn Mod-10 algorithm."""
    if not digits_only.isdigit() or not (13 <= len(digits_only) <= 19):
        return False
    if len(set(digits_only)) == 1:  # reject 0000... or 1111...
        return False
    total = 0
    reverse_digits = digits_only[::-1]
    for i, ch in enumerate(reverse_digits):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def is_valid_iban(raw_iban: str) -> bool:
    """Validate IBAN using country length check + ISO 7064 Mod-97-10 checksum."""
    cleaned = re.sub(r"[\s-]+", "", raw_iban).upper()
    if len(cleaned) < 15 or len(cleaned) > 34:
        return False
    country = cleaned[:2]
    if country in IBAN_LENGTHS and len(cleaned) != IBAN_LENGTHS[country]:
        return False
    if not (cleaned[:2].isalpha() and cleaned[2:4].isdigit() and cleaned[4:].isalnum()):
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    expanded = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    return int(expanded) % 97 == 1


def is_valid_cn_resident_id(candidate: str) -> bool:
    """Validate 18-digit Chinese Resident Identity Card (GB 11643-1999 Mod 11-2)."""
    code = candidate.upper()
    if len(code) != 18 or not code[:17].isdigit():
        return False
    if code[0] == "0":
        return False
    try:
        yr = int(code[6:10])
        mo = int(code[10:12])
        dy = int(code[12:14])
        if not (1900 <= yr <= 2099):
            return False
        date(yr, mo, dy)
    except ValueError:
        return False
    weighted_sum = sum(int(code[i]) * CN_ID_WEIGHTS[i] for i in range(17))
    expected_check = CN_ID_CHECK_MAP[weighted_sum % 11]
    return code[17] == expected_check


def is_valid_us_ssn(candidate: str) -> bool:
    """Validate formatted US SSN against SSA invalid area/group/serial rules."""
    m = re.fullmatch(r"(\d{3})-(\d{2})-(\d{4})", candidate)
    if not m:
        return False
    area, group, serial = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if area in (0, 666) or area >= 900:
        return False
    if group == 0 or serial == 0:
        return False
    return True


def is_private_ipv4(ip: str) -> bool:
    """Return True for RFC1918, loopback, link-local, or unspecified IPv4."""
    parts = [int(p) for p in ip.split(".")]
    a, b = parts[0], parts[1]
    return (
        a == 10
        or a == 127
        or a == 0
        or (a == 172 and 16 <= b <= 31)
        or (a == 192 and b == 168)
        or (a == 169 and b == 254)
    )


def shannon_entropy(s: str) -> float:
    """Calculate Shannon entropy in bits per character."""
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


@dataclass(frozen=True)
class MatchSpan:
    start: int
    end: int
    category: str
    rule_id: str
    severity: str
    verified_checksum: bool
    raw_value: str


def _mask_value(category: str, value: str) -> str:
    if category == "email" and "@" in value:
        local, domain = value.split("@", 1)
        prefix = local[0] if local else "*"
        return f"{prefix}***@{domain}"
    if category == "credit_card":
        digits = re.sub(r"\D", "", value)
        return f"****-****-****-{digits[-4:]}"
    if category == "private_key_pem":
        return "-----BEGIN [REDACTED PRIVATE KEY]-----"
    if len(value) <= 6:
        return "*" * len(value)
    return f"{value[:3]}{'*' * max(4, min(12, len(value) - 5))}{value[-2:]}"


def _hash_value(value: str) -> str:
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]
    return f"[SHA256:{digest}]"


# Compiled deterministic regex patterns
_PATTERNS: list[tuple[str, str, str, re.Pattern[str]]] = [
    # Critical Secrets
    ("private_key_pem", "SEC-001", "critical", re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]{0,4096}?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
    )),
    ("aws_access_key", "SEC-002", "critical", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")),
    ("github_token", "SEC-003", "critical", re.compile(
        r"\b(?:ghp_[A-Za-z0-9]{36}|gho_[A-Za-z0-9]{36}|ghu_[A-Za-z0-9]{36}|ghs_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,82})\b"
    )),
    ("anthropic_api_key", "SEC-004", "critical", re.compile(r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,120}\b")),
    ("openai_api_key", "SEC-005", "critical", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{24,120}\b")),
    ("apify_api_token", "SEC-006", "critical", re.compile(r"\bapify_api_[A-Za-z0-9]{20,64}\b")),
    ("stripe_live_key", "SEC-007", "critical", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,99}\b")),
    ("slack_token", "SEC-008", "critical", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,80}\b")),
    ("google_api_key", "SEC-009", "high", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("jwt_token", "SEC-010", "high", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    # Contact & Identity PII
    ("email", "PII-001", "medium", re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}\b")),
    ("us_ssn", "PII-002", "critical", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("cn_resident_id", "PII-003", "critical", re.compile(r"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)")),
    ("credit_card", "PII-004", "critical", re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")),
    ("iban", "PII-005", "high", re.compile(r"\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){3,7}(?:[ -]?[A-Z0-9]{1,4})?\b")),
    ("phone_cn", "PII-006", "medium", re.compile(r"(?<!\d)(?:\+?86[- ]?)?1[3-9]\d[- ]?\d{4}[- ]?\d{4}(?!\d)")),
    ("phone_us_intl", "PII-007", "medium", re.compile(r"(?<!\d)(?:\+1[- .]?)?\(?\d{3}\)?[- .]\d{3}[- .]\d{4}(?!\d)")),
    ("ipv4", "PII-008", "low", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")),
]

_GENERIC_SECRET_RE = re.compile(
    r"""(?i)\b(?:api[_\-]?key|secret[_\-]?key|access[_\-]?token|auth[_\-]?token|client[_\-]?secret|password|passwd|bearer)\b\s*[:=]\s*['"]?([A-Za-z0-9_\-/.+=!@#$%^&*~]{16,128})['"]?"""
)


def _deduplicate_overlapping(spans: list[MatchSpan]) -> list[MatchSpan]:
    """Resolve overlapping spans by keeping highest severity, checksum-verified, then longest span."""
    ranked = sorted(
        spans,
        key=lambda s: (
            -SEVERITY_RANK.get(s.severity, 0),
            -int(s.verified_checksum),
            -(s.end - s.start),
            s.start,
        ),
    )
    accepted: list[MatchSpan] = []
    for cand in ranked:
        if any(not (cand.end <= ex.start or cand.start >= ex.end) for ex in accepted):
            continue
        accepted.append(cand)
    return sorted(accepted, key=lambda s: s.start)


def redact_pii_and_secrets(
    text: str,
    *,
    redaction_mode: str = "placeholder",
    include_raw_matches: bool = False,
    skip_private_ips: bool = True,
) -> dict[str, Any]:
    """Detect and optionally redact PII and live credentials with exact checksum verification."""
    if not isinstance(text, str):
        raise ValueError("'text' must be a string.")
    mode_key = str(redaction_mode or "placeholder").strip().lower()
    if mode_key not in REDACTION_MODES:
        raise ValueError(f"Unsupported redaction_mode '{redaction_mode}'. Use: {', '.join(sorted(REDACTION_MODES))}.")

    candidates: list[MatchSpan] = []

    for category, rule_id, severity, pattern in _PATTERNS:
        for m in pattern.finditer(text):
            val = m.group(0).strip()
            start = m.start() + (len(m.group(0)) - len(m.group(0).lstrip()))
            end = start + len(val)
            verified = False

            if category == "credit_card":
                digits = re.sub(r"\D", "", val)
                if not is_valid_luhn(digits):
                    continue
                verified = True
            elif category == "iban":
                if not is_valid_iban(val):
                    continue
                verified = True
            elif category == "cn_resident_id":
                if not is_valid_cn_resident_id(val):
                    continue
                verified = True
            elif category == "us_ssn":
                if not is_valid_us_ssn(val):
                    continue
                verified = True
            elif category == "ipv4":
                if skip_private_ips and is_private_ipv4(val):
                    continue

            candidates.append(
                MatchSpan(
                    start=start,
                    end=end,
                    category=category,
                    rule_id=rule_id,
                    severity=severity,
                    verified_checksum=verified,
                    raw_value=val,
                )
            )

    # Generic high-entropy secret assignments
    for m in _GENERIC_SECRET_RE.finditer(text):
        secret_val = m.group(1)
        lower_val = secret_val.lower()
        if any(ph in lower_val for ph in _PLACEHOLDER_SECRETS):
            continue
        if shannon_entropy(secret_val) < 3.2:
            continue
        candidates.append(
            MatchSpan(
                start=m.start(1),
                end=m.end(1),
                category="generic_high_entropy_secret",
                rule_id="SEC-011",
                severity="high",
                verified_checksum=False,
                raw_value=secret_val,
            )
        )

    final_spans = _deduplicate_overlapping(candidates)

    # Build redacted text & findings list
    out_parts: list[str] = []
    cursor = 0
    category_counters: dict[str, int] = {}
    findings: list[dict[str, Any]] = []

    for span in final_spans:
        category_counters[span.category] = category_counters.get(span.category, 0) + 1
        idx_in_cat = category_counters[span.category]

        if mode_key == "placeholder":
            replacement = f"[REDACTED_{span.category.upper()}_{idx_in_cat}]"
        elif mode_key == "mask":
            replacement = _mask_value(span.category, span.raw_value)
        elif mode_key == "hash":
            replacement = _hash_value(span.raw_value)
        else:  # detect_only
            replacement = span.raw_value

        out_parts.append(text[cursor:span.start])
        out_parts.append(replacement)
        cursor = span.end

        item: dict[str, Any] = {
            "ruleId": span.rule_id,
            "category": span.category,
            "severity": span.severity,
            "verifiedChecksum": span.verified_checksum,
            "start": span.start,
            "end": span.end,
            "maskedPreview": _mask_value(span.category, span.raw_value),
            "replacement": replacement,
        }
        if include_raw_matches:
            item["rawMatch"] = span.raw_value
        findings.append(item)

    out_parts.append(text[cursor:])
    redacted_text = "".join(out_parts)

    # Risk score based on severity of detected PII/secrets
    score_weights = {"critical": 45, "high": 30, "medium": 15, "low": 5}
    risk_score = min(100, sum(score_weights.get(f["severity"], 10) for f in findings))

    if not findings:
        verdict = "CLEAN"
    elif mode_key == "detect_only":
        verdict = "DETECTED"
    else:
        verdict = "REDACTED"

    summary = (
        f"Verdict={verdict} (riskScore={risk_score}/100, mode={mode_key}): "
        + (
            "No PII or live cloud secrets detected."
            if not findings
            else f"{len(findings)} item(s) across {', '.join(sorted(category_counters))}."
        )
    )

    return {
        "mode": "redact_pii_and_secrets",
        "verdict": verdict,
        "riskScore": risk_score,
        "redactionMode": mode_key,
        "findingsCount": len(findings),
        "countsByCategory": category_counters,
        "findings": findings,
        "redactedText": redacted_text,
        "summary": summary,
    }
