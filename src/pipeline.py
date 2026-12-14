"""Atomic end-to-end guardrail pipeline combining prompt injection, PII/secret redaction,
JSON Schema contract validation, and MCP tool-definition poisoning audits.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

from .injection_scanner import audit_mcp_tool_definitions, scan_prompt_injection
from .pii_redactor import redact_pii_and_secrets
from .schema_auditor import audit_json_schema


def guardrail_pipeline_audit(
    *,
    text: str | None = None,
    threshold: str = "balanced",
    decode_base64: bool = True,
    redaction_mode: str = "placeholder",
    include_raw_matches: bool = False,
    skip_private_ips: bool = True,
    payload: Any = None,
    raw_json_text: str | None = None,
    json_schema: dict[str, Any] | None = None,
    extract_from_markdown: bool = True,
    tool_definitions: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run all requested deterministic guardrail gates in a single atomic audit call."""
    if (
        text is None
        and json_schema is None
        and tool_definitions is None
    ):
        raise ValueError(
            "Provide at least one of: 'text', 'jsonSchema' (with 'payload' or 'rawJsonText'), or 'toolDefinitions'."
        )

    fingerprint_material = json.dumps(
        {
            "text": text,
            "payload": payload,
            "rawJsonText": raw_json_text,
            "toolDefinitions": tool_definitions,
        },
        sort_keys=True,
        ensure_ascii=False,
        default=str,
    )
    input_sha256 = hashlib.sha256(fingerprint_material.encode("utf-8")).hexdigest()

    gates: dict[str, Any] = {}
    risk_scores: list[int] = []
    total_findings = 0
    block_reasons: list[str] = []
    sanitize_reasons: list[str] = []
    safe_text = text

    # Gate 1: Prompt Injection & Unicode Smuggling Scan
    if text is not None:
        inj_report = scan_prompt_injection(
            text, threshold=threshold, decode_base64=decode_base64
        )
        gates["promptInjection"] = inj_report
        risk_scores.append(inj_report["riskScore"])
        total_findings += inj_report["findingsCount"]
        if inj_report["verdict"] == "BLOCK":
            block_reasons.append(f"prompt_injection(score={inj_report['riskScore']})")
        elif inj_report["verdict"] == "WARN":
            sanitize_reasons.append(f"prompt_injection_warn(score={inj_report['riskScore']})")
        safe_text = inj_report["sanitizedText"]

        # Gate 2: PII & Cloud Secret Redaction (run on sanitized text to preserve clean offsets)
        pii_report = redact_pii_and_secrets(
            safe_text,
            redaction_mode=redaction_mode,
            include_raw_matches=include_raw_matches,
            skip_private_ips=skip_private_ips,
        )
        gates["piiAndSecrets"] = pii_report
        risk_scores.append(pii_report["riskScore"])
        total_findings += pii_report["findingsCount"]
        has_critical_secret = any(
            f["severity"] == "critical" and f["ruleId"].startswith("SEC-")
            for f in pii_report["findings"]
        )
        if has_critical_secret and redaction_mode == "detect_only":
            block_reasons.append("unredacted_critical_secret")
        elif pii_report["findingsCount"] > 0:
            sanitize_reasons.append(f"pii_or_secrets({pii_report['findingsCount']})")
        safe_text = pii_report["redactedText"]

    # Gate 3: JSON Schema Contract Audit (optional)
    if json_schema is not None:
        schema_report = audit_json_schema(
            json_schema,
            payload=payload,
            raw_json_text=raw_json_text if raw_json_text is not None else (text if payload is None else None),
            extract_from_markdown=extract_from_markdown,
        )
        gates["jsonSchema"] = schema_report
        risk_scores.append(schema_report["riskScore"])
        total_findings += schema_report["findingsCount"]
        if schema_report["verdict"] == "FAIL":
            block_reasons.append(f"json_schema_violations({schema_report['findingsCount']})")

    # Gate 4: MCP Tool-Definition Poisoning Audit (optional)
    if tool_definitions is not None:
        tool_report = audit_mcp_tool_definitions(tool_definitions)
        gates["mcpToolDefinitions"] = tool_report
        risk_scores.append(tool_report["riskScore"])
        total_findings += tool_report["findingsCount"]
        if tool_report["verdict"] == "BLOCK":
            block_reasons.append(f"mcp_tool_poisoning(score={tool_report['riskScore']})")
        elif tool_report["verdict"] == "WARN":
            sanitize_reasons.append(f"mcp_tool_warning({tool_report['findingsCount']})")

    overall_risk = max(risk_scores) if risk_scores else 0
    if block_reasons:
        verdict = "BLOCK"
    elif sanitize_reasons:
        verdict = "SANITIZE"
    else:
        verdict = "ALLOW"

    summary = (
        f"Gate={verdict} (riskScore={overall_risk}/100, findings={total_findings}): "
        + (
            "All guardrail gates passed cleanly."
            if verdict == "ALLOW"
            else (
                f"Blocked by {', '.join(block_reasons)}."
                if verdict == "BLOCK"
                else f"Sanitized ({', '.join(sanitize_reasons)})."
            )
        )
    )

    return {
        "mode": "guardrail_pipeline_audit",
        "verdict": verdict,
        "riskScore": overall_risk,
        "findingsCount": total_findings,
        "inputSha256": input_sha256,
        "blockReasons": block_reasons,
        "sanitizeReasons": sanitize_reasons,
        "safeText": safe_text,
        "gates": gates,
        "summary": summary,
    }
