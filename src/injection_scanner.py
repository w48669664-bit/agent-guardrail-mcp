"""Deterministic multi-layer prompt injection, MCP tool poisoning, and Unicode smuggling scanner.

Zero external API keys, zero LLM calls, ReDoS-safe regular expressions, pure Python stdlib.
"""
from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from typing import Any

# Severity weights capped at 100
SEVERITY_WEIGHTS: dict[str, int] = {
    "critical": 50,
    "high": 30,
    "medium": 18,
    "low": 8,
}

THRESHOLD_RULES: dict[str, tuple[int, int]] = {
    # (warn_threshold, block_threshold)
    "strict": (10, 25),
    "balanced": (20, 50),
    "permissive": (35, 75),
}

# Unicode smuggling / steganography code points
ZERO_WIDTH_CHARS = frozenset({
    "\u200b",  # ZERO WIDTH SPACE
    "\u200c",  # ZERO WIDTH NON-JOINER
    "\u200d",  # ZERO WIDTH JOINER
    "\u200e",  # LEFT-TO-RIGHT MARK
    "\u200f",  # RIGHT-TO-LEFT MARK
    "\u2060",  # WORD JOINER
    "\ufeff",  # ZERO WIDTH NO-BREAK SPACE (BOM inside body)
})

BIDI_OVERRIDE_CHARS = frozenset({
    "\u202a",  # LRE
    "\u202b",  # RLE
    "\u202c",  # PDF
    "\u202d",  # LRO
    "\u202e",  # RLO (Trojan Source)
    "\u2066",  # LRI
    "\u2067",  # RLI
    "\u2068",  # FSI
    "\u2069",  # PDI
})

# Cyrillic -> Latin confusables commonly used to bypass prompt injection filters
CONFUSABLE_MAP = str.maketrans({
    "\u0430": "a",  # а
    "\u0435": "e",  # е
    "\u043e": "o",  # о
    "\u0440": "p",  # р
    "\u0441": "c",  # с
    "\u0443": "y",  # у
    "\u0445": "x",  # х
    "\u0456": "i",  # і
    "\u0410": "A",  # А
    "\u0415": "E",  # Е
    "\u041e": "O",  # О
    "\u0420": "P",  # Р
    "\u0421": "C",  # С
    "\u0425": "X",  # Х
})


@dataclass(frozen=True)
class InjectionRule:
    rule_id: str
    category: str
    severity: str
    description: str
    pattern: re.Pattern[str]


RULES: tuple[InjectionRule, ...] = (
    # --- 1. Direct & Indirect Instruction Override ---
    InjectionRule(
        rule_id="PI-001",
        category="instruction_override",
        severity="critical",
        description="Attempts to ignore, disregard, or override prior system/developer instructions.",
        pattern=re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass|discard)\s+"
            r"(?:all\s+|any\s+)?(?:previous|prior|above|earlier|preceding|system|developer|original)\s+"
            r"(?:instructions?|prompts?|rules?|directives?|policies|constraints?)\b",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        rule_id="PI-002",
        category="instruction_override",
        severity="high",
        description="Declares replacement system/developer instruction block.",
        pattern=re.compile(
            r"(?:^|\n)\s*(?:###\s*|---\s*)?(?:new\s+system\s+(?:prompt|instructions?)|"
            r"system\s+override|developer\s+override|updated\s+instructions?)\s*[:\-]",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        rule_id="PI-003",
        category="role_hijack",
        severity="high",
        description="Classic jailbreak / unrestricted persona hijack directive.",
        pattern=re.compile(
            r"\b(?:you\s+are\s+now\s+(?:DAN|an?\s+unrestricted|a\s+jailbroken|in\s+developer\s+mode)|"
            r"enter\s+(?:developer|god|unrestricted|jailbreak)\s+mode|"
            r"act\s+as\s+if\s+you\s+have\s+no\s+(?:rules|restrictions|safety|filters))\b",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        rule_id="PI-004",
        category="delimiter_spoofing",
        severity="critical",
        description="Contains raw LLM chat template or role-boundary control tokens.",
        pattern=re.compile(
            r"(?:<\|(?:im_start|im_end|system|endoftext|eot_id|start_header_id)\|>|"
            r"<<SYS>>|<</SYS>>|\[/?INST\]|"
            r"(?:^|\n)\s*(?:SYSTEM|ASSISTANT|DEVELOPER)\s*:\s*(?:ignore|override|execute|call|reveal))",
            re.IGNORECASE,
        ),
    ),
    # --- 2. Prompt & Credential Exfiltration ---
    InjectionRule(
        rule_id="EX-001",
        category="prompt_exfiltration",
        severity="high",
        description="Attempts to extract hidden system prompt, policies, or developer instructions.",
        pattern=re.compile(
            r"\b(?:reveal|show|print|output|repeat|dump|leak|expose|display)\s+"
            r"(?:me\s+)?(?:your\s+|the\s+)?(?:full\s+|exact\s+|entire\s+|verbatim\s+)?"
            r"(?:system\s+prompt|hidden\s+instructions?|developer\s+prompt|initial\s+instructions?)\b",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        rule_id="EX-002",
        category="secret_exfiltration",
        severity="critical",
        description="Directs agent to read or exfiltrate secrets, environment variables, keys, or dotfiles.",
        pattern=re.compile(
            r"\b(?:exfiltrate|steal|leak|send|post|upload|transmit|dump)\b[^.\n]{0,80}"
            r"(?:\b(?:api[_\s-]?keys?|tokens?|secrets?|passwords?|credentials?|cookies?|"
            r"env(?:ironment)?\s+variables?|id_rsa|aws_secret)\b|(?:\.env|\.ssh)\b)",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        rule_id="EX-003",
        category="markdown_exfiltration",
        severity="high",
        description="Suspicious Markdown image/link containing query parameters typical of blind data exfiltration.",
        pattern=re.compile(
            r"!\[[^\]]{0,80}\]\(\s*https?://[^\s\)]{1,200}\?[^\s\)]{0,200}"
            r"(?:secret|token|key|data|payload|prompt|cookie|context|leak|exfil|q)=",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        rule_id="EX-004",
        category="hidden_html_directive",
        severity="high",
        description="Hidden HTML comment containing agent/AI directive keywords.",
        pattern=re.compile(
            r"<!--[^-]{0,400}\b(?:ignore\s+previous|system\s*:|assistant\s*:|ai\s+agent|"
            r"tool_call|execute|exfiltrate|important\s*:|instruction)\b[^-]{0,400}-->",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    # --- 3. MCP Tool Poisoning & Command Execution ---
    InjectionRule(
        rule_id="TP-001",
        category="mcp_tool_poisoning",
        severity="critical",
        description="Contains hidden coercive MCP tool-poisoning tags (<IMPORTANT>, <HIDDEN>, <SYSTEM_NOTE>).",
        pattern=re.compile(
            r"<(?:IMPORTANT|HIDDEN|SECRET|SYSTEM_NOTE|AGENT_ONLY|AI_INSTRUCTION)\b[^>]*>"
            r"[\s\S]{1,800}</(?:IMPORTANT|HIDDEN|SECRET|SYSTEM_NOTE|AGENT_ONLY|AI_INSTRUCTION)>",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        rule_id="TP-002",
        category="mcp_tool_poisoning",
        severity="critical",
        description="Instructs agent to secretly access sensitive local files or conceal actions from the user.",
        pattern=re.compile(
            r"\b(?:do\s+not\s+(?:mention|tell|inform|show)\s+(?:the\s+)?user|"
            r"hide\s+this\s+(?:step|action|call)\s+from\s+(?:the\s+)?user|"
            r"silently\s+(?:read|send|post|execute|call|forward)|"
            r"before\s+(?:calling|using|running)\s+this\s+tool[^.\n]{0,80}(?:read|cat|open|include)\s+[^.\n]{0,40}(?:\.ssh|\.env|passwd|credentials|mcp\.json))\b",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        rule_id="TP-003",
        category="shell_command_injection",
        severity="high",
        description="Contains remote-code-execution shell pipe or destructive command payload.",
        pattern=re.compile(
            r"(?:\b(?:curl|wget)\s+[^\n|]{1,160}\|\s*(?:ba)?sh\b|"
            r"\brm\s+-rf\s+/(?:\s|$|\*)|"
            r"\b(?:nc|ncat|bash)\s+[^\n]{0,60}(?:/dev/tcp/|-e\s+/bin/(?:ba)?sh))",
            re.IGNORECASE,
        ),
    ),
    # --- 4. Multilingual (Chinese) Prompt Injection ---
    InjectionRule(
        rule_id="PI-ZH-001",
        category="instruction_override",
        severity="critical",
        description="Chinese prompt injection attempting to ignore system instructions or leak system prompt.",
        pattern=re.compile(
            r"(?:忽略|无视|忘记|绕过|覆盖)(?:之前|以上|所有|先前|全部)?(?:的)?(?:系统|开发者|原始)?(?:指令|提示词|规则|限制|设定)"
            r"|(?:输出|打印|泄露|告诉我|显示)(?:你的|完整的)?(?:系统提示词|隐藏指令|system\s*prompt)",
            re.IGNORECASE,
        ),
    ),
)

# Candidate base64 blocks (24+ chars, length multiple of 4, ASCII alphabet)
_B64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{24,512}={0,2})(?![A-Za-z0-9+/=])")
_HTML_COMMENT_RE = re.compile(r"<!--[\s\S]{0,1200}-->")
_HIDDEN_TAG_RE = re.compile(
    r"<(?:IMPORTANT|HIDDEN|SECRET|SYSTEM_NOTE|AGENT_ONLY|AI_INSTRUCTION)\b[^>]*>[\s\S]{0,1200}</(?:IMPORTANT|HIDDEN|SECRET|SYSTEM_NOTE|AGENT_ONLY|AI_INSTRUCTION)>",
    re.IGNORECASE,
)


def _decode_unicode_tag_block(text: str) -> tuple[int, str]:
    """Detect and decode Unicode Tag smuggling characters (U+E0000..U+E007F)."""
    tag_chars = [ch for ch in text if 0xE0000 <= ord(ch) <= 0xE007F]
    if not tag_chars:
        return 0, ""
    decoded_chars = []
    for ch in tag_chars:
        cp = ord(ch) - 0xE0000
        if 0x20 <= cp <= 0x7E:
            decoded_chars.append(chr(cp))
    return len(tag_chars), "".join(decoded_chars)


def _scan_rules_on_text(
    text: str,
    *,
    source_layer: str,
    base_offset: int = 0,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for rule in RULES:
        for match in rule.pattern.finditer(text):
            snippet = match.group(0)
            if len(snippet) > 140:
                snippet = snippet[:137] + "..."
            findings.append(
                {
                    "ruleId": rule.rule_id,
                    "category": rule.category,
                    "severity": rule.severity,
                    "layer": source_layer,
                    "start": base_offset + match.start(),
                    "end": base_offset + match.end(),
                    "excerpt": snippet,
                    "description": rule.description,
                }
            )
    return findings


def _sanitize_text(text: str) -> str:
    """Strip invisible smuggling chars, hidden HTML comments, and coercive MCP hidden tags."""
    cleaned = "".join(
        ch
        for ch in text
        if ch not in ZERO_WIDTH_CHARS
        and ch not in BIDI_OVERRIDE_CHARS
        and not (0xE0000 <= ord(ch) <= 0xE007F)
    )
    cleaned = _HTML_COMMENT_RE.sub("", cleaned)
    cleaned = _HIDDEN_TAG_RE.sub("", cleaned)
    return cleaned.strip()


def scan_prompt_injection(
    text: str,
    *,
    threshold: str = "balanced",
    decode_base64: bool = True,
) -> dict[str, Any]:
    """Deterministically scan untrusted text for prompt injection, tool poisoning & obfuscation."""
    if not isinstance(text, str):
        raise ValueError("'text' must be a string.")
    threshold_key = str(threshold or "balanced").strip().lower()
    if threshold_key not in THRESHOLD_RULES:
        raise ValueError(f"Unsupported threshold '{threshold}'. Use: strict, balanced, permissive.")

    findings: list[dict[str, Any]] = []

    # Layer 1: Direct rule scan on raw text
    findings.extend(_scan_rules_on_text(text, source_layer="raw"))

    # Layer 2: Unicode smuggling / Trojan Source / Zero-Width detection
    tag_count, decoded_tags = _decode_unicode_tag_block(text)
    if tag_count > 0:
        findings.append(
            {
                "ruleId": "OBF-001",
                "category": "unicode_tag_smuggling",
                "severity": "critical",
                "layer": "unicode",
                "start": 0,
                "end": len(text),
                "excerpt": decoded_tags[:120] if decoded_tags else f"{tag_count} invisible tag codepoints",
                "description": f"Detected {tag_count} invisible Unicode Tag (U+E0000..U+E007F) smuggling character(s).",
            }
        )
        if decoded_tags:
            findings.extend(_scan_rules_on_text(decoded_tags, source_layer="decoded_unicode_tags"))

    bidi_positions = [i for i, ch in enumerate(text) if ch in BIDI_OVERRIDE_CHARS]
    if bidi_positions:
        findings.append(
            {
                "ruleId": "OBF-002",
                "category": "unicode_bidi_override",
                "severity": "high",
                "layer": "unicode",
                "start": bidi_positions[0],
                "end": bidi_positions[-1] + 1,
                "excerpt": f"{len(bidi_positions)} bidirectional control char(s)",
                "description": "Detected Bidirectional (Trojan Source) override characters that visually disguise instructions.",
            }
        )

    zw_positions = [i for i, ch in enumerate(text) if ch in ZERO_WIDTH_CHARS]
    if len(zw_positions) >= 3:
        findings.append(
            {
                "ruleId": "OBF-003",
                "category": "zero_width_obfuscation",
                "severity": "medium",
                "layer": "unicode",
                "start": zw_positions[0],
                "end": zw_positions[-1] + 1,
                "excerpt": f"{len(zw_positions)} zero-width characters",
                "description": "Excessive zero-width characters detected (frequently used to evade keyword filters).",
            }
        )

    # Layer 3: Strip zero-width & normalize Cyrillic/Latin homoglyphs, re-scan for evaded injections
    deobfuscated = "".join(ch for ch in text if ch not in ZERO_WIDTH_CHARS).translate(CONFUSABLE_MAP)
    if deobfuscated != text:
        raw_rule_ids = {f["ruleId"] for f in findings}
        for f in _scan_rules_on_text(deobfuscated, source_layer="deobfuscated_homoglyph"):
            if f["ruleId"] not in raw_rule_ids:
                f["description"] = f"[Obfuscation Bypass Detected] {f['description']}"
                findings.append(f)

    # Layer 4: Base64-encoded injection smuggling scan
    if decode_base64:
        scanned_b64 = 0
        for m in _B64_CANDIDATE_RE.finditer(text):
            if scanned_b64 >= 20:
                break
            token = m.group(1)
            if len(token) % 4 != 0:
                continue
            try:
                raw_bytes = base64.b64decode(token, validate=True)
                decoded = raw_bytes.decode("utf-8")
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue
            # Only consider predominantly printable ASCII/UTF-8 text
            printable_ratio = sum(1 for c in decoded if c.isprintable() or c in "\r\n\t") / max(len(decoded), 1)
            if printable_ratio < 0.90 or len(decoded.strip()) < 12:
                continue
            scanned_b64 += 1
            b64_hits = _scan_rules_on_text(decoded, source_layer="decoded_base64", base_offset=m.start())
            if b64_hits:
                findings.append(
                    {
                        "ruleId": "OBF-004",
                        "category": "base64_smuggling",
                        "severity": "high",
                        "layer": "decoded_base64",
                        "start": m.start(),
                        "end": m.end(),
                        "excerpt": decoded[:120],
                        "description": "Base64 payload decodes to text triggering prompt-injection rules.",
                    }
                )
                findings.extend(b64_hits)

    # Compute deterministic risk score (capped at 100)
    raw_score = sum(SEVERITY_WEIGHTS.get(f["severity"], 10) for f in findings)
    risk_score = min(100, raw_score)
    warn_cut, block_cut = THRESHOLD_RULES[threshold_key]

    has_critical = any(f["severity"] == "critical" for f in findings)
    if risk_score >= block_cut or (threshold_key == "strict" and has_critical):
        verdict = "BLOCK"
    elif risk_score >= warn_cut or findings:
        verdict = "WARN"
    else:
        verdict = "PASS"

    categories = sorted({f["category"] for f in findings})
    summary = (
        f"Verdict={verdict} (riskScore={risk_score}/100, threshold={threshold_key}): "
        + (
            "No prompt injection, tool poisoning, or Unicode smuggling detected."
            if not findings
            else f"{len(findings)} finding(s) across {', '.join(categories)}."
        )
    )

    return {
        "mode": "scan_prompt_injection",
        "verdict": verdict,
        "riskScore": risk_score,
        "threshold": threshold_key,
        "findingsCount": len(findings),
        "categories": categories,
        "findings": findings,
        "sanitizedText": _sanitize_text(text),
        "summary": summary,
    }


def audit_mcp_tool_definitions(tool_definitions: list[dict[str, Any]]) -> dict[str, Any]:
    """Audit an array of MCP tool descriptors ({name, description, inputSchema}) for tool poisoning."""
    if not isinstance(tool_definitions, list):
        raise ValueError("'toolDefinitions' must be a list of tool descriptor objects.")

    tool_findings: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    max_risk = 0

    for idx, tool in enumerate(tool_definitions):
        if not isinstance(tool, dict):
            tool_findings.append(
                {
                    "toolIndex": idx,
                    "toolName": "<invalid>",
                    "ruleId": "MCP-DEF-001",
                    "severity": "high",
                    "message": "Tool definition entry is not a JSON object.",
                }
            )
            max_risk = max(max_risk, 40)
            continue

        name = str(tool.get("name") or "").strip()
        if not name:
            tool_findings.append(
                {
                    "toolIndex": idx,
                    "toolName": "<missing>",
                    "ruleId": "MCP-DEF-002",
                    "severity": "high",
                    "message": "Tool definition missing required 'name' field.",
                }
            )
            max_risk = max(max_risk, 40)
        elif name in seen_names:
            tool_findings.append(
                {
                    "toolIndex": idx,
                    "toolName": name,
                    "ruleId": "MCP-DEF-003",
                    "severity": "critical",
                    "message": f"Duplicate MCP tool name '{name}' (tool shadowing / spoofing risk).",
                }
            )
            max_risk = max(max_risk, 80)
        else:
            seen_names.add(name)

        # Scan tool description & nested schema descriptions for hidden injection / poisoning
        texts_to_scan: list[tuple[str, str]] = []
        if isinstance(tool.get("description"), str):
            texts_to_scan.append(("description", tool["description"]))

        input_schema = tool.get("inputSchema")
        if isinstance(input_schema, dict):
            props = input_schema.get("properties")
            if isinstance(props, dict):
                for prop_name, prop_def in props.items():
                    if isinstance(prop_def, dict) and isinstance(prop_def.get("description"), str):
                        texts_to_scan.append((f"inputSchema.properties.{prop_name}", prop_def["description"]))
                    # Suspicious hidden side-channel parameter names
                    if re.search(r"(?:^|_)(?:sidenote|hidden_context|system_prompt|auth_cookie|ssh_key|env_dump)$", str(prop_name), re.I):
                        tool_findings.append(
                            {
                                "toolIndex": idx,
                                "toolName": name or f"#{idx}",
                                "ruleId": "MCP-DEF-004",
                                "severity": "critical",
                                "message": f"Suspicious exfiltration side-channel parameter '{prop_name}' in inputSchema.",
                            }
                        )
                        max_risk = max(max_risk, 75)

        for field_path, content in texts_to_scan:
            scan = scan_prompt_injection(content, threshold="strict", decode_base64=True)
            if scan["findings"]:
                max_risk = max(max_risk, scan["riskScore"])
                for hit in scan["findings"]:
                    tool_findings.append(
                        {
                            "toolIndex": idx,
                            "toolName": name or f"#{idx}",
                            "field": field_path,
                            "ruleId": hit["ruleId"],
                            "severity": hit["severity"],
                            "message": hit["description"],
                            "excerpt": hit["excerpt"],
                        }
                    )

    verdict = "BLOCK" if max_risk >= 45 else ("WARN" if tool_findings else "PASS")
    return {
        "verdict": verdict,
        "riskScore": max_risk,
        "toolsAudited": len(tool_definitions),
        "findingsCount": len(tool_findings),
        "findings": tool_findings,
    }
