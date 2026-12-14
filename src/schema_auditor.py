"""Strict deterministic JSON extraction and JSON Schema (Draft-07 / 2020-12 core) auditor.

Highlights:
- Exact Decimal arithmetic for `multipleOf` (no IEEE-754 0.3 % 0.1 float drift)
- Strict bool vs integer distinction (`isinstance(True, int)` trap eliminated)
- Local `$ref` resolution (`#/$defs/...`, `#/definitions/...`) with cycle guard
- Core Draft-07 / 2020-12 keywords + common `format` validators + actionable LLM repair hints
"""
from __future__ import annotations

import json
import re
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from typing import Any

_FENCED_JSON_RE = re.compile(r"```(?:json|JSON)?\s*\n([\s\S]*?)```")
_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_URI_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://[^\s]+$")
_IPV4_RE = re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$")


def _json_type_name(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "boolean"
    if isinstance(val, int):
        return "integer"
    if isinstance(val, float):
        return "number"
    if isinstance(val, str):
        return "string"
    if isinstance(val, list):
        return "array"
    if isinstance(val, dict):
        return "object"
    return type(val).__name__


def _matches_json_type(val: Any, expected: str) -> bool:
    if expected == "null":
        return val is None
    if expected == "boolean":
        return isinstance(val, bool)
    if expected == "integer":
        return isinstance(val, int) and not isinstance(val, bool)
    if expected == "number":
        return isinstance(val, (int, float)) and not isinstance(val, bool)
    if expected == "string":
        return isinstance(val, str)
    if expected == "array":
        return isinstance(val, list)
    if expected == "object":
        return isinstance(val, dict)
    return False


def _json_equal(a: Any, b: Any) -> bool:
    """Strict JSON equality where True != 1 and False != 0."""
    if isinstance(a, bool) != isinstance(b, bool):
        return False
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return Decimal(str(a)) == Decimal(str(b))
    if type(a) is not type(b):
        return False
    if isinstance(a, list):
        return len(a) == len(b) and all(_json_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_json_equal(a[k], b[k]) for k in a)
    return a == b


def _check_format(value: str, fmt: str) -> bool:
    if fmt == "email":
        return bool(_EMAIL_RE.match(value))
    if fmt == "uuid":
        return bool(_UUID_RE.match(value))
    if fmt == "uri":
        return bool(_URI_RE.match(value))
    if fmt == "ipv4":
        return bool(_IPV4_RE.match(value))
    if fmt == "date":
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            return False
        try:
            date.fromisoformat(value)
            return True
        except ValueError:
            return False
    if fmt == "date-time":
        candidate = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
        if "T" not in candidate and "t" not in candidate:
            return False
        try:
            datetime.fromisoformat(candidate)
            return True
        except ValueError:
            return False
    return True  # unknown formats pass per JSON Schema annotation semantics


def _resolve_local_ref(ref: str, root_schema: dict[str, Any]) -> dict[str, Any]:
    if not ref.startswith("#/"):
        raise ValueError(f"Only local JSON Pointer $ref ('#/...') is supported, got '{ref}'.")
    parts = [p.replace("~1", "/").replace("~0", "~") for p in ref[2:].split("/")]
    node: Any = root_schema
    for part in parts:
        if not isinstance(node, dict) or part not in node:
            raise ValueError(f"Unresolvable local $ref '{ref}' at segment '{part}'.")
        node = node[part]
    if not isinstance(node, dict):
        raise ValueError(f"Target of $ref '{ref}' must be a schema object.")
    return node


def _escape_ptr(segment: str) -> str:
    return segment.replace("~", "~0").replace("/", "~1")


def _validate_node(
    instance: Any,
    schema: Any,
    root_schema: dict[str, Any],
    path: str,
    violations: list[dict[str, Any]],
    ref_stack: frozenset[str],
) -> None:
    if isinstance(schema, bool):
        if not schema:
            violations.append(
                {
                    "jsonPath": path or "/",
                    "keyword": "falseSchema",
                    "message": "Schema unconditionally rejects any value at this path.",
                }
            )
        return

    if not isinstance(schema, dict):
        return

    # Local $ref resolution with cycle protection
    if "$ref" in schema:
        ref = str(schema["$ref"])
        if ref in ref_stack:
            violations.append(
                {
                    "jsonPath": path or "/",
                    "keyword": "$ref",
                    "message": f"Cyclic $ref detected for '{ref}'.",
                }
            )
            return
        try:
            target = _resolve_local_ref(ref, root_schema)
        except ValueError as exc:
            violations.append({"jsonPath": path or "/", "keyword": "$ref", "message": str(exc)})
            return
        _validate_node(instance, target, root_schema, path, violations, ref_stack | {ref})
        # Also evaluate sibling keywords per Draft 2020-12
        sibling_schema = {k: v for k, v in schema.items() if k != "$ref"}
        if sibling_schema:
            _validate_node(instance, sibling_schema, root_schema, path, violations, ref_stack)
        return

    loc = path or "/"

    # type
    if "type" in schema:
        expected_types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_matches_json_type(instance, str(t)) for t in expected_types):
            violations.append(
                {
                    "jsonPath": loc,
                    "keyword": "type",
                    "expected": expected_types if len(expected_types) > 1 else expected_types[0],
                    "actualType": _json_type_name(instance),
                    "message": f"Expected type {expected_types}, got '{_json_type_name(instance)}'.",
                }
            )

    # const
    if "const" in schema and not _json_equal(instance, schema["const"]):
        violations.append(
            {
                "jsonPath": loc,
                "keyword": "const",
                "expected": schema["const"],
                "message": f"Value must equal constant {schema['const']!r}.",
            }
        )

    # enum
    if "enum" in schema and isinstance(schema["enum"], list):
        if not any(_json_equal(instance, opt) for opt in schema["enum"]):
            violations.append(
                {
                    "jsonPath": loc,
                    "keyword": "enum",
                    "expected": schema["enum"],
                    "message": f"Value {instance!r} is not in allowed enum {schema['enum']!r}.",
                }
            )

    # Numeric constraints
    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        try:
            dec_val = Decimal(str(instance))
        except InvalidOperation:
            dec_val = None

        if dec_val is not None:
            if "minimum" in schema and dec_val < Decimal(str(schema["minimum"])):
                violations.append(
                    {
                        "jsonPath": loc,
                        "keyword": "minimum",
                        "expected": schema["minimum"],
                        "message": f"Value {instance} is less than minimum {schema['minimum']}.",
                    }
                )
            if "maximum" in schema and dec_val > Decimal(str(schema["maximum"])):
                violations.append(
                    {
                        "jsonPath": loc,
                        "keyword": "maximum",
                        "expected": schema["maximum"],
                        "message": f"Value {instance} exceeds maximum {schema['maximum']}.",
                    }
                )
            if "exclusiveMinimum" in schema:
                ex_min = schema["exclusiveMinimum"]
                if isinstance(ex_min, (int, float)) and not isinstance(ex_min, bool):
                    if dec_val <= Decimal(str(ex_min)):
                        violations.append(
                            {
                                "jsonPath": loc,
                                "keyword": "exclusiveMinimum",
                                "expected": ex_min,
                                "message": f"Value {instance} must be strictly greater than {ex_min}.",
                            }
                        )
            if "exclusiveMaximum" in schema:
                ex_max = schema["exclusiveMaximum"]
                if isinstance(ex_max, (int, float)) and not isinstance(ex_max, bool):
                    if dec_val >= Decimal(str(ex_max)):
                        violations.append(
                            {
                                "jsonPath": loc,
                                "keyword": "exclusiveMaximum",
                                "expected": ex_max,
                                "message": f"Value {instance} must be strictly less than {ex_max}.",
                            }
                        )
            if "multipleOf" in schema:
                step = Decimal(str(schema["multipleOf"]))
                if step > 0 and (dec_val % step) != 0:
                    violations.append(
                        {
                            "jsonPath": loc,
                            "keyword": "multipleOf",
                            "expected": schema["multipleOf"],
                            "message": f"Value {instance} is not an exact multiple of {schema['multipleOf']}.",
                        }
                    )

    # String constraints
    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < int(schema["minLength"]):
            violations.append(
                {
                    "jsonPath": loc,
                    "keyword": "minLength",
                    "expected": schema["minLength"],
                    "message": f"String length {len(instance)} is less than minLength {schema['minLength']}.",
                }
            )
        if "maxLength" in schema and len(instance) > int(schema["maxLength"]):
            violations.append(
                {
                    "jsonPath": loc,
                    "keyword": "maxLength",
                    "expected": schema["maxLength"],
                    "message": f"String length {len(instance)} exceeds maxLength {schema['maxLength']}.",
                }
            )
        if "pattern" in schema:
            pat = str(schema["pattern"])
            if re.search(pat, instance) is None:
                violations.append(
                    {
                        "jsonPath": loc,
                        "keyword": "pattern",
                        "expected": pat,
                        "message": f"String does not match required pattern /{pat}/.",
                    }
                )
        if "format" in schema:
            fmt = str(schema["format"])
            if not _check_format(instance, fmt):
                violations.append(
                    {
                        "jsonPath": loc,
                        "keyword": "format",
                        "expected": fmt,
                        "message": f"String does not satisfy format '{fmt}'.",
                    }
                )

    # Array constraints
    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < int(schema["minItems"]):
            violations.append(
                {
                    "jsonPath": loc,
                    "keyword": "minItems",
                    "expected": schema["minItems"],
                    "message": f"Array length {len(instance)} is less than minItems {schema['minItems']}.",
                }
            )
        if "maxItems" in schema and len(instance) > int(schema["maxItems"]):
            violations.append(
                {
                    "jsonPath": loc,
                    "keyword": "maxItems",
                    "expected": schema["maxItems"],
                    "message": f"Array length {len(instance)} exceeds maxItems {schema['maxItems']}.",
                }
            )
        if schema.get("uniqueItems") is True:
            for i in range(len(instance)):
                for j in range(i + 1, len(instance)):
                    if _json_equal(instance[i], instance[j]):
                        violations.append(
                            {
                                "jsonPath": f"{path}/{j}",
                                "keyword": "uniqueItems",
                                "message": f"Duplicate array item at index {j} (equals index {i}).",
                            }
                        )
                        break

        prefix_items = schema.get("prefixItems")
        prefix_len = 0
        if isinstance(prefix_items, list):
            prefix_len = len(prefix_items)
            for idx, sub_schema in enumerate(prefix_items):
                if idx < len(instance):
                    _validate_node(instance[idx], sub_schema, root_schema, f"{path}/{idx}", violations, ref_stack)

        if "items" in schema:
            items_schema = schema["items"]
            if isinstance(items_schema, list):  # Draft-07 tuple validation
                for idx, sub_schema in enumerate(items_schema):
                    if idx < len(instance):
                        _validate_node(instance[idx], sub_schema, root_schema, f"{path}/{idx}", violations, ref_stack)
            else:
                for idx in range(prefix_len, len(instance)):
                    _validate_node(instance[idx], items_schema, root_schema, f"{path}/{idx}", violations, ref_stack)

        if "contains" in schema:
            matched_any = False
            for idx, item in enumerate(instance):
                sub_v: list[dict[str, Any]] = []
                _validate_node(item, schema["contains"], root_schema, f"{path}/{idx}", sub_v, ref_stack)
                if not sub_v:
                    matched_any = True
                    break
            if not matched_any:
                violations.append(
                    {
                        "jsonPath": loc,
                        "keyword": "contains",
                        "message": "Array does not contain any item matching 'contains' schema.",
                    }
                )

    # Object constraints
    if isinstance(instance, dict):
        if "minProperties" in schema and len(instance) < int(schema["minProperties"]):
            violations.append(
                {
                    "jsonPath": loc,
                    "keyword": "minProperties",
                    "expected": schema["minProperties"],
                    "message": f"Object has {len(instance)} properties, fewer than minProperties {schema['minProperties']}.",
                }
            )
        if "maxProperties" in schema and len(instance) > int(schema["maxProperties"]):
            violations.append(
                {
                    "jsonPath": loc,
                    "keyword": "maxProperties",
                    "expected": schema["maxProperties"],
                    "message": f"Object has {len(instance)} properties, more than maxProperties {schema['maxProperties']}.",
                }
            )
        if "required" in schema and isinstance(schema["required"], list):
            for req_key in schema["required"]:
                if req_key not in instance:
                    violations.append(
                        {
                            "jsonPath": f"{path}/{_escape_ptr(str(req_key))}",
                            "keyword": "required",
                            "expected": req_key,
                            "message": f"Missing required property '{req_key}'.",
                        }
                    )
        if "dependentRequired" in schema and isinstance(schema["dependentRequired"], dict):
            for key, deps in schema["dependentRequired"].items():
                if key in instance and isinstance(deps, list):
                    for dep in deps:
                        if dep not in instance:
                            violations.append(
                                {
                                    "jsonPath": f"{path}/{_escape_ptr(str(dep))}",
                                    "keyword": "dependentRequired",
                                    "message": f"Property '{dep}' is required whenever '{key}' is present.",
                                }
                            )

        properties = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
        pattern_props = schema.get("patternProperties") if isinstance(schema.get("patternProperties"), dict) else {}
        additional_props = schema.get("additionalProperties", True)

        for key, val in instance.items():
            child_path = f"{path}/{_escape_ptr(str(key))}"
            matched = False
            if key in properties:
                matched = True
                _validate_node(val, properties[key], root_schema, child_path, violations, ref_stack)
            for pat, sub_schema in pattern_props.items():
                if re.search(pat, str(key)):
                    matched = True
                    _validate_node(val, sub_schema, root_schema, child_path, violations, ref_stack)
            if not matched:
                if additional_props is False:
                    violations.append(
                        {
                            "jsonPath": child_path,
                            "keyword": "additionalProperties",
                            "message": f"Unexpected property '{key}' is not allowed (additionalProperties=false).",
                        }
                    )
                elif isinstance(additional_props, dict):
                    _validate_node(val, additional_props, root_schema, child_path, violations, ref_stack)

    # Combinators: allOf, anyOf, oneOf, not, if/then/else
    if "allOf" in schema and isinstance(schema["allOf"], list):
        for sub in schema["allOf"]:
            _validate_node(instance, sub, root_schema, path, violations, ref_stack)

    if "anyOf" in schema and isinstance(schema["anyOf"], list):
        passed = False
        for sub in schema["anyOf"]:
            sub_v: list[dict[str, Any]] = []
            _validate_node(instance, sub, root_schema, path, sub_v, ref_stack)
            if not sub_v:
                passed = True
                break
        if not passed:
            violations.append(
                {
                    "jsonPath": loc,
                    "keyword": "anyOf",
                    "message": "Value failed to match any schema in 'anyOf'.",
                }
            )

    if "oneOf" in schema and isinstance(schema["oneOf"], list):
        match_count = 0
        for sub in schema["oneOf"]:
            sub_v = []
            _validate_node(instance, sub, root_schema, path, sub_v, ref_stack)
            if not sub_v:
                match_count += 1
        if match_count != 1:
            violations.append(
                {
                    "jsonPath": loc,
                    "keyword": "oneOf",
                    "message": f"Value must match exactly 1 schema in 'oneOf', matched {match_count}.",
                }
            )

    if "not" in schema:
        sub_v = []
        _validate_node(instance, schema["not"], root_schema, path, sub_v, ref_stack)
        if not sub_v:
            violations.append(
                {
                    "jsonPath": loc,
                    "keyword": "not",
                    "message": "Value unexpectedly matched the forbidden 'not' schema.",
                }
            )

    if "if" in schema:
        if_v: list[dict[str, Any]] = []
        _validate_node(instance, schema["if"], root_schema, path, if_v, ref_stack)
        if not if_v and "then" in schema:
            _validate_node(instance, schema["then"], root_schema, path, violations, ref_stack)
        elif if_v and "else" in schema:
            _validate_node(instance, schema["else"], root_schema, path, violations, ref_stack)


def _extract_json_from_text(raw_text: str, *, extract_from_markdown: bool) -> tuple[Any, str]:
    stripped = raw_text.strip()
    if not stripped:
        raise ValueError("rawJsonText is empty.")
    # Direct parse first
    try:
        return json.loads(stripped), "direct"
    except json.JSONDecodeError as direct_err:
        if not extract_from_markdown:
            raise ValueError(f"Invalid JSON: {direct_err.msg} (line {direct_err.lineno}, col {direct_err.colno})") from direct_err

    # Fallback: extract from ```json ... ``` fence
    m = _FENCED_JSON_RE.search(raw_text)
    if m:
        block = m.group(1).strip()
        try:
            return json.loads(block), "markdown_fence"
        except json.JSONDecodeError as fence_err:
            raise ValueError(
                f"Found Markdown code fence, but JSON is malformed: {fence_err.msg} "
                f"(line {fence_err.lineno}, col {fence_err.colno})"
            ) from fence_err

    raise ValueError("Could not parse valid JSON directly or from a ```json ... ``` Markdown code fence.")


def audit_json_schema(
    json_schema: dict[str, Any],
    *,
    payload: Any = None,
    raw_json_text: str | None = None,
    extract_from_markdown: bool = True,
) -> dict[str, Any]:
    """Extract and validate a structured JSON payload against a JSON Schema contract."""
    if not isinstance(json_schema, dict):
        raise ValueError("'jsonSchema' must be a JSON Schema object.")
    if payload is None and raw_json_text is None:
        raise ValueError("Provide either 'payload' or 'rawJsonText'.")

    extraction_source = "payload"
    parsed_payload = payload

    if raw_json_text is not None:
        if not isinstance(raw_json_text, str):
            raise ValueError("'rawJsonText' must be a string.")
        try:
            parsed_payload, extraction_source = _extract_json_from_text(
                raw_json_text, extract_from_markdown=extract_from_markdown
            )
        except ValueError as exc:
            return {
                "mode": "audit_json_schema",
                "verdict": "FAIL",
                "riskScore": 80,
                "extractionSource": "parse_error",
                "findingsCount": 1,
                "violations": [
                    {
                        "jsonPath": "/",
                        "keyword": "jsonParse",
                        "message": str(exc),
                    }
                ],
                "repairHint": f"Return strictly valid RFC 8259 JSON without trailing commas or syntax errors. Parser error: {exc}",
                "summary": f"Verdict=FAIL: JSON parse error ({exc}).",
            }

    violations: list[dict[str, Any]] = []
    _validate_node(parsed_payload, json_schema, json_schema, "", violations, frozenset())

    verdict = "PASS" if not violations else "FAIL"
    risk_score = 0 if not violations else min(100, 20 + 15 * len(violations))

    if violations:
        hint_lines = [f"- {v['jsonPath']} ({v['keyword']}): {v['message']}" for v in violations[:8]]
        if len(violations) > 8:
            hint_lines.append(f"- ... and {len(violations) - 8} more violation(s).")
        repair_hint = "Fix these JSON Schema violations and emit valid JSON:\n" + "\n".join(hint_lines)
    else:
        repair_hint = ""

    summary = (
        f"Verdict={verdict} (source={extraction_source}): "
        + (
            "Payload strictly conforms to JSON Schema contract."
            if verdict == "PASS"
            else f"{len(violations)} schema violation(s) detected."
        )
    )

    return {
        "mode": "audit_json_schema",
        "verdict": verdict,
        "riskScore": risk_score,
        "extractionSource": extraction_source,
        "findingsCount": len(violations),
        "violations": violations,
        "extractedPayload": parsed_payload,
        "repairHint": repair_hint,
        "summary": summary,
    }
