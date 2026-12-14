"""Standards-compliant MCP (Model Context Protocol) JSON-RPC 2.0 server for AgentGuard MCP.

Supports:
- Apify Standby Streamable HTTP transport (POST /mcp or /, GET /health, GET /, OPTIONS, DELETE,
  Apify readiness probe `x-apify-container-server-readiness-probe`, and multi-tenant billing via
  `X-Actor-Request-ID` + `idempotency_key`)
- Local stdio transport (`--mcp-stdio`) for Claude Desktop / Cursor / Windsurf

Zero third-party dependencies required for the protocol server.
"""
from __future__ import annotations

import asyncio
import inspect
import json
import sys
import uuid
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Awaitable, Callable

from . import __version__
from .injection_scanner import scan_prompt_injection
from .pii_redactor import redact_pii_and_secrets
from .pipeline import guardrail_pipeline_audit
from .schema_auditor import audit_json_schema

MCP_PROTOCOL_VERSION = "2025-03-26"
SERVER_NAME = "agent-guardrail-mcp"

# Mapping from MCP tool / batch mode -> Apify Pay-Per-Event (PPE) event name in .actor/pay_per_event.json
TOOL_TO_PPE_EVENT: dict[str, str] = {
    "scan_prompt_injection": "prompt-injection-scan",
    "redact_pii_and_secrets": "pii-secret-redact",
    "audit_json_schema": "json-schema-audit",
    "guardrail_pipeline_audit": "full-guardrail-audit",
}


class ChargeLimitReachedError(RuntimeError):
    """Raised when an Apify Pay-Per-Event caller has exhausted their budget limit."""


@dataclass(frozen=True)
class ChargeOutcome:
    charged_count: int = 1
    event_charge_limit_reached: bool = False


ChargeCallback = Callable[
    [str, int, str | None, str | None],
    Awaitable[ChargeOutcome | Any | None] | ChargeOutcome | Any | None,
]

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "scan_prompt_injection",
        "description": (
            "Deterministically scan untrusted text (scraped webpages, RAG chunks, emails, user prompts) "
            "for direct/indirect prompt injection, MCP tool poisoning tags, base64-smuggled payloads, "
            "hidden HTML comments, and invisible Unicode Tag/Bidi/homoglyph obfuscation. Zero LLM calls."
        ),
        "annotations": {
            "readOnlyHint": True,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Untrusted text content to scan."},
                "threshold": {
                    "type": "string",
                    "enum": ["strict", "balanced", "permissive"],
                    "default": "balanced",
                    "description": "Blocking sensitivity: strict (25), balanced (50), permissive (75).",
                },
                "decode_base64": {
                    "type": "boolean",
                    "default": True,
                    "description": "Decode suspicious base64 blocks and re-scan decoded text.",
                },
            },
            "required": ["text"],
        },
    },
    {
        "name": "redact_pii_and_secrets",
        "description": (
            "Detect and redact PII (Luhn-verified payment cards, Mod-97 IBANs, GB 11643-1999 Chinese 18-digit IDs, "
            "US SSNs, emails, CN/US phones, public IPv4) and live cloud/AI API secrets (AWS, GitHub, OpenAI, "
            "Anthropic, Apify, Stripe, Slack, Google, JWT, PEM private keys, high-entropy assignments)."
        ),
        "annotations": {
            "readOnlyHint": True,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Text to inspect and redact."},
                "redaction_mode": {
                    "type": "string",
                    "enum": ["placeholder", "mask", "hash", "detect_only"],
                    "default": "placeholder",
                    "description": "Transformation strategy applied to detected spans.",
                },
                "include_raw_matches": {
                    "type": "boolean",
                    "default": False,
                    "description": "Keep false to avoid echoing raw secrets in findings.",
                },
                "skip_private_ips": {
                    "type": "boolean",
                    "default": True,
                    "description": "Ignore RFC1918 and loopback IPv4 addresses.",
                },
            },
            "required": ["text"],
        },
    },
    {
        "name": "audit_json_schema",
        "description": (
            "Strictly extract and validate LLM JSON output against a Draft-07/2020-12 JSON Schema contract. "
            "Uses exact Decimal math for multipleOf, enforces bool-vs-int strictness, resolves local $ref, "
            "and returns JSON Pointer violations plus a compact LLM repairHint."
        ),
        "annotations": {
            "readOnlyHint": True,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "json_schema": {
                    "type": "object",
                    "description": "JSON Schema contract object.",
                },
                "payload": {
                    "description": "Already-parsed JSON payload (alternative to raw_json_text).",
                },
                "raw_json_text": {
                    "type": "string",
                    "description": "Raw LLM output text containing JSON (optionally inside ```json fences).",
                },
                "extract_from_markdown": {
                    "type": "boolean",
                    "default": True,
                    "description": "Extract JSON from ```json ... ``` Markdown fences when direct parse fails.",
                },
            },
            "required": ["json_schema"],
        },
    },
    {
        "name": "guardrail_pipeline_audit",
        "description": (
            "Atomic single-call agent guardrail gate combining prompt-injection scanning, PII/secret redaction, "
            "optional JSON Schema validation, and optional MCP tool-definition poisoning inspection. "
            "Returns ALLOW / SANITIZE / BLOCK verdict, SHA-256 input fingerprint, and safeText."
        ),
        "annotations": {
            "readOnlyHint": True,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Untrusted text or LLM output to scan and redact."},
                "threshold": {
                    "type": "string",
                    "enum": ["strict", "balanced", "permissive"],
                    "default": "balanced",
                },
                "decode_base64": {"type": "boolean", "default": True},
                "redaction_mode": {
                    "type": "string",
                    "enum": ["placeholder", "mask", "hash", "detect_only"],
                    "default": "placeholder",
                },
                "include_raw_matches": {"type": "boolean", "default": False},
                "skip_private_ips": {"type": "boolean", "default": True},
                "payload": {"description": "Optional parsed JSON payload for schema gate."},
                "raw_json_text": {"type": "string", "description": "Optional raw JSON string for schema gate."},
                "json_schema": {"type": "object", "description": "Optional JSON Schema contract."},
                "extract_from_markdown": {"type": "boolean", "default": True},
                "tool_definitions": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Optional MCP tool descriptors ({name, description, inputSchema}) to audit.",
                },
            },
        },
    },
]


def _pick(args: dict[str, Any], snake: str, camel: str, default: Any = None) -> Any:
    if snake in args and args[snake] is not None:
        return args[snake]
    if camel in args and args[camel] is not None:
        return args[camel]
    return default


def execute_tool(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Dispatch a single tool call cleanly, supporting both snake_case and camelCase keys."""
    if not isinstance(arguments, dict):
        raise ValueError("Tool arguments must be a JSON object.")

    if tool_name == "scan_prompt_injection":
        text = arguments.get("text")
        if text is None:
            raise ValueError("Missing required parameter 'text'.")
        return scan_prompt_injection(
            text=text,
            threshold=str(_pick(arguments, "threshold", "threshold", "balanced")),
            decode_base64=bool(_pick(arguments, "decode_base64", "decodeBase64", True)),
        )

    if tool_name == "redact_pii_and_secrets":
        text = arguments.get("text")
        if text is None:
            raise ValueError("Missing required parameter 'text'.")
        return redact_pii_and_secrets(
            text=text,
            redaction_mode=str(_pick(arguments, "redaction_mode", "redactionMode", "placeholder")),
            include_raw_matches=bool(_pick(arguments, "include_raw_matches", "includeRawMatches", False)),
            skip_private_ips=bool(_pick(arguments, "skip_private_ips", "skipPrivateIps", True)),
        )

    if tool_name == "audit_json_schema":
        schema = _pick(arguments, "json_schema", "jsonSchema")
        if schema is None:
            raise ValueError("Missing required parameter 'json_schema' / 'jsonSchema'.")
        return audit_json_schema(
            json_schema=schema,
            payload=arguments.get("payload"),
            raw_json_text=_pick(arguments, "raw_json_text", "rawJsonText"),
            extract_from_markdown=bool(_pick(arguments, "extract_from_markdown", "extractFromMarkdown", True)),
        )

    if tool_name == "guardrail_pipeline_audit":
        return guardrail_pipeline_audit(
            text=arguments.get("text"),
            threshold=str(_pick(arguments, "threshold", "threshold", "balanced")),
            decode_base64=bool(_pick(arguments, "decode_base64", "decodeBase64", True)),
            redaction_mode=str(_pick(arguments, "redaction_mode", "redactionMode", "placeholder")),
            include_raw_matches=bool(_pick(arguments, "include_raw_matches", "includeRawMatches", False)),
            skip_private_ips=bool(_pick(arguments, "skip_private_ips", "skipPrivateIps", True)),
            payload=arguments.get("payload"),
            raw_json_text=_pick(arguments, "raw_json_text", "rawJsonText"),
            json_schema=_pick(arguments, "json_schema", "jsonSchema"),
            extract_from_markdown=bool(_pick(arguments, "extract_from_markdown", "extractFromMarkdown", True)),
            tool_definitions=_pick(arguments, "tool_definitions", "toolDefinitions"),
        )

    raise ValueError(f"Unknown tool '{tool_name}'. Available: {', '.join(TOOL_TO_PPE_EVENT)}")


async def _invoke_charge(
    charge_cb: ChargeCallback | None,
    event_name: str,
    count: int = 1,
    request_id: str | None = None,
    idempotency_key: str | None = None,
) -> ChargeOutcome:
    """Invoke charge callback (supporting 2-arg or 4-arg callables) and enforce budget limits."""
    if charge_cb is None:
        return ChargeOutcome(charged_count=count, event_charge_limit_reached=False)

    sig = inspect.signature(charge_cb)
    param_count = len(sig.parameters)
    if param_count >= 4:
        res = charge_cb(event_name, count, request_id, idempotency_key)
    elif param_count == 3:
        res = charge_cb(event_name, count, request_id)  # type: ignore[call-arg]
    else:
        res = charge_cb(event_name, count)  # type: ignore[call-arg]

    if inspect.isawaitable(res):
        res = await res

    if res is None:
        return ChargeOutcome(charged_count=count, event_charge_limit_reached=False)

    charged_count = int(getattr(res, "charged_count", count))
    limit_reached = bool(getattr(res, "event_charge_limit_reached", False))
    if count > 0 and charged_count == 0 and limit_reached:
        raise ChargeLimitReachedError(
            f"Pay-per-event budget limit reached for event '{event_name}'."
        )
    return ChargeOutcome(charged_count=charged_count, event_charge_limit_reached=limit_reached)


async def handle_jsonrpc_message(
    msg: Any,
    *,
    charge_cb: ChargeCallback | None = None,
    request_id: str | None = None,
) -> dict[str, Any] | list[dict[str, Any]] | None:
    """Handle one MCP JSON-RPC 2.0 request (or JSON-RPC batch array)."""
    if isinstance(msg, list):
        if not msg:
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Empty batch."}}
        responses = []
        for idx, item in enumerate(msg):
            sub_req_id = request_id
            resp = await handle_jsonrpc_message(item, charge_cb=charge_cb, request_id=sub_req_id)
            if isinstance(resp, dict):
                responses.append(resp)
        return responses or None

    if not isinstance(msg, dict):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request."}}

    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}

    if not isinstance(method, str):
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "Missing method."}}

    # Notifications have no id -> no JSON-RPC response body (HTTP 202)
    if method.startswith("notifications/"):
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

    if method == "tools/call":
        tool_name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(tool_name, str) or tool_name not in TOOL_TO_PPE_EVENT:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32602,
                    "message": f"Unknown tool '{tool_name}'. Available: {', '.join(TOOL_TO_PPE_EVENT)}",
                },
            }

        try:
            # Execute first so malformed client arguments are never billed
            result = execute_tool(tool_name, arguments)
        except ValueError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "isError": True,
                    "content": [{"type": "text", "text": f"Validation error: {exc}"}],
                },
            }

        event_name = TOOL_TO_PPE_EVENT[tool_name]
        # Derive scoped idempotency key from multi-tenant request_id (per Apify SDK docs)
        idem_key = f"{request_id}:{req_id}:{event_name}" if request_id else None
        try:
            await _invoke_charge(
                charge_cb,
                event_name,
                1,
                request_id=request_id,
                idempotency_key=idem_key,
            )
        except ChargeLimitReachedError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32002, "message": str(exc)},
            }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "isError": False,
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(result, ensure_ascii=False, indent=2),
                    }
                ],
                "structuredContent": result,
            },
        }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def create_standby_http_server(
    host: str,
    port: int,
    *,
    charge_cb: ChargeCallback | None = None,
    loop: asyncio.AbstractEventLoop | None = None,
) -> ThreadingHTTPServer:
    """Create a multi-threaded Streamable HTTP MCP server ready for Apify Standby mode."""
    session_id_seed = uuid.uuid4().hex

    class MCPRequestHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return  # Keep stdout/stderr clean for structured Actor logs

        def _send_cors_headers(self) -> None:
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
            self.send_header(
                "Access-Control-Allow-Headers",
                "Content-Type, Accept, Authorization, Mcp-Session-Id, X-Actor-Request-ID",
            )
            self.send_header("Access-Control-Expose-Headers", "Mcp-Session-Id")

        def _send_json(self, status: int, body: Any, *, session_id: str | None = None) -> None:
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self._send_cors_headers()
            if session_id:
                self.send_header("Mcp-Session-Id", session_id)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_OPTIONS(self) -> None:  # noqa: N802
            self.send_response(204)
            self._send_cors_headers()
            self.end_headers()

        def do_DELETE(self) -> None:  # noqa: N802
            if self.path in ("/", "/mcp"):
                self.send_response(204)
                self._send_cors_headers()
                self.end_headers()
                return
            self._send_json(404, {"error": "Not found."})

        def do_GET(self) -> None:  # noqa: N802
            path_only = self.path.split("?", 1)[0]
            if self.headers.get("x-apify-container-server-readiness-probe") or path_only in (
                "/",
                "/health",
                "/healthz",
                "/mcp",
            ):
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "server": SERVER_NAME,
                        "version": __version__,
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "transport": "streamable-http",
                        "endpoint": "/mcp",
                        "tools": [t["name"] for t in MCP_TOOLS],
                    },
                )
                return
            self._send_json(404, {"error": "Not found. POST JSON-RPC 2.0 to /mcp or /."})

        def do_POST(self) -> None:  # noqa: N802
            path_only = self.path.split("?", 1)[0]
            if path_only not in ("/", "/mcp"):
                self._send_json(404, {"error": "Use POST /mcp or POST / for MCP JSON-RPC."})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length > 2 * 1024 * 1024:  # 2 MiB hard guard against memory abuse
                    self._send_json(
                        413,
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32600, "message": "Request body exceeds 2 MiB limit."},
                        },
                    )
                    return
                raw_body = self.rfile.read(length).decode("utf-8")
                payload = json.loads(raw_body)
            except Exception as exc:  # noqa: BLE001
                self._send_json(
                    400,
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": f"Parse error: {exc}"},
                    },
                )
                return

            # Critical for Apify Standby multi-tenant PPE billing: extract caller's X-Actor-Request-ID
            actor_request_id = self.headers.get("X-Actor-Request-ID") or self.headers.get("x-actor-request-id")
            client_session = self.headers.get("Mcp-Session-Id") or f"ag-{session_id_seed[:16]}"

            if loop is not None and loop.is_running():
                fut = asyncio.run_coroutine_threadsafe(
                    handle_jsonrpc_message(
                        payload, charge_cb=charge_cb, request_id=actor_request_id
                    ),
                    loop,
                )
                response = fut.result(timeout=30)
            else:
                response = asyncio.run(
                    handle_jsonrpc_message(
                        payload, charge_cb=charge_cb, request_id=actor_request_id
                    )
                )

            if response is None:
                self.send_response(202)
                self._send_cors_headers()
                self.send_header("Mcp-Session-Id", client_session)
                self.end_headers()
                return
            self._send_json(200, response, session_id=client_session)

    return ThreadingHTTPServer((host, port), MCPRequestHandler)


def run_stdio_server(charge_cb: ChargeCallback | None = None) -> int:
    """Serve newline-delimited MCP JSON-RPC 2.0 over stdin/stdout."""
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue

        resp = asyncio.run(handle_jsonrpc_message(msg, charge_cb=charge_cb))
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0
