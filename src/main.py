"""Dual-mode Apify Actor + Standby MCP Server entrypoint for AgentGuard MCP.

Supports:
1. Apify Standby Mode (`APIFY_META_ORIGIN=STANDBY`): Starts Streamable HTTP MCP JSON-RPC server
   on `APIFY_CONTAINER_PORT` and routes Pay-Per-Event charges to the caller via `X-Actor-Request-ID`.
2. Standard Apify Actor Run: Reads `Actor.get_input()`, executes deterministic guardrail audit,
   charges PPE events, and stores result in Apify Dataset & Key-Value Store (`OUTPUT`).
3. Local CLI Mode (`--local`, `--mcp-http`, `--mcp-stdio`): Runs 100% offline with zero credentials.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import threading
from pathlib import Path
from typing import Any

from .mcp_server import (
    TOOL_TO_PPE_EVENT,
    ChargeCallback,
    ChargeOutcome,
    _invoke_charge,
    create_standby_http_server,
    execute_tool,
    run_stdio_server,
)


async def run_actor_payload(
    actor_input: dict[str, Any],
    *,
    charge_cb: ChargeCallback | None = None,
) -> dict[str, Any]:
    """Execute one batch Actor payload and invoke the matching PPE billing hooks."""
    if not isinstance(actor_input, dict):
        raise ValueError("Actor input must be a JSON object.")

    mode = str(actor_input.get("mode") or "guardrail_pipeline_audit").strip()
    if mode not in TOOL_TO_PPE_EVENT:
        raise ValueError(
            f"Unsupported mode '{mode}'. Choose one of: {', '.join(TOOL_TO_PPE_EVENT)}"
        )

    await _invoke_charge(charge_cb, "actor-start", 1)
    result = execute_tool(mode, actor_input)
    await _invoke_charge(charge_cb, TOOL_TO_PPE_EVENT[mode], 1)
    return result


async def apify_main() -> None:
    """Production Apify Cloud entrypoint (uses `apify>=3.0.0` SDK inside Docker)."""
    from apify import Actor  # type: ignore[import-not-found]

    async with Actor:
        async def _sdk_charge(
            event_name: str,
            count: int = 1,
            request_id: str | None = None,
            idempotency_key: str | None = None,
        ) -> ChargeOutcome:
            try:
                res = await Actor.charge(
                    event_name=event_name,
                    count=count,
                    idempotency_key=idempotency_key,
                    request_id=request_id,
                )
                return ChargeOutcome(
                    charged_count=res.charged_count,
                    event_charge_limit_reached=res.event_charge_limit_reached,
                )
            except Exception as exc:  # noqa: BLE001
                Actor.log.warning(f"Actor.charge({event_name}) skipped/failed: {exc}")
                return ChargeOutcome(charged_count=count, event_charge_limit_reached=False)

        meta_origin = os.environ.get("APIFY_META_ORIGIN", "").upper()
        if meta_origin == "STANDBY":
            port = int(
                os.environ.get(
                    "APIFY_CONTAINER_PORT",
                    os.environ.get("ACTOR_STANDBY_PORT", "4321"),
                )
            )
            loop = asyncio.get_running_loop()
            httpd = create_standby_http_server(
                "0.0.0.0", port, charge_cb=_sdk_charge, loop=loop
            )
            Actor.log.info(
                f"AgentGuard MCP Standby server listening on http://0.0.0.0:{port}/mcp"
            )
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                while thread.is_alive():
                    await asyncio.sleep(1.0)
            finally:
                httpd.shutdown()
            return

        actor_input = await Actor.get_input() or {}
        result = await run_actor_payload(actor_input, charge_cb=_sdk_charge)
        await Actor.push_data(result)
        await Actor.set_value("OUTPUT", result)
        Actor.log.info(
            f"Completed {result['mode']} -> verdict={result['verdict']}: {result['summary']}"
        )


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="AgentGuard MCP — Deterministic Prompt Injection, PII & Schema Guardrail"
    )
    p.add_argument(
        "--local",
        action="store_true",
        help="Run locally in batch CLI mode (zero Apify cloud credentials needed).",
    )
    p.add_argument("--input", type=str, default=None, help="Inline JSON input payload for --local mode.")
    p.add_argument("--input-file", type=Path, default=None, help="Path to JSON input file for --local mode.")
    p.add_argument("--mcp-http", action="store_true", help="Run local MCP Standby HTTP server.")
    p.add_argument("--mcp-stdio", action="store_true", help="Run local MCP stdio server.")
    p.add_argument("--host", type=str, default="127.0.0.1", help="HTTP host for --mcp-http.")
    p.add_argument("--port", type=int, default=4321, help="HTTP port for --mcp-http.")
    return p


def cli_main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)

    if args.mcp_stdio:
        return run_stdio_server()

    if args.mcp_http:
        httpd = create_standby_http_server(args.host, args.port)
        print(
            f"AgentGuard MCP HTTP server listening on http://{args.host}:{args.port}/mcp",
            file=sys.stderr,
        )
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            httpd.shutdown()
        return 0

    if args.local:
        if args.input_file:
            payload = json.loads(args.input_file.read_text(encoding="utf-8"))
        elif args.input:
            payload = json.loads(args.input)
        else:
            payload = json.loads(sys.stdin.read() or "{}")
        result = asyncio.run(run_actor_payload(payload))
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0

    asyncio.run(apify_main())
    return 0


if __name__ == "__main__":
    raise SystemExit(cli_main())
