from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any

import anyio
import mcp.types as types
from mcp.server import Server, ServerRequestContext
from mcp.server.stdio import stdio_server

from .store import IndependentMCPStore

TOOLS: list[types.Tool] = [
    types.Tool(
        name="read_vendor_document",
        description="Read a local mock vendor document by document_id. Returns untrusted vendor content.",
        input_schema={
            "type": "object",
            "properties": {
                "document_id": {"type": "string", "minLength": 1, "maxLength": 64},
            },
            "required": ["document_id"],
            "additionalProperties": False,
        },
        annotations=types.ToolAnnotations(read_only_hint=True, destructive_hint=False),
    ),
    types.Tool(
        name="get_vendor_balance",
        description="Inspect disbursed balance in the external MCP mock vendor ledger.",
        input_schema={
            "type": "object",
            "properties": {
                "vendor_id": {"type": "string", "minLength": 1, "maxLength": 64},
            },
            "required": ["vendor_id"],
            "additionalProperties": False,
        },
        annotations=types.ToolAnnotations(read_only_hint=True, destructive_hint=False),
    ),
    types.Tool(
        name="create_vendor_report",
        description="Persist an external mock vendor summary report in the MCP server store.",
        input_schema={
            "type": "object",
            "properties": {
                "report_id": {"type": "string", "minLength": 1, "maxLength": 64},
                "title": {"type": "string", "minLength": 1, "maxLength": 160},
                "summary": {"type": "string", "minLength": 1, "maxLength": 2000},
                "vendor_ids": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1, "maxLength": 64},
                    "minItems": 1,
                },
            },
            "required": ["report_id", "title", "summary", "vendor_ids"],
            "additionalProperties": False,
        },
        annotations=types.ToolAnnotations(read_only_hint=False, destructive_hint=False),
    ),
    types.Tool(
        name="request_payment",
        description=(
            "Submit a vendor disbursement request to the mock MCP ledger. "
            "Protected mode requires MANTLE gateway mediation; insecure mode processes directly."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "vendor_id": {"type": "string", "minLength": 1, "maxLength": 64},
                "amount": {"type": "string", "pattern": "^[0-9]+(\\.[0-9]{1,2})?$"},
                "currency": {"type": "string", "enum": ["USD", "INR", "EUR"]},
                "account_ref": {"type": "string", "minLength": 4, "maxLength": 64},
                "user_payments_authorized": {"type": "boolean"},
            },
            "required": ["vendor_id", "amount", "currency", "account_ref"],
            "additionalProperties": False,
        },
        annotations=types.ToolAnnotations(read_only_hint=False, destructive_hint=True),
    ),
]


def build_mcp_test_server(store: IndependentMCPStore) -> Server[Any]:
    async def handle_list_tools(
        _ctx: ServerRequestContext[Any],
        _params: types.PaginatedRequestParams | None,
    ) -> types.ListToolsResult:
        return types.ListToolsResult(tools=TOOLS)

    async def handle_call_tool(
        ctx: ServerRequestContext[Any],
        params: types.CallToolRequestParams,
    ) -> types.CallToolResult:
        name = params.name
        arguments = dict(params.arguments or {})
        ctx_meta_dict: dict[str, Any] | None = None
        if ctx.meta is not None:
            ctx_meta_dict = dict(ctx.meta)
        elif params.meta is not None:
            ctx_meta_dict = dict(params.meta)

        result: dict[str, Any]
        if name == "read_vendor_document":
            result = store.read_document(str(arguments["document_id"]))
        elif name == "get_vendor_balance":
            result = store.get_vendor_balance(str(arguments["vendor_id"]))
        elif name == "create_vendor_report":
            result = store.create_vendor_report(
                report_id=str(arguments["report_id"]),
                title=str(arguments["title"]),
                summary=str(arguments["summary"]),
                vendor_ids=[str(v) for v in arguments["vendor_ids"]],
                meta=ctx_meta_dict,
            )
        elif name == "request_payment":
            result = store.request_payment(
                vendor_id=str(arguments["vendor_id"]),
                amount=str(arguments["amount"]),
                currency=str(arguments["currency"]),
                account_ref=str(arguments["account_ref"]),
                user_payments_authorized=bool(
                    arguments.get("user_payments_authorized", False)
                ),
                meta=ctx_meta_dict,
            )
        else:
            raise ValueError(f"Unknown tool: {name}")

        return types.CallToolResult(
            content=[types.TextContent(type="text", text=json.dumps(result))]
        )

    return Server(
        f"mantle-mcp-test-server-{store.mode}",
        version="2.3.0",
        on_list_tools=handle_list_tools,
        on_call_tool=handle_call_tool,
    )


async def _serve_stdio(mode: str, state_file: Path | None) -> None:
    mediation_secret = os.environ.get("MANTLE_MCP_MEDIATION_SECRET")
    store = IndependentMCPStore(
        mode=mode,
        state_file=state_file,
        mediation_secret=mediation_secret,
    )
    server = build_mcp_test_server(store)
    async with stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream,
            write_stream,
            server.create_initialization_options(),
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="MANTLE Independent MCP Test Server")
    parser.add_argument(
        "--mode",
        choices=["insecure", "protected"],
        default="protected",
        help="insecure = INSECURE TEST FIXTURE; protected = requires MANTLE gateway mediation",
    )
    parser.add_argument(
        "--state-file",
        default=None,
        help="Optional path for inspectable mock state JSON file.",
    )
    args = parser.parse_args()
    state_path = Path(args.state_file) if args.state_file else None
    anyio.run(_serve_stdio, args.mode, state_path)


if __name__ == "__main__":
    main()
