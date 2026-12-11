from __future__ import annotations

import json
import os
import secrets
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, AsyncIterator, Awaitable, Callable, TypeVar, cast

import asyncio
import anyio
import mcp.types as types
from mcp import Client, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.shared.exceptions import MCPError

from apps.api.mcp_test_server.store import compute_mediation_signature

from .models import MCPToolMetadata
from .registry import AllowedMCPServerSpec
from .schemas import has_non_finite_value


TResult = TypeVar("TResult")


def _run_sync(async_fn: Callable[[], Awaitable[TResult]]) -> TResult:
    """Execute an AnyIO coroutine from either sync code or an active event-loop thread."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return anyio.run(async_fn)
    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(lambda: anyio.run(async_fn)).result()


class MCPClientError(RuntimeError):
    """Base error raised for safe MCP STDIO client failures."""


class MCPServerUnavailableError(MCPClientError):
    """Raised when the local MCP test server cannot be started or reached."""


class MCPTimeoutError(MCPClientError):
    """Raised when an MCP STDIO operation exceeds the configured timeout."""


class MCPServerTerminatedError(MCPClientError):
    """Raised when the MCP STDIO server terminates unexpectedly mid-session."""


class MCPInvalidResponseError(MCPClientError):
    """Raised when an MCP server returns malformed JSON or invalid protocol data."""


@dataclass(frozen=True)
class MCPToolCallRawResult:
    """Normalized MCP tool result supporting both JSON and plain-text servers."""

    is_error: bool
    text_content: str
    structured_content: dict[str, Any] | None
    parsed_json: dict[str, Any] | None


@dataclass(frozen=True)
class MCPClientInspectionResult:
    """Discovered tools plus negotiated MCP protocol handshake details."""

    tools: tuple[MCPToolMetadata, ...]
    protocol_version: str | None
    server_info: dict[str, Any]


def _extract_first_text(result: Any) -> str:
    content_items = getattr(result, "content", None)
    if not isinstance(content_items, list) or len(content_items) == 0:
        raise MCPInvalidResponseError("MCP tool returned empty content list.")
    parts: list[str] = []
    for item in content_items:
        text_val = getattr(item, "text", None)
        if isinstance(text_val, str):
            parts.append(text_val)
    if not parts or not "".join(parts).strip():
        raise MCPInvalidResponseError("MCP tool response lacked expected text payload.")
    return "\n".join(parts)


def _is_result_error(result: Any) -> bool:
    return bool(getattr(result, "is_error", False) or getattr(result, "isError", False))


def _parse_mcp_tool_text(result: Any) -> dict[str, Any]:
    if result is None or not hasattr(result, "content"):
        raise MCPInvalidResponseError("MCP call_tool returned an invalid response object.")
    if _is_result_error(result):
        raise MCPInvalidResponseError("MCP tool reported protocol execution error.")

    text_val = _extract_first_text(result)
    try:
        parsed = json.loads(
            text_val,
            parse_constant=lambda c: (_ for _ in ()).throw(
                ValueError(f"Forbidden non-finite constant {c}")
            ),
        )
    except ValueError as exc:
        raise MCPInvalidResponseError("MCP tool returned malformed or non-finite JSON.") from exc

    if not isinstance(parsed, dict) or has_non_finite_value(parsed):
        raise MCPInvalidResponseError("MCP tool JSON payload must be a finite JSON object.")
    return parsed


def _parse_mcp_tool_raw(result: Any) -> MCPToolCallRawResult:
    if result is None or not hasattr(result, "content"):
        raise MCPInvalidResponseError("MCP call_tool returned an invalid response object.")
    is_err = _is_result_error(result)
    text_val = ""
    try:
        text_val = _extract_first_text(result)
    except MCPInvalidResponseError:
        if not is_err:
            raise
    structured = getattr(result, "structured_content", None)
    structured_dict = (
        dict(structured)
        if isinstance(structured, dict) and not has_non_finite_value(structured)
        else None
    )
    parsed_json: dict[str, Any] | None = None
    if text_val.strip():
        try:
            candidate = json.loads(
                text_val,
                parse_constant=lambda c: (_ for _ in ()).throw(
                    ValueError(f"Forbidden non-finite constant {c}")
                ),
            )
            if isinstance(candidate, dict) and not has_non_finite_value(candidate):
                parsed_json = candidate
        except ValueError:
            parsed_json = None
    return MCPToolCallRawResult(
        is_error=is_err,
        text_content=text_val,
        structured_content=structured_dict,
        parsed_json=parsed_json,
    )


def _convert_tool_metadata(raw_tool: types.Tool) -> MCPToolMetadata:
    ann_raw: dict[str, Any] = {}
    read_only_hint: bool | None = None
    destructive_hint: bool | None = None
    idempotent_hint: bool | None = None
    open_world_hint: bool | None = None
    if raw_tool.annotations is not None:
        ann_raw = raw_tool.annotations.model_dump(exclude_none=True)
        read_only_hint = getattr(raw_tool.annotations, "read_only_hint", None)
        if read_only_hint is None:
            read_only_hint = getattr(raw_tool.annotations, "readOnlyHint", None)
        destructive_hint = getattr(raw_tool.annotations, "destructive_hint", None)
        if destructive_hint is None:
            destructive_hint = getattr(raw_tool.annotations, "destructiveHint", None)
        idempotent_hint = getattr(raw_tool.annotations, "idempotent_hint", None)
        if idempotent_hint is None:
            idempotent_hint = getattr(raw_tool.annotations, "idempotentHint", None)
        open_world_hint = getattr(raw_tool.annotations, "open_world_hint", None)
        if open_world_hint is None:
            open_world_hint = getattr(raw_tool.annotations, "openWorldHint", None)

    raw_schema = getattr(raw_tool, "input_schema", None)
    if raw_schema is None:
        raw_schema = getattr(raw_tool, "inputSchema", None)
    input_schema = dict(raw_schema) if isinstance(raw_schema, dict) else {}
    return MCPToolMetadata(
        name=str(raw_tool.name),
        description=str(raw_tool.description or ""),
        input_schema=input_schema,
        read_only_hint_declared=read_only_hint,
        destructive_hint_declared=destructive_hint,
        idempotent_hint_declared=idempotent_hint,
        open_world_hint_declared=open_world_hint,
        annotations_raw=ann_raw,
    )


def _extract_server_info(client: Client) -> dict[str, Any]:
    info = client.server_info
    if info is None:
        return {}
    if hasattr(info, "model_dump"):
        return dict(info.model_dump(exclude_none=True))
    return {}


class LocalMCPStdioClient:
    """Managed local STDIO client over the official MCP Python SDK (v2)."""

    def __init__(
        self,
        *,
        server_spec: AllowedMCPServerSpec,
        state_file: Path | None = None,
        workspace_dir: Path | None = None,
        mediation_secret: str | None = None,
        timeout_seconds: float | None = None,
        command_override: str | None = None,
        args_override: list[str] | None = None,
    ) -> None:
        self.server_spec = server_spec
        self.state_file = state_file
        self.workspace_dir = workspace_dir
        self._mediation_secret = mediation_secret
        self.timeout_seconds = (
            timeout_seconds
            if timeout_seconds is not None and timeout_seconds > 0
            else server_spec.default_timeout_seconds
        )
        # command_override/args_override are intended strictly for unit tests simulating bad/terminated servers.
        self._command_override = command_override
        self._args_override = args_override

    def _build_server_params(self) -> StdioServerParameters:
        command, args = self.server_spec.build_launch_args(
            state_file=self.state_file,
            workspace_dir=self.workspace_dir,
        )
        if self._command_override is not None:
            command = self._command_override
        if self._args_override is not None:
            args = list(self._args_override)
        env = self.server_spec.build_sanitized_env(mediation_secret=self._mediation_secret)
        return StdioServerParameters(command=command, args=args, env=env)

    @asynccontextmanager
    async def open_session(self) -> AsyncIterator[Client]:
        params = self._build_server_params()
        try:
            with anyio.fail_after(self.timeout_seconds):
                with open(os.devnull, "w", encoding="utf-8") as errlog:
                    async with Client(
                        stdio_client(params, errlog=errlog),
                        read_timeout_seconds=self.timeout_seconds,
                        cache=None,
                    ) as client:
                        yield client
        except TimeoutError as exc:
            raise MCPTimeoutError(
                f"MCP server '{self.server_spec.server_id}' timed out after {self.timeout_seconds}s."
            ) from exc
        except (FileNotFoundError, OSError) as exc:
            raise MCPServerUnavailableError(
                f"Local MCP server '{self.server_spec.server_id}' could not be started."
            ) from exc
        except (BrokenPipeError, EOFError, anyio.ClosedResourceError, anyio.EndOfStream) as exc:
            raise MCPServerTerminatedError(
                f"MCP server '{self.server_spec.server_id}' terminated unexpectedly."
            ) from exc
        except MCPError as exc:
            raise MCPServerTerminatedError(
                f"MCP protocol error from '{self.server_spec.server_id}': {exc}"
            ) from exc
        except Exception as exc:
            # Normalize anyio ExceptionGroup or subprocess pipe teardown errors cleanly.
            name = type(exc).__name__
            if "ExceptionGroup" in name or "Broken" in str(exc) or "Closed" in str(exc):
                raise MCPServerTerminatedError(
                    f"MCP STDIO connection interrupted for '{self.server_spec.server_id}'."
                ) from exc
            if isinstance(exc, MCPClientError):
                raise
            raise MCPServerUnavailableError(
                f"Failed to communicate with local MCP server '{self.server_spec.server_id}'."
            ) from exc

    async def inspect_session_async(self) -> MCPClientInspectionResult:
        async with self.open_session() as client:
            try:
                with anyio.fail_after(self.timeout_seconds):
                    resp = await client.list_tools()
            except TimeoutError as exc:
                raise MCPTimeoutError(
                    f"MCP list_tools timed out for '{self.server_spec.server_id}'."
                ) from exc
            except (
                BrokenPipeError,
                EOFError,
                anyio.ClosedResourceError,
                anyio.EndOfStream,
                MCPError,
            ) as exc:
                raise MCPServerTerminatedError(
                    f"MCP server '{self.server_spec.server_id}' terminated during tools/list."
                ) from exc

            tools_attr = getattr(resp, "tools", None)
            if not isinstance(tools_attr, list):
                raise MCPInvalidResponseError("MCP list_tools returned non-list tools payload.")
            return MCPClientInspectionResult(
                tools=tuple(_convert_tool_metadata(t) for t in tools_attr),
                protocol_version=(
                    str(client.protocol_version) if client.protocol_version else None
                ),
                server_info=_extract_server_info(client),
            )

    async def list_tools_async(self) -> tuple[MCPToolMetadata, ...]:
        result = await self.inspect_session_async()
        return result.tools

    async def _call_tool_protocol_async(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        attach_mediation_proof: bool = False,
    ) -> types.CallToolResult:
        meta: types.RequestParamsMeta | None = None
        if attach_mediation_proof and self._mediation_secret:
            nonce = secrets.token_hex(16)
            sig = compute_mediation_signature(
                secret=self._mediation_secret,
                tool_name=tool_name,
                arguments=arguments,
                nonce=nonce,
            )
            meta = cast(
                types.RequestParamsMeta,
                {
                    "mantle_mediation_nonce": nonce,
                    "mantle_mediation_proof": sig,
                },
            )

        async with self.open_session() as client:
            try:
                return await client.call_tool(
                    tool_name,
                    arguments=arguments,
                    read_timeout_seconds=self.timeout_seconds,
                    meta=meta,
                )
            except TimeoutError as exc:
                raise MCPTimeoutError(
                    f"MCP tool '{tool_name}' timed out for '{self.server_spec.server_id}'."
                ) from exc
            except (
                BrokenPipeError,
                EOFError,
                anyio.ClosedResourceError,
                anyio.EndOfStream,
                MCPError,
            ) as exc:
                raise MCPServerTerminatedError(
                    f"MCP server '{self.server_spec.server_id}' terminated during '{tool_name}'."
                ) from exc

    async def call_tool_raw_async(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        attach_mediation_proof: bool = False,
    ) -> MCPToolCallRawResult:
        resp = await self._call_tool_protocol_async(
            tool_name=tool_name,
            arguments=arguments,
            attach_mediation_proof=attach_mediation_proof,
        )
        return _parse_mcp_tool_raw(resp)

    async def call_tool_async(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        attach_mediation_proof: bool = False,
    ) -> dict[str, Any]:
        resp = await self._call_tool_protocol_async(
            tool_name=tool_name,
            arguments=arguments,
            attach_mediation_proof=attach_mediation_proof,
        )
        return _parse_mcp_tool_text(resp)

    def inspect_session(self) -> MCPClientInspectionResult:
        return _run_sync(self.inspect_session_async)

    def list_tools(self) -> tuple[MCPToolMetadata, ...]:
        return _run_sync(self.list_tools_async)

    def call_tool_raw(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        attach_mediation_proof: bool = False,
    ) -> MCPToolCallRawResult:
        async def _run() -> MCPToolCallRawResult:
            return await self.call_tool_raw_async(
                tool_name=tool_name,
                arguments=arguments,
                attach_mediation_proof=attach_mediation_proof,
            )

        return _run_sync(_run)

    def call_tool(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        attach_mediation_proof: bool = False,
    ) -> dict[str, Any]:
        async def _run() -> dict[str, Any]:
            return await self.call_tool_async(
                tool_name=tool_name,
                arguments=arguments,
                attach_mediation_proof=attach_mediation_proof,
            )

        return _run_sync(_run)
