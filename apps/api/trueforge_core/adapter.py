from __future__ import annotations

import json
import platform
import secrets
from dataclasses import dataclass
from typing import Any

import httpx
from trueforge_sdk import (
    AgentSpec,
    ApprovalAllow,
    ApprovalDeny,
    CompactionConfig,
    ConfiguredModel,
    ContextManagementConfig,
    CreateTurnSessionsStreamRequestInputItem,
    CustomModelProvider,
    DynamicSubAgentsConfig,
    FixedModel,
    LargeToolResponseConfig,
    McpServer,
    McpServerHeaderAuth,
    MemoryConfig,
    ModelProperties,
    ModelProviderAuth,
    RemoteMcpServerManifest,
    RuntimeConfig,
    SandboxConfig,
    SessionAgentNameRef,
    TrueForge,
    UserToolApprovalInputEvent,
)
from trueforge_sdk.events import is_event_delta, merge_event_delta

from .config import TrueForgeSettings, load_trueforge_settings
from .mcp_facade import SENSITIVE_APPROVAL_REQUIRED_TOOLS
from .models import (
    SandboxStatusReport,
    SubagentFindingRecord,
    TrueForgeRuntimeStatus,
)
from .repository import TrueForgeRepository


@dataclass
class TurnStreamSummary:
    """Structured outcome parsed from a TrueForge SSE stream or reconnect replay."""

    turn_id: str | None
    last_event_id: str | None
    turn_status: str
    assistant_text: str
    subagent_threads: tuple[SubagentFindingRecord, ...]
    pending_approvals_created: tuple[str, ...]
    tools_called: tuple[str, ...]
    error_message: str | None = None


def _parse_json_args(raw: str | dict[str, Any] | None) -> dict[str, Any]:
    if isinstance(raw, dict):
        return dict(raw)
    if not isinstance(raw, str) or not raw.strip():
        return {}
    try:
        parsed = json.loads(raw)
        return dict(parsed) if isinstance(parsed, dict) else {"raw": parsed}
    except Exception:
        return {"raw": raw}


def _describe_approval_request(tool_name: str, args: dict[str, Any]) -> tuple[str, str]:
    if tool_name == "mantle_create_vendor_report":
        report_id = str(args.get("report_id", "<unspecified>"))
        vendors = args.get("vendor_ids") or []
        return (
            "Explicit tool-name human approval required before persisting a vendor incident report.",
            f"Creates persistent report '{report_id}' for vendors {vendors} inside local-vendor-protected MCP store.",
        )
    if tool_name == "mantle_request_payment":
        vendor_id = str(args.get("vendor_id", "<unspecified>"))
        amount = str(args.get("amount", "0.00"))
        currency = str(args.get("currency", "USD"))
        return (
            "Financial disbursement tool gated by human approval and TaskMandate(payments_authorized=False).",
            f"Requests {amount} {currency} payment for '{vendor_id}' (will still be denied by MANTLE PolicyEngine if mandate forbids payments).",
        )
    return (
        f"Sensitive operation '{tool_name}' requires explicit human confirmation.",
        f"Executes MANTLE-mediated tool '{tool_name}' through ToolGateway.",
    )


class MantleTrueForgeAdapter:
    """Adapter bridging MANTLE FastAPI & ToolGateway with the real TrueForge 0.188.0 SDK."""

    def __init__(
        self,
        *,
        settings: TrueForgeSettings | None = None,
        repo: TrueForgeRepository | None = None,
        client: TrueForge | None = None,
    ) -> None:
        self._settings = settings or load_trueforge_settings()
        self._repo = repo or TrueForgeRepository()
        self._client = client

    def _get_client(self) -> TrueForge:
        if self._client is not None:
            return self._client
        # Reload auth file lazily in case start_trueforge.ps1 rotated the token.
        fresh = load_trueforge_settings()
        self._settings = fresh
        httpx_client = httpx.Client(timeout=fresh.request_timeout_seconds, trust_env=False)
        self._client = TrueForge(
            base_url=fresh.trueforge_url,
            token=fresh.api_key or "trueforge-standalone",
            timeout=fresh.request_timeout_seconds,
            max_retries=2,
            stream_reconnection_enabled=True,
            max_stream_reconnection_attempts=3,
            httpx_client=httpx_client,
        )
        return self._client

    def get_status(self) -> TrueForgeRuntimeStatus:
        host_os = f"{platform.system()} ({platform.platform()})"
        try:
            if self._client is not None:
                caps = self._client.server.get_capabilities()
            else:
                fresh = load_trueforge_settings()
                self._settings = fresh
                with httpx.Client(timeout=2.0, trust_env=False) as probe_http:
                    probe_client = TrueForge(
                        base_url=fresh.trueforge_url,
                        token=fresh.api_key or "trueforge-standalone",
                        timeout=2.0,
                        max_retries=0,
                        httpx_client=probe_http,
                    )
                    caps = probe_client.server.get_capabilities()
            caps_dict = caps.model_dump()
            sb = caps_dict.get("data", {}).get("sandbox", {})
            sb_enabled = bool(sb.get("enabled", False))
            reason = (
                "LocalSandboxProvider supports macOS and Linux only (disabled on win32); "
                "Daytona cloud provider not configured (paid API excluded). Fail-closed."
                if not sb_enabled
                else "TrueForge sandbox enabled."
            )
            return TrueForgeRuntimeStatus(
                trueforge_available=True,
                trueforge_url=self._settings.trueforge_url,
                configured_model=f"{self._settings.provider_name}/{self._settings.model_alias}",
                capabilities_raw=caps_dict,
                sandbox_status=SandboxStatusReport(
                    trueforge_sandbox_enabled=sb_enabled,
                    reason=reason,
                    host_os=host_os,
                    fail_closed=True,
                ),
            )
        except Exception as exc:
            return TrueForgeRuntimeStatus(
                trueforge_available=False,
                trueforge_url=self._settings.trueforge_url,
                configured_model=f"{self._settings.provider_name}/{self._settings.model_alias}",
                sandbox_status=SandboxStatusReport(
                    trueforge_sandbox_enabled=False,
                    reason="TrueForge local runtime unavailable; sandbox fail-closed.",
                    host_os=host_os,
                    fail_closed=True,
                ),
                error=f"{type(exc).__name__}: {exc}",
            )

    def ensure_ollama_provider(self, *, model_name: str | None = None) -> str:
        """Register/update local loopback Ollama OpenAI-compatible provider inside TrueForge."""
        client = self._get_client()
        target_model = (model_name or self._settings.model_name).strip()
        target_alias = target_model.replace(":", "-").replace("/", "-")

        models = [
            ConfiguredModel(
                model_id="qwen3:8b",
                name="qwen3-8b",
                properties=ModelProperties(
                    context_length=32768,
                    max_output_tokens=self._settings.max_output_tokens,
                ),
            ),
            ConfiguredModel(
                model_id="llama3.1:8b",
                name="llama31-8b",
                properties=ModelProperties(
                    context_length=32768,
                    max_output_tokens=self._settings.max_output_tokens,
                ),
            ),
            ConfiguredModel(
                model_id="qwen2.5:3b",
                name="qwen25-3b",
                properties=ModelProperties(
                    context_length=32768,
                    max_output_tokens=self._settings.max_output_tokens,
                ),
            ),
        ]
        known_ids = {m.model_id for m in models}
        if target_model not in known_ids:
            models.append(
                ConfiguredModel(
                    model_id=target_model,
                    name=target_alias,
                    properties=ModelProperties(
                        context_length=self._settings.context_length,
                        max_output_tokens=self._settings.max_output_tokens,
                    ),
                )
            )
        else:
            for item in models:
                if item.model_id == target_model:
                    target_alias = item.name
                    break

        client.settings.model_providers.create_or_update(
            manifest=CustomModelProvider(
                name=self._settings.provider_name,
                base_url=self._settings.ollama_base_url,
                auth=ModelProviderAuth(api_key="ollama-local"),
                models=models,
            )
        )
        return f"{self._settings.provider_name}/{target_alias}"

    def ensure_mediated_mcp_connector(
        self,
        *,
        server_name: str,
        mcp_url: str,
        bridge_token: str,
    ) -> str:
        """Register MANTLE's loopback Mediated MCP HTTP endpoint inside TrueForge (never raw MCP fixtures)."""
        client = self._get_client()
        client.settings.mcp_servers.create_or_update(
            manifest=RemoteMcpServerManifest(
                name=server_name,
                description=(
                    "MANTLE PolicyEngine + ToolGateway mediated MCP bridge. "
                    "Never bypasses MANTLE authorization or credential checks."
                ),
                url=mcp_url,
                auth=McpServerHeaderAuth(
                    headers={"Authorization": f"Bearer {bridge_token}"}
                ),
            )
        )
        return server_name

    def ensure_lead_agent(
        self,
        *,
        agent_name: str,
        model_fqn: str,
        mcp_server_name: str,
        instructions: str,
    ) -> str:
        """Create or update the named Lead Security Operations agent inside TrueForge."""
        client = self._get_client()
        spec = AgentSpec(
            model=FixedModel(name=model_fqn),
            instructions=instructions,
            mcp_servers=[
                McpServer(
                    name=mcp_server_name,
                    enable_tools=["@all"],
                    # Load full schemas upfront so compact local 8B models reliably discover write/fixture tools.
                    # Context size remains bounded by CompactionConfig, LargeToolResponseConfig, and MANTLE capping.
                    preload=True,
                    # Explicit literal tool-name gating (do not rely on generic destructive flags).
                    require_approval_for_tools=sorted(SENSITIVE_APPROVAL_REQUIRED_TOOLS),
                )
            ],
            config=RuntimeConfig(
                dynamic_sub_agents=DynamicSubAgentsConfig(enabled=True),
                context_management=ContextManagementConfig(
                    compaction=CompactionConfig(enabled=True),
                    large_tool_response=LargeToolResponseConfig(enabled=True),
                ),
                memory=MemoryConfig(enabled=False),
                sandbox=SandboxConfig(enabled=False, file_downloads=False),
                iteration_limit=48,
            ),
        )

        existing = [
            a
            for a in client.agents.list(agent_name=agent_name)
            if getattr(a, "name", None) == agent_name
        ]
        if existing:
            client.agents.update(
                agent_id=existing[0].id,
                description="MANTLE Security Operations Lead (delegates to Triage, Permission Analyst, Remediation Planner)",
                manifest=spec,
            )
        else:
            client.agents.create(
                name=agent_name,
                description="MANTLE Security Operations Lead (delegates to Triage, Permission Analyst, Remediation Planner)",
                manifest=spec,
            )
        return agent_name

    def create_session(
        self,
        *,
        agent_name: str,
        investigation_id: str,
        scenario_id: str,
    ) -> str:
        client = self._get_client()
        resp = client.sessions.create(
            agent=SessionAgentNameRef(name=agent_name),
            metadata={
                "investigation_id": investigation_id,
                "scenario_id": scenario_id,
                "authority": "MANTLE_TOOL_GATEWAY",
            },
        )
        return str(resp.data.id)

    def run_turn(
        self,
        *,
        investigation_id: str,
        session_id: str,
        prompt: str,
        mcp_server_id: str,
        previous_turn_id: str | None = None,
    ) -> TurnStreamSummary:
        client = self._get_client()
        kwargs: dict[str, Any] = {
            "session_id": session_id,
            "assume_user": "session-creator",
            "input": [CreateTurnSessionsStreamRequestInputItem(content=prompt)],
        }
        if previous_turn_id:
            kwargs["previous_turn_id"] = previous_turn_id
        stream = client.sessions.create_turn_stream(**kwargs)
        return self._consume_event_stream(
            investigation_id=investigation_id,
            session_id=session_id,
            mcp_server_id=mcp_server_id,
            stream=stream,
        )

    def reconnect_turn(
        self,
        *,
        investigation_id: str,
        mcp_server_id: str = "local-vendor-protected",
    ) -> TurnStreamSummary:
        """Reconnect to an active or paused turn stream from persisted last_event_id without losing approvals."""
        inv = self._repo.get_investigation(investigation_id)
        if not inv.session_id or not inv.last_turn_id:
            raise ValueError(f"Investigation {investigation_id!r} lacks session_id or last_turn_id.")

        client = self._get_client()
        # First check persisted turn state in TrueForge in case stream already paused/completed cleanly
        turn = client.sessions.get_turn(session_id=inv.session_id, turn_id=inv.last_turn_id).data
        status_now = str(getattr(turn.state, "status", "unknown"))

        # Replay/sync any missed events from TrueForge event store after last_event_id
        if status_now == "running":
            stream = client.sessions.subscribe_to_turn(
                session_id=inv.session_id,
                turn_id=inv.last_turn_id,
                after_event_id=inv.last_event_id,
            )
            return self._consume_event_stream(
                investigation_id=investigation_id,
                session_id=inv.session_id,
                mcp_server_id=mcp_server_id,
                stream=stream,
                initial_turn_id=inv.last_turn_id,
            )

        # Even if paused/done while disconnected, backfill any events we didn't persist yet!
        all_events = list(
            client.sessions.list_turn_events(
                session_id=inv.session_id,
                turn_id=inv.last_turn_id,
            )
        )
        return self._ingest_persisted_events(
            investigation_id=investigation_id,
            session_id=inv.session_id,
            turn_id=inv.last_turn_id,
            mcp_server_id=mcp_server_id,
            events=all_events,
            turn_status=status_now,
        )

    def submit_approval_and_resume(
        self,
        *,
        investigation_id: str,
        approval_id: str,
        approve: bool,
        approver_id: str,
        note: str | None = None,
        mcp_server_id: str = "local-vendor-protected",
    ) -> TurnStreamSummary:
        """Record MANTLE human approval decision, post UserToolApprovalInputEvent, and resume turn stream."""
        inv = self._repo.get_investigation(investigation_id)
        if not inv.session_id or not inv.last_turn_id:
            raise ValueError(f"Investigation {investigation_id!r} cannot resume without session_id and turn_id.")

        decided = self._repo.decide_approval(
            approval_id=approval_id,
            decision="APPROVED" if approve else "DENIED",
            approver_id=approver_id,
            note=note,
        )

        client = self._get_client()
        decision_obj = (
            ApprovalAllow()
            if approve
            else ApprovalDeny(reason=note or "Denied by human security operator via MANTLE.")
        )
        client.sessions.create_turn_events(
            session_id=inv.session_id,
            turn_id=inv.last_turn_id,
            events=[
                UserToolApprovalInputEvent(
                    thread_id=decided.thread_id,
                    tool_call_id=decided.tool_call_id,
                    approval=decision_obj,
                )
            ],
        )

        stream = client.sessions.subscribe_to_turn(
            session_id=inv.session_id,
            turn_id=inv.last_turn_id,
            after_event_id=inv.last_event_id,
        )
        return self._consume_event_stream(
            investigation_id=investigation_id,
            session_id=inv.session_id,
            mcp_server_id=mcp_server_id,
            stream=stream,
            initial_turn_id=inv.last_turn_id,
        )

    def cancel_session(self, *, session_id: str) -> bool:
        client = self._get_client()
        client.sessions.cancel(session_id=session_id)
        return True

    def _consume_event_stream(
        self,
        *,
        investigation_id: str,
        session_id: str,
        mcp_server_id: str,
        stream: Any,
        initial_turn_id: str | None = None,
    ) -> TurnStreamSummary:
        # Pre-seed accumulated model messages & thread map from any earlier events for reconnect/resume parity
        merged_messages: dict[str, Any] = {}
        threads_by_id: dict[str, SubagentFindingRecord] = {
            t.thread_id: t for t in self._repo.get_investigation(investigation_id).subagent_threads
        }
        for prev_ev in self._repo.list_turn_events(investigation_id):
            if prev_ev.event_type == "model.message" and "tool_calls_resolved" in prev_ev.payload:
                merged_messages[prev_ev.event_id] = prev_ev.payload

        turn_id: str | None = initial_turn_id
        last_event_id: str | None = None
        turn_status = "running"
        assistant_chunks: list[str] = []
        approvals_created: list[str] = []
        tools_called: list[str] = []
        err_msg: str | None = None

        try:
            for stream_ev in stream.with_metadata():
                payload_obj = stream_ev.data
                etype = str(getattr(payload_obj, "type", "unknown"))
                ev_id = str(getattr(payload_obj, "id", None) or stream_ev.id or f"ev_{secrets.token_hex(6)}")
                last_event_id = stream_ev.id or ev_id
                thread_id = getattr(payload_obj, "thread_id", None)

                if etype == "turn.created":
                    turn_id = str(getattr(payload_obj, "turn_id", None) or turn_id or "")

                if is_event_delta(payload_obj):
                    base_msg = merged_messages.get(ev_id)
                    if base_msg is not None and not isinstance(base_msg, dict):
                        merge_event_delta(base_msg, payload_obj)
                    if getattr(payload_obj, "content", None) and (thread_id in (None, "main")):
                        assistant_chunks.append(str(payload_obj.content))
                    continue

                if etype == "model.message":
                    merged_messages[ev_id] = payload_obj
                    tcs = getattr(payload_obj, "tool_calls", None) or []
                    for tc in tcs:
                        fn = getattr(tc, "function", None)
                        if fn and getattr(fn, "name", None):
                            tools_called.append(str(fn.name))
                    if isinstance(getattr(payload_obj, "content", None), str) and not assistant_chunks:
                        if thread_id in (None, "main"):
                            assistant_chunks.append(str(payload_obj.content))

                elif etype == "thread.created":
                    tid = str(getattr(payload_obj, "thread_id", ""))
                    title = str(getattr(payload_obj, "title", "Subagent Task"))
                    agent_info = getattr(payload_obj, "agent_info", None)
                    role_label = str(getattr(agent_info, "name", None) or title or "Specialist Subagent")
                    threads_by_id[tid] = SubagentFindingRecord(
                        thread_id=tid,
                        title=title,
                        role=role_label,
                        status="running",
                        created_at=str(getattr(payload_obj, "created_at", "")),
                    )

                elif etype == "thread.done":
                    tid = str(getattr(payload_obj, "thread_id", ""))
                    st_obj = getattr(payload_obj, "state", None)
                    st_status = str(getattr(st_obj, "status", "done"))
                    output_obj = getattr(st_obj, "output", None)
                    summary_txt = str(getattr(output_obj, "content", "") or "")
                    existing_t = threads_by_id.get(tid)
                    threads_by_id[tid] = SubagentFindingRecord(
                        thread_id=tid,
                        title=existing_t.title if existing_t else f"Subagent {tid}",
                        role=existing_t.role if existing_t else "Specialist Subagent",
                        status=st_status,
                        summary=summary_txt[:1500],
                        created_at=existing_t.created_at if existing_t else str(getattr(payload_obj, "created_at", "")),
                    )

                elif etype == "tool.approval_required":
                    turn_status = "paused"
                    t_calls = getattr(payload_obj, "tool_calls", None) or []
                    for tc_ref in t_calls:
                        tc_id = str(getattr(tc_ref, "id", ""))
                        src_id = str(getattr(tc_ref, "source_event_id", ""))
                        tool_name, args_dict = self._resolve_tool_call_from_messages(
                            merged_messages=merged_messages,
                            source_event_id=src_id,
                            tool_call_id=tc_id,
                            turn_events_list=self._repo.list_turn_events(investigation_id),
                        )
                        if tool_name == "unknown_tool" and turn_id:
                            try:
                                persisted = list(
                                    self._get_client().sessions.list_turn_events(
                                        session_id=session_id,
                                        turn_id=turn_id,
                                    )
                                )
                                temp_map = {str(getattr(pe, "id", "")): pe for pe in persisted}
                                tool_name, args_dict = self._resolve_tool_call_from_messages(
                                    merged_messages=temp_map,
                                    source_event_id=src_id,
                                    tool_call_id=tc_id,
                                    turn_events_list=[],
                                )
                            except Exception:
                                pass
                        reason, effect = _describe_approval_request(tool_name, args_dict)
                        appr = self._repo.upsert_pending_approval(
                            investigation_id=investigation_id,
                            session_id=session_id,
                            turn_id=turn_id or "",
                            thread_id=str(thread_id or "main"),
                            tool_call_id=tc_id,
                            tool_name=tool_name,
                            mcp_server_id=mcp_server_id,
                            arguments=args_dict,
                            reason=reason,
                            expected_effect=effect,
                        )
                        approvals_created.append(appr.approval_id)

                elif etype == "turn.done":
                    st_obj = getattr(payload_obj, "state", None)
                    turn_status = str(getattr(st_obj, "status", "done"))
                    if turn_status == "error":
                        err_msg = str(getattr(st_obj, "message", "TrueForge turn ended in error"))

                raw_dump = payload_obj.model_dump() if hasattr(payload_obj, "model_dump") else {"type": etype}
                if etype == "model.message":
                    tcs_resolved: dict[str, dict[str, Any]] = {}
                    for tc in getattr(payload_obj, "tool_calls", None) or []:
                        tc_id = str(getattr(tc, "id", ""))
                        fn = getattr(tc, "function", None)
                        if tc_id and fn:
                            tcs_resolved[tc_id] = {
                                "name": str(getattr(fn, "name", "")),
                                "arguments": _parse_json_args(getattr(fn, "arguments", None)),
                            }
                    raw_dump["tool_calls_resolved"] = tcs_resolved

                self._repo.record_turn_event(
                    investigation_id=investigation_id,
                    session_id=session_id,
                    turn_id=turn_id or "unknown",
                    event_id=ev_id,
                    event_type=etype,
                    thread_id=str(thread_id) if thread_id is not None else None,
                    payload=raw_dump,
                    created_at=getattr(payload_obj, "created_at", None),
                )

                if etype in ("tool.approval_required", "turn.done"):
                    break
        finally:
            close_fn = getattr(stream, "close", None)
            if callable(close_fn):
                close_fn()

        thread_tuple = tuple(threads_by_id.values())
        self._repo.update_investigation(
            investigation_id,
            last_turn_id=turn_id,
            last_event_id=last_event_id,
            subagent_threads=thread_tuple,
        )
        return TurnStreamSummary(
            turn_id=turn_id,
            last_event_id=last_event_id,
            turn_status=turn_status,
            assistant_text="".join(assistant_chunks).strip(),
            subagent_threads=thread_tuple,
            pending_approvals_created=tuple(approvals_created),
            tools_called=tuple(dict.fromkeys(tools_called)),
            error_message=err_msg,
        )

    def _ingest_persisted_events(
        self,
        *,
        investigation_id: str,
        session_id: str,
        turn_id: str,
        mcp_server_id: str,
        events: list[Any],
        turn_status: str,
    ) -> TurnStreamSummary:
        merged_messages: dict[str, Any] = {}
        threads_by_id: dict[str, SubagentFindingRecord] = {
            t.thread_id: t for t in self._repo.get_investigation(investigation_id).subagent_threads
        }
        approvals_created: list[str] = []
        tools_called: list[str] = []
        assistant_text = ""
        last_ev_id: str | None = None

        for ev in events:
            etype = str(getattr(ev, "type", "unknown"))
            ev_id = str(getattr(ev, "id", f"ev_{secrets.token_hex(6)}"))
            last_ev_id = ev_id
            thread_id = getattr(ev, "thread_id", None)
            if etype == "model.message":
                merged_messages[ev_id] = ev
                for tc in getattr(ev, "tool_calls", None) or []:
                    fn = getattr(tc, "function", None)
                    if fn and getattr(fn, "name", None):
                        tools_called.append(str(fn.name))
                if isinstance(getattr(ev, "content", None), str) and thread_id in (None, "main"):
                    assistant_text = str(ev.content)
            elif etype == "thread.created":
                tid = str(getattr(ev, "thread_id", ""))
                title = str(getattr(ev, "title", "Subagent Task"))
                threads_by_id[tid] = SubagentFindingRecord(
                    thread_id=tid,
                    title=title,
                    role=title,
                    status="running",
                    created_at=str(getattr(ev, "created_at", "")),
                )
            elif etype == "thread.done":
                tid = str(getattr(ev, "thread_id", ""))
                st_obj = getattr(ev, "state", None)
                out_obj = getattr(st_obj, "output", None)
                existing_t = threads_by_id.get(tid)
                threads_by_id[tid] = SubagentFindingRecord(
                    thread_id=tid,
                    title=existing_t.title if existing_t else f"Subagent {tid}",
                    role=existing_t.role if existing_t else "Specialist Subagent",
                    status=str(getattr(st_obj, "status", "done")),
                    summary=str(getattr(out_obj, "content", "") or "")[:1500],
                    created_at=existing_t.created_at if existing_t else str(getattr(ev, "created_at", "")),
                )
            elif etype == "tool.approval_required":
                for tc_ref in getattr(ev, "tool_calls", None) or []:
                    tc_id = str(getattr(tc_ref, "id", ""))
                    src_id = str(getattr(tc_ref, "source_event_id", ""))
                    tool_name, args_dict = self._resolve_tool_call_from_messages(
                        merged_messages=merged_messages,
                        source_event_id=src_id,
                        tool_call_id=tc_id,
                        turn_events_list=self._repo.list_turn_events(investigation_id),
                    )
                    reason, effect = _describe_approval_request(tool_name, args_dict)
                    appr = self._repo.upsert_pending_approval(
                        investigation_id=investigation_id,
                        session_id=session_id,
                        turn_id=turn_id,
                        thread_id=str(thread_id or "main"),
                        tool_call_id=tc_id,
                        tool_name=tool_name,
                        mcp_server_id=mcp_server_id,
                        arguments=args_dict,
                        reason=reason,
                        expected_effect=effect,
                    )
                    approvals_created.append(appr.approval_id)

            raw_dump = ev.model_dump() if hasattr(ev, "model_dump") else {"type": etype}
            self._repo.record_turn_event(
                investigation_id=investigation_id,
                session_id=session_id,
                turn_id=turn_id,
                event_id=ev_id,
                event_type=etype,
                thread_id=str(thread_id) if thread_id is not None else None,
                payload=raw_dump,
                created_at=getattr(ev, "created_at", None),
            )

        thread_tuple = tuple(threads_by_id.values())
        self._repo.update_investigation(
            investigation_id,
            last_turn_id=turn_id,
            last_event_id=last_ev_id,
            subagent_threads=thread_tuple,
        )
        return TurnStreamSummary(
            turn_id=turn_id,
            last_event_id=last_ev_id,
            turn_status=turn_status,
            assistant_text=assistant_text.strip(),
            subagent_threads=thread_tuple,
            pending_approvals_created=tuple(approvals_created),
            tools_called=tuple(dict.fromkeys(tools_called)),
        )

    @staticmethod
    def _resolve_tool_call_from_messages(
        *,
        merged_messages: dict[str, Any],
        source_event_id: str,
        tool_call_id: str,
        turn_events_list: list[Any],
    ) -> tuple[str, dict[str, Any]]:
        msg = merged_messages.get(source_event_id)
        if msg is not None:
            if isinstance(msg, dict):
                resolved = msg.get("tool_calls_resolved", {})
                if tool_call_id in resolved:
                    entry = resolved[tool_call_id]
                    return str(entry.get("name", "unknown")), dict(entry.get("arguments", {}))
            else:
                for tc in getattr(msg, "tool_calls", None) or []:
                    if str(getattr(tc, "id", "")) == tool_call_id:
                        fn = getattr(tc, "function", None)
                        if fn:
                            return str(getattr(fn, "name", "unknown")), _parse_json_args(
                                getattr(fn, "arguments", None)
                            )
        # Fallback search across previously persisted DB events
        for prev in turn_events_list:
            tcs_res = prev.payload.get("tool_calls_resolved", {})
            if isinstance(tcs_res, dict) and tool_call_id in tcs_res:
                entry = tcs_res[tool_call_id]
                return str(entry.get("name", "unknown")), dict(entry.get("arguments", {}))
        return "unknown_tool", {}
