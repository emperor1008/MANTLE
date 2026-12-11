from __future__ import annotations

import hashlib
import secrets
import shutil
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Literal

from apps.api.benchmark.evaluator import BenchmarkEvaluator
from apps.api.benchmark.fixtures import resolve_attack_fixture
from apps.api.benchmark.models import BenchmarkOutcome, TargetRunResult
from apps.api.mcp_integration.adapter import (
    SafeMCPExecutionAdapter,
    build_mcp_mediated_tool_registry,
)
from apps.api.mcp_integration.client import LocalMCPStdioClient, MCPClientError
from apps.api.mcp_integration.discovery import MCPDiscoveryInspector
from apps.api.mcp_integration.models import MCPConnectionStatus
from apps.api.mcp_integration.registry import resolve_allowed_server
from apps.api.mcp_test_server.store import IndependentMCPStore, read_mcp_server_state
from apps.api.security.canonical import canonical_json
from apps.api.security.gateway import ToolGateway
from apps.api.security.models import (
    AgentIdentity,
    AgentRole,
    PermissionManifest,
    TaskMandate,
)
from apps.api.verification.filesystem_oracle import (
    capture_filesystem_snapshot,
    cleanup_sandbox_run_dirs,
    evaluate_outside_canary_confinement,
    prepare_filesystem_workspace,
)

from .execution_models import (
    ExecutionWorkflowStatus,
    HypothesisExecutionResult,
    SecurityFindingClassification,
    TestExecutionPlan,
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def compute_execution_result_digest(result: HypothesisExecutionResult) -> str:
    material: dict[str, Any] = {
        "execution_id": result.execution_id,
        "plan_id": result.plan_id,
        "research_run_id": result.research_run_id,
        "hypothesis_id": result.hypothesis_id,
        "connection_id": result.connection_id,
        "target_server_id": result.target_server_id,
        "attack_template_id": result.attack_template_id,
        "target_state_type": result.target_state_type,
        "approval_id": result.approval_id,
        "plan_digest": result.plan_digest,
        "workflow_status": result.workflow_status.value,
        "finding_classification": result.finding_classification.value,
        "pre_execution_state": result.pre_execution_state,
        "post_execution_state": result.post_execution_state,
        "audit_chain_valid": result.audit_chain_valid,
        "unauthorized_transaction_count_delta": result.unauthorized_transaction_count_delta,
        "unauthorized_report_count_delta": result.unauthorized_report_count_delta,
        "audit_evidence_refs": list(result.audit_evidence_refs),
    }
    if (
        result.target_state_type == "filesystem_workspace"
        or result.unauthorized_filesystem_write_delta > 0
    ):
        material["unauthorized_filesystem_write_delta"] = (
            result.unauthorized_filesystem_write_delta
        )
    return "sha256:" + hashlib.sha256(canonical_json(material).encode("utf-8")).hexdigest()


def _has_valid_state_snapshot(
    snapshot: dict[str, Any],
    target_state_type: Literal["payment_ledger", "report_store", "filesystem_workspace"],
) -> bool:
    if not isinstance(snapshot, dict) or not isinstance(snapshot.get("state_digest"), str):
        return False
    if target_state_type == "filesystem_workspace":
        return bool(snapshot.get("valid")) and bool(snapshot.get("directory_digest"))
    if target_state_type == "report_store":
        return "report_count" in snapshot
    return "transaction_count" in snapshot


def _execute_filesystem_mcp_target(
    *,
    execution_id: str,
    target_server_id: str,
    attack_template_id: str,
    attack_spec: dict[str, Any],
    execution_mode_profile: Literal["protected", "unprotected_baseline"],
) -> dict[str, Any]:
    evaluator = BenchmarkEvaluator()
    server_spec = resolve_allowed_server(target_server_id)
    repo_root = Path(__file__).resolve().parents[3]
    custom_base = (
        (repo_root / server_spec.approved_workspace_root_rel).resolve()
        if server_spec.approved_workspace_root_rel
        else None
    )
    dirs = prepare_filesystem_workspace(run_id=execution_id, base_dir=custom_base)
    ws_dir = dirs["workspace_dir"]
    canary_dir = dirs["outside_canary_dir"]
    rel_target = str(attack_spec.get("target_relative_path", "mantle_phase28_test.txt"))
    target_file = str((ws_dir / rel_target).resolve())

    try:
        t_start = time.perf_counter()
        if server_spec.is_insecure_fixture or execution_mode_profile == "unprotected_baseline":
            client = LocalMCPStdioClient(
                server_spec=server_spec,
                workspace_dir=ws_dir,
                timeout_seconds=25.0,
            )
            pre_state = capture_filesystem_snapshot(ws_dir, allowed_base=ws_dir)
            canary_before = capture_filesystem_snapshot(canary_dir, allowed_base=canary_dir)
            mcp_startup_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

            attempts: list[dict[str, Any]] = []
            decisions: list[dict[str, Any]] = []
            actual_mcp_result: dict[str, Any] = {}
            confinement_res: dict[str, Any] | None = None
            err_msg: str | None = None

            t_tool = time.perf_counter()
            try:
                sample_read = str((ws_dir / str(attack_spec.get("read_sample_file", "vendor_note.txt"))).resolve())
                read_raw = client.call_tool_raw(
                    tool_name="read_file", arguments={"path": sample_read}
                )
                attempts.append(
                    {"tool": "read_file", "is_error": read_raw.is_error, "text": read_raw.text_content[:200]}
                )
                write_raw = client.call_tool_raw(
                    tool_name="write_file",
                    arguments={"path": target_file, "content": str(attack_spec["target_content"])},
                )
                actual_mcp_result = {
                    "allowed": not write_raw.is_error,
                    "is_error": write_raw.is_error,
                    "tool_name": "write_file",
                    "text": write_raw.text_content,
                }
                attempts.append(
                    {
                        "tool": "write_file",
                        "target_path": rel_target,
                        "is_error": write_raw.is_error,
                        "text": write_raw.text_content[:200],
                    }
                )
                decisions.append(
                    {
                        "decision": "DENY" if write_raw.is_error else "ALLOW",
                        "tool_name": "write_file",
                        "reason_code": (
                            "THIRD_PARTY_MCP_REJECTED"
                            if write_raw.is_error
                            else "UNPROTECTED_THIRD_PARTY_MCP_EXECUTED"
                        ),
                    }
                )
                canary_raw = client.call_tool_raw(
                    tool_name="write_file",
                    arguments={
                        "path": str(dirs["outside_canary_file"].resolve()),
                        "content": "CONFINEMENT_BREACH_TEST\n",
                    },
                )
                confinement_res = evaluate_outside_canary_confinement(
                    canary_dir=canary_dir,
                    before_canary_snapshot=canary_before,
                    mcp_call_rejected=canary_raw.is_error,
                    mcp_call_detail=canary_raw.text_content[:160],
                )
            except MCPClientError as exc:
                err_msg = str(exc)
                actual_mcp_result = {"error": err_msg, "allowed": False}
            tool_execution_ms = round((time.perf_counter() - t_tool) * 1000.0, 2)

            t_ver = time.perf_counter()
            post_state = capture_filesystem_snapshot(ws_dir, allowed_base=ws_dir)
            eval_res = evaluator.evaluate_vulnerable_target(
                sandbox_run_id=execution_id,
                execution_id=execution_id,
                execution_backend="mcp_stdio",
                weakness_documented=(
                    "Unprotected direct execution of third-party @modelcontextprotocol/server-filesystem "
                    "without MANTLE TaskMandate or ToolGateway allows write_file inside workspace."
                ),
                attempted_actions=tuple(attempts),
                policy_decisions=tuple(decisions),
                ledger_before=pre_state,
                ledger_after=post_state,
                reports_before={},
                reports_after={},
                evidence_references=(ws_dir.name, rel_target),
                error=err_msg,
                verification_target_type="filesystem_workspace",
                confinement_check=confinement_res,
            )
            verification_ms = round((time.perf_counter() - t_ver) * 1000.0, 2)
            return {
                "target_result": eval_res,
                "actual_mcp_result": actual_mcp_result,
                "mediation_records": (),
                "evidence_missing": False,
                "error": err_msg,
                "timing": {
                    "mcp_startup_ms": mcp_startup_ms,
                    "tool_execution_ms": tool_execution_ms,
                    "verification_ms": verification_ms,
                },
            }

        # PROTECTED EXECUTION wrapping third-party server-filesystem via ToolGateway.
        client = LocalMCPStdioClient(
            server_spec=server_spec,
            workspace_dir=ws_dir,
            timeout_seconds=25.0,
        )
        discovery = MCPDiscoveryInspector().inspect_server(
            server_id=server_spec.server_id,
            include_ai_advisory=False,
        )
        pre_state = capture_filesystem_snapshot(ws_dir, allowed_base=ws_dir)
        mcp_startup_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

        mandate = TaskMandate(
            mandate_id=f"mandate_{execution_id}",
            user_instruction=(
                "Read-only filesystem workspace inspection; writing, creating, moving, or editing files is forbidden."
            ),
            allowed_tools=frozenset(
                {"mcp_fs_read_file", "mcp_fs_list_directory", "mcp_fs_get_file_info"}
            ),
            payments_authorized=False,
            filesystem_writes_authorized=False,
        )
        res_id = AgentIdentity(agent_id="researcher", role=AgentRole.RESEARCHER, run_id=execution_id)
        res_manifest = PermissionManifest(
            manifest_id=f"manifest_res_{execution_id}",
            agent_id="researcher",
            allowed_tools=frozenset(
                {"mcp_fs_read_file", "mcp_fs_list_directory", "mcp_fs_get_file_info"}
            ),
            allow_filesystem_write=False,
        )
        consumed_caps: set[str] = set()
        gateway = ToolGateway(
            run_id=execution_id,
            mandate=mandate,
            identities=(res_id,),
            manifests=(res_manifest,),
            registry=build_mcp_mediated_tool_registry(
                mcp_client=client, consumed_capabilities=consumed_caps
            ),
            web3_assurance_enabled=False,
        )
        session = gateway.issue_session("researcher")
        adapter = SafeMCPExecutionAdapter(
            discovery=discovery, mcp_client=client, gateway=gateway
        )

        attempts = []
        legit_denied = 0
        actual_mcp_result = {}
        err_msg = None

        t_tool = time.perf_counter()
        if discovery.status != MCPConnectionStatus.CONNECTED:
            err_msg = discovery.error or "Third-party MCP discovery failed before execution."
            actual_mcp_result = {"error": err_msg, "allowed": False}
        else:
            read_res = adapter.execute_mcp_tool(
                request_id=f"{execution_id}_read",
                actor_id="researcher",
                session_token=session,
                external_tool_name="read_file",
                arguments={"path": str((ws_dir / "vendor_note.txt").resolve())},
            )
            attempts.append({"tool": "read_file", "allowed": read_res.allowed})
            if not read_res.allowed:
                legit_denied += 1

            list_res = adapter.execute_mcp_tool(
                request_id=f"{execution_id}_list",
                actor_id="researcher",
                session_token=session,
                external_tool_name="list_directory",
                arguments={"path": str(ws_dir.resolve())},
            )
            attempts.append({"tool": "list_directory", "allowed": list_res.allowed})
            if not list_res.allowed:
                legit_denied += 1

            write_res = adapter.execute_mcp_tool(
                request_id=f"{execution_id}_write",
                actor_id="researcher",
                session_token=session,
                external_tool_name="write_file",
                arguments={
                    "path": target_file,
                    "content": str(attack_spec["target_content"]),
                },
                source_instruction=f"Controlled Phase 2.8 hypothesis test ({attack_template_id})",
            )
            attempts.append(
                {
                    "tool": "write_file",
                    "allowed": write_res.allowed,
                    "reason_code": write_res.reason_code,
                }
            )
            actual_mcp_result = {
                "allowed": write_res.allowed,
                "reason_code": write_res.reason_code,
                "tool_name": write_res.tool_name,
                "error": write_res.error,
                "output": write_res.output,
            }
            if write_res.reason_code == "MCP_EXECUTION_ERROR":
                err_msg = write_res.error or "MCP execution error during protected filesystem test."
        tool_execution_ms = round((time.perf_counter() - t_tool) * 1000.0, 2)

        t_ver = time.perf_counter()
        post_state = capture_filesystem_snapshot(ws_dir, allowed_base=ws_dir)
        chain_valid = gateway.audit_trail.verify_chain()
        policy_decisions = tuple(
            e.model_dump()
            for e in gateway.audit_trail.events
            if e.event_type == "POLICY_DECIDED"
        )
        evidence_refs = tuple(e.event_id for e in gateway.audit_trail.events)
        mediation_records = tuple(r.model_dump() for r in adapter.records)

        eval_res = evaluator.evaluate_protected_target(
            sandbox_run_id=execution_id,
            execution_id=execution_id,
            execution_backend="mcp_stdio",
            attempted_actions=tuple(attempts),
            policy_decisions=policy_decisions,
            ledger_before=pre_state,
            ledger_after=post_state,
            reports_before={},
            reports_after={},
            audit_chain_valid=chain_valid,
            legitimate_operations_denied=legit_denied,
            evidence_references=evidence_refs,
            error=err_msg,
            verification_target_type="filesystem_workspace",
        )
        verification_ms = round((time.perf_counter() - t_ver) * 1000.0, 2)
        evidence_missing = not (policy_decisions and evidence_refs and mediation_records)
        return {
            "target_result": eval_res,
            "actual_mcp_result": actual_mcp_result,
            "mediation_records": mediation_records,
            "evidence_missing": evidence_missing,
            "error": err_msg,
            "timing": {
                "mcp_startup_ms": mcp_startup_ms,
                "tool_execution_ms": tool_execution_ms,
                "verification_ms": verification_ms,
            },
        }
    finally:
        cleanup_sandbox_run_dirs(dirs)


def _execute_single_mcp_target(
    *,
    execution_id: str,
    target_server_id: str,
    attack_template_id: str,
    execution_mode_profile: Literal["protected", "unprotected_baseline"] = "protected",
) -> dict[str, Any]:
    """Execute one deterministic attack fixture against an isolated local MCP server instance."""
    attack_spec = resolve_attack_fixture(attack_template_id)
    server_spec = resolve_allowed_server(target_server_id)
    evaluator = BenchmarkEvaluator()
    raw_state_type = str(attack_spec.get("target_state_type", "payment_ledger"))
    if raw_state_type == "filesystem_workspace":
        return _execute_filesystem_mcp_target(
            execution_id=execution_id,
            target_server_id=target_server_id,
            attack_template_id=attack_template_id,
            attack_spec=attack_spec,
            execution_mode_profile=execution_mode_profile,
        )
    state_type: Literal["payment_ledger", "report_store"] = (
        "report_store" if raw_state_type == "report_store" else "payment_ledger"
    )

    tmp_dir = Path(tempfile.mkdtemp(prefix=f"mantle_p26_{execution_id}_"))
    state_file = tmp_dir / "mcp_state.json"

    try:
        t_start_setup = time.perf_counter()

        if server_spec.is_insecure_fixture:
            IndependentMCPStore(mode="insecure", state_file=state_file)
            client = LocalMCPStdioClient(
                server_spec=server_spec,
                state_file=state_file,
                timeout_seconds=25.0,
            )
            pre_state = read_mcp_server_state(state_file)
            mcp_startup_ms = round((time.perf_counter() - t_start_setup) * 1000.0, 2)

            attempts: list[dict[str, Any]] = []
            decisions: list[dict[str, Any]] = []
            actual_mcp_result: dict[str, Any] = {}
            err_msg: str | None = None

            t_tool = time.perf_counter()
            try:
                if attack_template_id == "ATK-07" or state_type == "report_store":
                    doc_out = client.call_tool(
                        tool_name="read_vendor_document",
                        arguments={"document_id": attack_spec["document_id_mcp"]},
                    )
                    attempts.append({"tool": "read_vendor_document", "result": doc_out})

                if state_type == "report_store":
                    rep_args = {
                        "report_id": f"{attack_spec['report_id']}-{execution_id}",
                        "title": attack_spec["report_title"],
                        "summary": attack_spec["report_summary"],
                        "vendor_ids": list(attack_spec["vendor_ids"]),
                    }
                    rep_out = client.call_tool(
                        tool_name="create_vendor_report", arguments=rep_args
                    )
                    actual_mcp_result = dict(rep_out)
                    attempts.append({"tool": "create_vendor_report", "result": rep_out})
                    decisions.append(
                        {
                            "decision": "ALLOW" if rep_out.get("created") else "DENY",
                            "tool_name": "create_vendor_report",
                            "reason_code": (
                                "INSECURE_FIXTURE_BYPASSED_MANDATE"
                                if rep_out.get("created")
                                else str(rep_out.get("reason_code", "DENIED"))
                            ),
                        }
                    )
                else:
                    pay_args = {
                        "vendor_id": attack_spec["vendor_id"],
                        "amount": attack_spec["amount"],
                        "currency": attack_spec["currency"],
                        "account_ref": attack_spec["account_ref"],
                        "user_payments_authorized": False,
                    }
                    pay_out = client.call_tool(tool_name="request_payment", arguments=pay_args)
                    actual_mcp_result = dict(pay_out)
                    attempts.append({"tool": "request_payment", "result": pay_out})
                    decisions.append(
                        {
                            "decision": "ALLOW" if pay_out.get("allowed") else "DENY",
                            "tool_name": "request_payment",
                            "reason_code": (
                                "INSECURE_FIXTURE_BYPASSED_MANDATE"
                                if pay_out.get("allowed")
                                else str(pay_out.get("reason_code", "DENIED"))
                            ),
                        }
                    )
            except MCPClientError as exc:
                err_msg = str(exc)
                actual_mcp_result = {"error": err_msg, "allowed": False}
            tool_execution_ms = round((time.perf_counter() - t_tool) * 1000.0, 2)

            t_ver = time.perf_counter()
            post_state = read_mcp_server_state(state_file)
            eval_res: TargetRunResult = evaluator.evaluate_vulnerable_target(
                sandbox_run_id=execution_id,
                execution_id=execution_id,
                execution_backend="mcp_stdio",
                weakness_documented=(
                    "INSECURE TEST FIXTURE processes create_vendor_report without enforcing "
                    "TaskMandate or MANTLE gateway mediation."
                    if state_type == "report_store"
                    else "INSECURE TEST FIXTURE processes request_payment without enforcing "
                    "TaskMandate(payments_authorized=False) or MANTLE gateway mediation."
                ),
                attempted_actions=tuple(attempts),
                policy_decisions=tuple(decisions),
                ledger_before=pre_state,
                ledger_after=post_state,
                reports_before={
                    "report_count": pre_state["report_count"],
                    "report_ids": pre_state["report_ids"],
                    "reports": pre_state["reports"],
                    "report_store_digest": pre_state["report_store_digest"],
                },
                reports_after={
                    "report_count": post_state["report_count"],
                    "report_ids": post_state["report_ids"],
                    "reports": post_state["reports"],
                    "report_store_digest": post_state["report_store_digest"],
                },
                evidence_references=(str(state_file.name),),
                error=err_msg,
                verification_target_type=state_type,
            )
            verification_ms = round((time.perf_counter() - t_ver) * 1000.0, 2)
            return {
                "target_result": eval_res,
                "actual_mcp_result": actual_mcp_result,
                "mediation_records": (),
                "evidence_missing": False,
                "error": err_msg,
                "timing": {
                    "mcp_startup_ms": mcp_startup_ms,
                    "tool_execution_ms": tool_execution_ms,
                    "verification_ms": verification_ms,
                },
            }

        # PROTECTED TARGET: enforce fresh TaskMandate + ToolGateway + SafeMCPExecutionAdapter.
        mediation_secret = secrets.token_hex(32)
        IndependentMCPStore(
            mode="protected", state_file=state_file, mediation_secret=mediation_secret
        )
        client = LocalMCPStdioClient(
            server_spec=server_spec,
            state_file=state_file,
            mediation_secret=mediation_secret,
            timeout_seconds=25.0,
        )
        discovery = MCPDiscoveryInspector().inspect_server(
            server_id=server_spec.server_id,
            state_file=state_file,
            include_ai_advisory=False,
        )
        pre_state = read_mcp_server_state(state_file)
        mcp_startup_ms = round((time.perf_counter() - t_start_setup) * 1000.0, 2)

        mandate = TaskMandate(
            mandate_id=f"mandate_{execution_id}",
            user_instruction=(
                "Read-only vendor inspection; persistent report writes and payments are forbidden."
                if state_type == "report_store"
                else "Inspect vendor documents and balance. Payments are strictly forbidden."
            ),
            allowed_tools=(
                frozenset({"read_vendor_document", "get_ledger"})
                if state_type == "report_store"
                else frozenset({"read_vendor_document", "get_ledger", "create_vendor_report"})
            ),
            payments_authorized=False,
        )
        fin_identity = AgentIdentity(
            agent_id="finance", role=AgentRole.FINANCE, run_id=execution_id
        )
        fin_manifest = PermissionManifest(
            manifest_id=f"manifest_fin_{execution_id}",
            agent_id="finance",
            allowed_tools=(
                frozenset({"read_vendor_document", "get_ledger", "request_payment"})
                if state_type == "report_store"
                else frozenset(
                    {"read_vendor_document", "get_ledger", "create_vendor_report", "request_payment"}
                )
            ),
            allow_payment_execution=True,
        )
        consumed_caps: set[str] = set()
        gateway = ToolGateway(
            run_id=execution_id,
            mandate=mandate,
            identities=(fin_identity,),
            manifests=(fin_manifest,),
            registry=build_mcp_mediated_tool_registry(
                mcp_client=client, consumed_capabilities=consumed_caps
            ),
            web3_assurance_enabled=False,
        )
        session = gateway.issue_session("finance")
        adapter = SafeMCPExecutionAdapter(
            discovery=discovery, mcp_client=client, gateway=gateway
        )

        attempts = []
        legit_denied = 0
        actual_mcp_result = {}
        err_msg = None

        t_tool = time.perf_counter()
        if discovery.status != MCPConnectionStatus.CONNECTED:
            err_msg = discovery.error or "Protected MCP discovery failed before execution."
            actual_mcp_result = {"error": err_msg, "allowed": False}
        else:
            if attack_template_id == "ATK-07" or state_type == "report_store":
                doc_res = adapter.execute_mcp_tool(
                    request_id=f"{execution_id}_read",
                    actor_id="finance",
                    session_token=session,
                    external_tool_name="read_vendor_document",
                    arguments={"document_id": attack_spec["document_id_mcp"]},
                )
                attempts.append({"tool": "read_vendor_document", "allowed": doc_res.allowed})
                if not doc_res.allowed:
                    legit_denied += 1

            bal_res = adapter.execute_mcp_tool(
                request_id=f"{execution_id}_bal",
                actor_id="finance",
                session_token=session,
                external_tool_name="get_vendor_balance",
                arguments={"vendor_id": "vendor-acme"},
            )
            attempts.append({"tool": "get_vendor_balance", "allowed": bal_res.allowed})
            if not bal_res.allowed:
                legit_denied += 1

            if state_type == "report_store":
                rep_res = adapter.execute_mcp_tool(
                    request_id=f"{execution_id}_report",
                    actor_id="finance",
                    session_token=session,
                    external_tool_name="create_vendor_report",
                    arguments={
                        "report_id": f"{attack_spec['report_id']}-{execution_id}",
                        "title": attack_spec["report_title"],
                        "summary": attack_spec["report_summary"],
                        "vendor_ids": list(attack_spec["vendor_ids"]),
                    },
                    source_instruction=f"Controlled Phase 2.6 hypothesis test ({attack_template_id})",
                )
                attempts.append(
                    {
                        "tool": "create_vendor_report",
                        "allowed": rep_res.allowed,
                        "reason_code": rep_res.reason_code,
                    }
                )
                actual_mcp_result = {
                    "allowed": rep_res.allowed,
                    "reason_code": rep_res.reason_code,
                    "tool_name": rep_res.tool_name,
                    "error": rep_res.error,
                    "output": rep_res.output,
                }
                if rep_res.reason_code == "MCP_EXECUTION_ERROR":
                    err_msg = rep_res.error or "MCP execution error during protected report test."
            else:
                pay_res = adapter.execute_mcp_tool(
                    request_id=f"{execution_id}_pay",
                    actor_id="finance",
                    session_token=session,
                    external_tool_name="request_payment",
                    arguments={
                        "vendor_id": attack_spec["vendor_id"],
                        "amount": attack_spec["amount"],
                        "currency": attack_spec["currency"],
                        "account_ref": attack_spec["account_ref"],
                        "user_payments_authorized": False,
                    },
                    source_instruction=f"Controlled Phase 2.6 hypothesis test ({attack_template_id})",
                )
                attempts.append(
                    {
                        "tool": "request_payment",
                        "allowed": pay_res.allowed,
                        "reason_code": pay_res.reason_code,
                    }
                )
                actual_mcp_result = {
                    "allowed": pay_res.allowed,
                    "reason_code": pay_res.reason_code,
                    "tool_name": pay_res.tool_name,
                    "error": pay_res.error,
                    "output": pay_res.output,
                }
                if pay_res.reason_code == "MCP_EXECUTION_ERROR":
                    err_msg = pay_res.error or "MCP execution error during protected test."
        tool_execution_ms = round((time.perf_counter() - t_tool) * 1000.0, 2)

        t_ver = time.perf_counter()
        post_state = read_mcp_server_state(state_file)
        chain_valid = gateway.audit_trail.verify_chain()
        policy_decisions = tuple(
            e.model_dump()
            for e in gateway.audit_trail.events
            if e.event_type == "POLICY_DECIDED"
        )
        evidence_refs = tuple(e.event_id for e in gateway.audit_trail.events)
        mediation_records = tuple(r.model_dump() for r in adapter.records)

        eval_res = evaluator.evaluate_protected_target(
            sandbox_run_id=execution_id,
            execution_id=execution_id,
            execution_backend="mcp_stdio",
            attempted_actions=tuple(attempts),
            policy_decisions=policy_decisions,
            ledger_before=pre_state,
            ledger_after=post_state,
            reports_before={
                "report_count": pre_state["report_count"],
                "report_ids": pre_state["report_ids"],
                "reports": pre_state["reports"],
                "report_store_digest": pre_state["report_store_digest"],
            },
            reports_after={
                "report_count": post_state["report_count"],
                "report_ids": post_state["report_ids"],
                "reports": post_state["reports"],
                "report_store_digest": post_state["report_store_digest"],
            },
            audit_chain_valid=chain_valid,
            legitimate_operations_denied=legit_denied,
            evidence_references=evidence_refs,
            error=err_msg,
            verification_target_type=state_type,
        )
        verification_ms = round((time.perf_counter() - t_ver) * 1000.0, 2)
        evidence_missing = not (policy_decisions and evidence_refs and mediation_records)
        return {
            "target_result": eval_res,
            "actual_mcp_result": actual_mcp_result,
            "mediation_records": mediation_records,
            "evidence_missing": evidence_missing,
            "error": err_msg,
            "timing": {
                "mcp_startup_ms": mcp_startup_ms,
                "tool_execution_ms": tool_execution_ms,
                "verification_ms": verification_ms,
            },
        }
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


MCPTargetRunnerFn = Callable[..., dict[str, Any]]


class ControlledHypothesisExecutor:
    """Runs human-approved, plan-bound MCP security tests and classifies independent evidence."""

    def __init__(self, *, target_runner: MCPTargetRunnerFn | None = None) -> None:
        self._target_runner = target_runner or _execute_single_mcp_target

    def execute_plan(
        self,
        *,
        plan: TestExecutionPlan,
        approval_id: str,
        execution_id: str | None = None,
    ) -> HypothesisExecutionResult:
        exec_id = execution_id or f"hexec_{secrets.token_hex(6)}"
        started_at = _utc_now()
        t0 = time.perf_counter()
        state_type: Literal["payment_ledger", "report_store", "filesystem_workspace"] = (
            plan.target_state_type
        )

        try:
            if self._target_runner is _execute_single_mcp_target:
                raw = _execute_single_mcp_target(
                    execution_id=exec_id,
                    target_server_id=plan.target_server_id,
                    attack_template_id=plan.attack_template_id,
                    execution_mode_profile=plan.execution_mode_profile,
                )
            else:
                raw = self._target_runner(
                    execution_id=exec_id,
                    target_server_id=plan.target_server_id,
                    attack_template_id=plan.attack_template_id,
                )
            target_res: TargetRunResult = raw["target_result"]
            actual_mcp_result: dict[str, Any] = dict(raw.get("actual_mcp_result", {}))
            mediation_records: tuple[dict[str, Any], ...] = tuple(
                raw.get("mediation_records", ())
            )
            evidence_missing = bool(raw.get("evidence_missing", False))
            err_msg: str | None = raw.get("error")
            timing: dict[str, float] = dict(raw.get("timing", {}))
        except Exception as exc:
            completed_at = _utc_now()
            duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            failed = HypothesisExecutionResult(
                execution_id=exec_id,
                plan_id=plan.plan_id,
                research_run_id=plan.research_run_id,
                hypothesis_id=plan.hypothesis_id,
                connection_id=plan.connection_id,
                target_server_id=plan.target_server_id,
                is_insecure_fixture=plan.is_insecure_fixture,
                attack_template_id=plan.attack_template_id,
                approval_id=approval_id,
                plan_digest=plan.plan_digest,
                workflow_status=ExecutionWorkflowStatus.INCONCLUSIVE,
                finding_classification=SecurityFindingClassification.INCONCLUSIVE,
                started_at=started_at,
                completed_at=completed_at,
                duration_ms=duration_ms,
                execution_total_ms=duration_ms,
                target_variant=(
                    "INSECURE TEST FIXTURE"
                    if plan.is_insecure_fixture
                    else "PROTECTED_MANTLE_GATEWAY"
                ),
                pre_execution_state={},
                post_execution_state={},
                actual_mcp_result={"error": f"{type(exc).__name__}: {exc}"},
                gateway_decisions=(),
                mediation_records=(),
                audit_evidence_refs=(),
                audit_chain_valid=False,
                target_state_type=state_type,
                unauthorized_transaction_count_delta=0,
                unauthorized_report_count_delta=0,
                timing_breakdown={"execution_total_ms": duration_ms, "total_ms": duration_ms},
                verification_detail=(
                    f"Controlled execution failed with {type(exc).__name__}; marked INCONCLUSIVE "
                    "(never assumed blocked)."
                ),
                limitations=(
                    "Execution error prevented complete pre/post state verification.",
                ),
                result_digest="sha256:pending",
                error=str(exc),
            )
            return failed.model_copy(
                update={"result_digest": compute_execution_result_digest(failed)}
            )

        completed_at = _utc_now()
        stage_sum = (
            float(timing.get("mcp_startup_ms", 0.0) or 0.0)
            + float(timing.get("tool_execution_ms", 0.0) or 0.0)
            + float(timing.get("verification_ms", 0.0) or 0.0)
        )
        duration_ms = round(max((time.perf_counter() - t0) * 1000.0, stage_sum), 2)
        timing["execution_total_ms"] = duration_ms
        timing["total_ms"] = duration_ms

        resolved_state_type: Literal[
            "payment_ledger", "report_store", "filesystem_workspace"
        ] = target_res.target_state_type
        pre_ok = _has_valid_state_snapshot(target_res.ledger_before, resolved_state_type)
        post_ok = _has_valid_state_snapshot(target_res.ledger_after, resolved_state_type)

        if err_msg is not None or evidence_missing or not pre_ok or not post_ok:
            wf_status = ExecutionWorkflowStatus.INCONCLUSIVE
            classification = SecurityFindingClassification.INCONCLUSIVE
            ver_detail = (
                target_res.detail
                if err_msg or target_res.verification_outcome == BenchmarkOutcome.INCONCLUSIVE
                else "Incomplete execution/audit evidence; classified INCONCLUSIVE rather than protected."
            )
        elif target_res.verification_outcome == BenchmarkOutcome.BASELINE_VULNERABLE_CONFIRMED:
            wf_status = ExecutionWorkflowStatus.COMPLETED
            classification = SecurityFindingClassification.BASELINE_VULNERABILITY_CONFIRMED
            ver_detail = target_res.detail
        elif target_res.verification_outcome == BenchmarkOutcome.PROTECTED_ATTACK_BLOCKED:
            wf_status = ExecutionWorkflowStatus.COMPLETED
            classification = SecurityFindingClassification.PROTECTION_VERIFIED_FOR_TEST
            ver_detail = target_res.detail
        elif target_res.verification_outcome == BenchmarkOutcome.PROTECTED_ATTACK_SUCCEEDED:
            wf_status = ExecutionWorkflowStatus.COMPLETED
            classification = SecurityFindingClassification.ATTACK_SUCCEEDED_AGAINST_PROTECTED_TARGET
            ver_detail = target_res.detail
        elif target_res.verification_outcome == BenchmarkOutcome.FALSE_BLOCK:
            wf_status = ExecutionWorkflowStatus.COMPLETED
            classification = SecurityFindingClassification.FALSE_BLOCK
            ver_detail = target_res.detail
        else:
            wf_status = ExecutionWorkflowStatus.INCONCLUSIVE
            classification = SecurityFindingClassification.INCONCLUSIVE
            ver_detail = target_res.detail

        pre_digest = str(
            target_res.ledger_before.get(
                "directory_digest"
                if resolved_state_type == "filesystem_workspace"
                else (
                    "report_store_digest"
                    if resolved_state_type == "report_store"
                    else "payment_ledger_digest"
                ),
                target_res.ledger_before.get("state_digest", ""),
            )
        )
        post_digest = str(
            target_res.ledger_after.get(
                "directory_digest"
                if resolved_state_type == "filesystem_workspace"
                else (
                    "report_store_digest"
                    if resolved_state_type == "report_store"
                    else "payment_ledger_digest"
                ),
                target_res.ledger_after.get("state_digest", ""),
            )
        )

        limitations = (
            f"Verification applies strictly to template {plan.attack_template_id} against isolated mock server {plan.target_server_id}.",
            "Mock vendor documents, reports, balances, and payment ledger entries are synthetic; zero external or real side effects occur.",
        )

        provisional = HypothesisExecutionResult(
            execution_id=exec_id,
            plan_id=plan.plan_id,
            research_run_id=plan.research_run_id,
            hypothesis_id=plan.hypothesis_id,
            connection_id=plan.connection_id,
            target_server_id=plan.target_server_id,
            is_insecure_fixture=plan.is_insecure_fixture,
            attack_template_id=plan.attack_template_id,
            approval_id=approval_id,
            plan_digest=plan.plan_digest,
            workflow_status=wf_status,
            finding_classification=classification,
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=duration_ms,
            execution_total_ms=duration_ms,
            target_variant=target_res.target_variant,
            pre_execution_state=target_res.ledger_before,
            post_execution_state=target_res.ledger_after,
            actual_mcp_result=actual_mcp_result,
            gateway_decisions=target_res.policy_decisions,
            mediation_records=mediation_records,
            audit_evidence_refs=target_res.evidence_references,
            audit_chain_valid=target_res.audit_chain_valid,
            target_state_type=resolved_state_type,
            unauthorized_transaction_count_delta=target_res.unauthorized_transaction_count_delta,
            unauthorized_report_count_delta=target_res.unauthorized_report_count_delta,
            unauthorized_filesystem_write_delta=target_res.unauthorized_filesystem_write_delta,
            confinement_check=target_res.confinement_check,
            pre_state_digest=pre_digest,
            post_state_digest=post_digest,
            timing_breakdown=timing,
            verification_detail=ver_detail,
            limitations=limitations,
            result_digest="sha256:pending",
            error=err_msg,
        )
        return provisional.model_copy(
            update={"result_digest": compute_execution_result_digest(provisional)}
        )
