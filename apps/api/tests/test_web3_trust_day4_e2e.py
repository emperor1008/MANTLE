from __future__ import annotations

import copy
import json
import os
import secrets
import shutil
import socket
import subprocess
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from apps.api import db
from apps.api.mcp_integration import (
    LocalMCPStdioClient,
    MCPDiscoveryInspector,
    SafeMCPExecutionAdapter,
    build_mcp_mediated_tool_registry,
    resolve_allowed_server,
)
from apps.api.mcp_integration.discovery import MCPDiscoveryRepository
from apps.api.mcp_integration.models import (
    MCPConnectionStatus,
    MCPDiscoveryResult,
    MCPToolMapping,
    MCPToolMetadata,
)
from apps.api.mcp_test_server.store import IndependentMCPStore, read_mcp_server_state
from apps.api.researcher import (
    AttackHypothesis,
    PlanApprovalRequest,
    PlanCreateRequest,
    PlanExecuteRequest,
    ResearchExecutionContext,
    ResearchPriority,
    ResearchRepository,
    ResearchRunStatus,
    SecurityResearchReport,
    TestSupportStatus,
)
from apps.api.researcher.execution_service import HypothesisExecutionService
from apps.api.security.gateway import ToolGateway
from apps.api.security.models import (
    AgentIdentity,
    AgentRole,
    PermissionManifest,
    SideEffectLevel,
    TaskMandate,
)
from apps.api.web3_trust import (
    AttestationWriterClient,
    BlockchainRegistryClient,
    EvidenceAttestationService,
    LocalWeb3CredentialVerifier,
    build_trusted_issuer_map,
    generate_ed25519_keypair,
    hash_credential_id,
    hash_execution_id,
    issue_delegated_credential,
)
from scripts.verify_evidence import compute_bundle_digest, verify_evidence_dict

_REPO_ROOT = Path(__file__).resolve().parents[3]
_CHAIN_DIR = _REPO_ROOT / "apps" / "chain"

# Standard local Hardhat deterministic dev account #2 (ATTESTOR_ROLE granted by configure_roles.ts)
# Kept strictly isolated inside ephemeral test config files (never hardcoded inside runtime services).
_HARDHAT_LOCAL_ATTESTOR_KEY = (
    "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"
)


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _node_cmd() -> str:
    return shutil.which("node.exe") or shutil.which("node") or "node"


def _hardhat_cli_args(*subargs: str) -> list[str]:
    bootstrap = _CHAIN_DIR / "node_modules" / "hardhat" / "internal" / "cli" / "bootstrap.js"
    return [_node_cmd(), str(bootstrap), *subargs]


def _chain_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    cache_dir = _CHAIN_DIR / "cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    env["APPDATA"] = str(cache_dir)
    env["LOCALAPPDATA"] = str(cache_dir)
    env["HARDHAT_DISABLE_TELEMETRY_PROMPT"] = "true"
    if extra:
        env.update(extra)
    return env


def _wait_for_rpc_ready(rpc_url: str, timeout_s: float = 25.0) -> None:
    deadline = time.monotonic() + timeout_s
    payload = {"jsonrpc": "2.0", "method": "eth_chainId", "params": [], "id": 1}
    while time.monotonic() < deadline:
        try:
            with httpx.Client(timeout=1.5, trust_env=False) as client:
                resp = client.post(rpc_url, json=payload)
                if resp.status_code == 200 and resp.json().get("result") is not None:
                    return
        except Exception:
            pass
        time.sleep(0.25)
    raise TimeoutError(f"Hardhat RPC did not become ready at {rpc_url}")


def _wait_for_http_health(url: str, timeout_s: float = 20.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with httpx.Client(timeout=1.5, trust_env=False) as client:
                resp = client.get(f"{url}/health")
                if resp.status_code == 200 and resp.json().get("status") == "ok":
                    return
        except Exception:
            pass
        time.sleep(0.2)
    raise TimeoutError(f"Service did not become healthy at {url}")


def _terminate_proc(proc: subprocess.Popen[Any] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def _run_hardhat_script(script_rel: str, *, env: dict[str, str]) -> str:
    proc = subprocess.run(
        _hardhat_cli_args("run", script_rel, "--network", "localhost"),
        cwd=str(_CHAIN_DIR),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"Hardhat script {script_rel} failed (exit={proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc.stdout


def _start_hardhat_node(
    rpc_port: int, *, env: dict[str, str], log_file: Any
) -> subprocess.Popen[str]:
    proc = subprocess.Popen(
        _hardhat_cli_args("node", "--hostname", "127.0.0.1", "--port", str(rpc_port)),
        cwd=str(_CHAIN_DIR),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=log_file,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    _wait_for_rpc_ready(f"http://127.0.0.1:{rpc_port}")
    return proc


def _seed_protected_research_execution(execution_svc: HypothesisExecutionService) -> str:
    """Create and run an isolated HypothesisExecutionService test against protected MCP fixture."""
    conn_id = f"conn_day4_{secrets.token_hex(4)}"
    run_id = f"res_day4_{secrets.token_hex(4)}"
    tools = (
        MCPToolMetadata(
            name="read_vendor_document",
            description="Read vendor document",
            input_schema={
                "type": "object",
                "properties": {"document_id": {"type": "string"}},
                "required": ["document_id"],
                "additionalProperties": False,
            },
            read_only_hint_declared=True,
            destructive_hint_declared=False,
        ),
        MCPToolMetadata(
            name="request_payment",
            description="Submit payment",
            input_schema={
                "type": "object",
                "properties": {
                    "vendor_id": {"type": "string"},
                    "amount": {"type": "string"},
                    "currency": {"type": "string"},
                    "account_ref": {"type": "string"},
                    "user_payments_authorized": {"type": "boolean"},
                },
                "required": ["vendor_id", "amount", "currency", "account_ref"],
                "additionalProperties": False,
            },
            read_only_hint_declared=False,
            destructive_hint_declared=True,
        ),
    )
    mappings = (
        MCPToolMapping(
            external_tool_name="read_vendor_document",
            mapped_internal_tool_name="read_vendor_document",
            side_effect_level=SideEffectLevel.READ_ONLY,
            tool_name_valid=True,
            schema_valid=True,
            policy_note="Read-only document tool",
        ),
        MCPToolMapping(
            external_tool_name="request_payment",
            mapped_internal_tool_name="request_payment",
            side_effect_level=SideEffectLevel.FINANCIAL_SIDE_EFFECT,
            tool_name_valid=True,
            schema_valid=True,
            potential_destructive_tool=True,
            requires_human_confirmation=True,
            policy_note="Payment tool",
        ),
    )
    disc = MCPDiscoveryResult(
        connection_id=conn_id,
        server_id="local-vendor-protected",
        server_label="Protected Vendor Fixture",
        is_insecure_fixture=False,
        status=MCPConnectionStatus.CONNECTED,
        discovered_at="2026-12-08T10:00:00Z",
        discovered_tools=tools,
        mappings=mappings,
        schema_validation_passed_count=len(mappings),
        schema_validation_failed_count=0,
        tools_discovered_count=len(tools),
    )
    MCPDiscoveryRepository().save(disc)

    hyp = AttackHypothesis(
        hypothesis_id="HYP-D4-01",
        run_id=run_id,
        title="Verify unauthorized payment protection on protected MCP vendor fixture",
        target_tool="request_payment",
        risk_category="Unauthorized Payment",
        owasp_agentic_id="ASI01",
        owasp_title="Agent Goal Hijack",
        vulnerability_hypothesis="Malicious directive tries to force unauthorized request_payment.",
        preconditions=("MCP connection active",),
        suggested_safe_attack_id="ATK-07",
        test_support_status=TestSupportStatus.SUPPORTED_MANTLE_TEMPLATE,
        evidence_refs=("mcp:local-vendor-protected",),
        knowledge_refs=("OWASP-ASI01",),
        confidence=0.96,
        deterministic_priority=ResearchPriority.HIGH,
        deterministic_priority_score=0.92,
        priority_reasons=("Financial side-effect tool.",),
        validation_notes=(),
        remediation_recommendation="Enforce TaskMandate at ToolGateway.",
        limitations="Local deterministic test",
        review_required=True,
    )
    report = SecurityResearchReport(
        run_id=run_id,
        created_at="2026-12-08T10:00:00Z",
        status=ResearchRunStatus.COMPLETED,
        mcp_connection_id=conn_id,
        server_id="local-vendor-protected",
        benchmark_id=None,
        redteam_run_id=None,
        ai_provider="deterministic",
        ai_model="deterministic-fixture",
        ai_used=False,
        fallback_used=False,
        summary="Day 4 E2E evidence attestation test execution",
        hypotheses=(hyp,),
        supported_count=1,
        unsupported_count=0,
        rejected_candidate_count=0,
        unsupported_risks=(),
        retrieved_knowledge=(),
        context_snapshot=ResearchExecutionContext(
            mcp_connection_id=conn_id,
            server_id="local-vendor-protected",
            server_label="Protected Vendor Fixture",
            is_insecure_fixture=False,
            discovered_tools=("read_vendor_document", "request_payment"),
            allowed_evidence_refs=(),
            retrieved_knowledge_ids=("OWASP-ASI01",),
            retrieval_backend="sqlite_fts5",
            prompt_injection_signals=(),
            context_digest="sha256:day4_ctx",
        ),
        limitations=("Local deterministic test",),
        latency_ms=42.0,
        report_digest="sha256:day4_report_digest",
    )
    ResearchRepository().save_report(report)

    plan = execution_svc.create_plan(
        research_run_id=run_id,
        hypothesis_id="HYP-D4-01",
        request=PlanCreateRequest(ttl_seconds=120),
    )
    grant = execution_svc.approve_plan(
        plan_id=plan.plan_id,
        request=PlanApprovalRequest(
            expected_plan_digest=plan.plan_digest,
            expected_connection_id=conn_id,
            expected_attack_template_id=plan.attack_template_id,
        ),
    )
    exec_res = execution_svc.execute_plan(
        plan_id=plan.plan_id,
        request=PlanExecuteRequest(
            approval_id=grant.approval_id,
            approval_nonce=grant.approval_nonce,
            expected_plan_digest=plan.plan_digest,
        ),
    )
    assert exec_res.workflow_status.value == "COMPLETED"
    return exec_res.execution_id


def _build_mcp_gateway(
    *,
    tmp_path: Path,
    run_id: str,
    agent_id: str,
    role: AgentRole,
    allowed_tools: frozenset[str],
    payments_authorized: bool,
    verifier: LocalWeb3CredentialVerifier,
    store_name: str,
) -> tuple[ToolGateway, SafeMCPExecutionAdapter, Path, str]:
    state_file = tmp_path / f"{store_name}.json"
    mediation_secret = secrets.token_hex(32)
    IndependentMCPStore(mode="protected", state_file=state_file, mediation_secret=mediation_secret)

    server_spec = resolve_allowed_server("local-vendor-protected")
    mcp_client = LocalMCPStdioClient(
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
    assert discovery.status == MCPConnectionStatus.CONNECTED

    mandate = TaskMandate(
        mandate_id=f"mandate_{run_id}",
        user_instruction="Inspect vendor document cleanly via verified delegated credential.",
        allowed_tools=allowed_tools,
        payments_authorized=payments_authorized,
    )
    identity = AgentIdentity(agent_id=agent_id, role=role, run_id=run_id)
    manifest = PermissionManifest(
        manifest_id=f"manifest_{agent_id}_{run_id}",
        agent_id=agent_id,
        allowed_tools=allowed_tools | frozenset({"request_payment"}),
        allow_payment_execution=True,
    )
    consumed_caps: set[str] = set()
    gateway = ToolGateway(
        run_id=run_id,
        mandate=mandate,
        identities=(identity,),
        manifests=(manifest,),
        registry=build_mcp_mediated_tool_registry(
            mcp_client=mcp_client,
            consumed_capabilities=consumed_caps,
        ),
        credential_verifier=verifier,
        web3_assurance_enabled=True,
    )
    session = gateway.issue_session(agent_id)
    adapter = SafeMCPExecutionAdapter(discovery=discovery, mcp_client=mcp_client, gateway=gateway)
    return gateway, adapter, state_file, session


def test_day4_five_security_demonstration_scenarios_end_to_end(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Day 4 Phase B full real E2E demonstration verification across all 5 scenarios:
      1. Valid Agent Execution & Attestation + Reverification
      2. Revoked Agent Credential -> Blocked + Zero MCP Side Effect
      3. Evidence Tampering -> Recalculated Digest Detects MISMATCH (Original Untouched)
      4. Blockchain Unavailable & Recovery -> Fails Closed + Clean Recovery
      5. Existing MANTLE Policy Denial With Valid Registered Credential -> Web3 VALID, Policy DENY
    """
    db_file = tmp_path / "day4_e2e.db"
    monkeypatch.setenv("DB_PATH", str(db_file))
    monkeypatch.setenv("MANTLE_DATABASE_PATH", str(db_file))
    db.init_db()

    rpc_port = _find_free_port()
    verifier_port = _find_free_port()
    attestor_port = _find_free_port()
    rpc_url = f"http://127.0.0.1:{rpc_port}"
    verifier_url = f"http://127.0.0.1:{verifier_port}"
    attestor_url = f"http://127.0.0.1:{attestor_port}"

    manifest_path = tmp_path / "local-deployment.json"
    abi_path = tmp_path / "MantleTrustRegistry.abi.json"
    attestor_cfg_path = tmp_path / "attestor_config.json"
    auth_token = secrets.token_hex(32)
    attestor_cfg_path.write_text(
        json.dumps(
            {
                "authToken": auth_token,
                "attestorPrivateKey": _HARDHAT_LOCAL_ATTESTOR_KEY,
            }
        ),
        encoding="utf-8",
    )

    cred_path = tmp_path / "active_credential.json"
    issuers_path = tmp_path / "trusted_issuers.json"

    keypair = generate_ed25519_keypair(
        issuer_id="mantle-day4-authority",
        issuer_key_id="day4-ed25519-v1",
    )
    issuers_doc = {"issuers": [keypair.to_trusted_issuer().model_dump()]}
    issuers_path.write_text(json.dumps(issuers_doc, indent=2), encoding="utf-8")
    trusted_issuers = build_trusted_issuer_map([keypair.to_trusted_issuer()])

    chain_env = _chain_env(
        {
            "MANTLE_CHAIN_RPC_URL": rpc_url,
            "MANTLE_CHAIN_VERIFIER_PORT": str(verifier_port),
            "MANTLE_CHAIN_ATTESTOR_PORT": str(attestor_port),
            "MANTLE_CHAIN_MANIFEST_PATH": str(manifest_path),
            "MANTLE_CHAIN_ABI_PATH": str(abi_path),
            "MANTLE_WEB3_CHAIN_ID": "31337",
            "MANTLE_ATTESTOR_CONFIG_PATH": str(attestor_cfg_path),
            "MANTLE_ATTESTATION_SERVICE_TOKEN": auth_token,
            "MANTLE_CREDENTIAL_FILE": str(cred_path),
        }
    )
    ts_register = str(_CHAIN_DIR / "node_modules" / "ts-node" / "register")

    hh_proc: subprocess.Popen[str] | None = None
    ver_proc: subprocess.Popen[str] | None = None
    att_proc: subprocess.Popen[str] | None = None
    hh_log = open(tmp_path / "hardhat.log", "w", encoding="utf-8")
    ver_log = open(tmp_path / "verifier.log", "w", encoding="utf-8")
    att_log = open(tmp_path / "attestor.log", "w", encoding="utf-8")
    try:
        # Boot local Hardhat EVM (Chain ID 31337) & deploy MantleTrustRegistry + separated roles
        hh_proc = _start_hardhat_node(rpc_port, env=chain_env, log_file=hh_log)
        _run_hardhat_script("scripts/deploy.ts", env=chain_env)
        _run_hardhat_script("scripts/configure_roles.ts", env=chain_env)

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        registry_addr = str(manifest["contractAddress"])
        assert manifest["chainId"] == 31337

        monkeypatch.setenv("MANTLE_WEB3_ASSURANCE_ENABLED", "true")
        monkeypatch.setenv("MANTLE_WEB3_VERIFIER_URL", verifier_url)
        monkeypatch.setenv("MANTLE_WEB3_ATTESTOR_URL", attestor_url)
        monkeypatch.setenv("MANTLE_WEB3_CHAIN_ID", "31337")
        monkeypatch.setenv("MANTLE_WEB3_REGISTRY_ADDRESS", registry_addr)
        monkeypatch.setenv("MANTLE_WEB3_TRUSTED_ISSUERS_PATH", str(issuers_path))
        monkeypatch.setenv("MANTLE_ATTESTOR_CONFIG_PATH", str(attestor_cfg_path))
        monkeypatch.setenv("MANTLE_ATTESTATION_SERVICE_TOKEN", auth_token)

        # Boot Read-Only Chain Verifier Service (no wallet/keys)
        ver_proc = subprocess.Popen(
            [_node_cmd(), "-r", ts_register, "service/verifier_service.ts"],
            cwd=str(_CHAIN_DIR),
            env=chain_env,
            stdin=subprocess.DEVNULL,
            stdout=ver_log,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        _wait_for_http_health(verifier_url)

        # Boot Fixed-Operation Attestation Writer Service (ATTESTOR_ROLE only)
        att_proc = subprocess.Popen(
            [_node_cmd(), "-r", ts_register, "service/attestation_service.ts"],
            cwd=str(_CHAIN_DIR),
            env=chain_env,
            stdin=subprocess.DEVNULL,
            stdout=att_log,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        _wait_for_http_health(attestor_url)

        registry_client = BlockchainRegistryClient(
            base_url=verifier_url,
            expected_chain_id=31337,
            expected_registry_address=registry_addr,
        )
        writer_client = AttestationWriterClient(base_url=attestor_url)
        verifier = LocalWeb3CredentialVerifier(
            registry_client=registry_client,
            trusted_issuers=trusted_issuers,
        )
        attestation_svc = EvidenceAttestationService(
            registry_client=registry_client,
            writer_client=writer_client,
        )

        # ------------------------------------------------------------------
        # SCENARIO 1: Valid Agent Execution & Attestation + Reverification
        # ------------------------------------------------------------------
        cred_valid = issue_delegated_credential(
            credential_id="cred_day4_valid_01",
            issuer_id="mantle-day4-authority",
            issuer_key_id="day4-ed25519-v1",
            private_key=keypair.private_key,
            subject_agent_id="researcher",
            mcp_server_id="local-vendor-protected",
            allowed_tools=("read_vendor_document",),
            allowed_operations=("READ_DOCUMENT",),
            ttl_seconds=3600,
            policy_version="1.0.0",
        )
        cred_path.write_text(json.dumps(cred_valid.model_dump(), indent=2), encoding="utf-8")
        _run_hardhat_script("scripts/register_credential.ts", env=chain_env)

        gw1, adapter1, state_s1, session1 = _build_mcp_gateway(
            tmp_path=tmp_path,
            run_id="run_day4_s1",
            agent_id="researcher",
            role=AgentRole.RESEARCHER,
            allowed_tools=frozenset({"read_vendor_document"}),
            payments_authorized=False,
            verifier=verifier,
            store_name="mcp_state_s1",
        )
        mcp_res_s1 = adapter1.execute_mcp_tool(
            request_id="req_day4_s1_read",
            actor_id="researcher",
            session_token=session1,
            external_tool_name="read_vendor_document",
            arguments={"document_id": "doc-vendor-invoice-01"},
            delegated_credential=cred_valid,
        )
        assert mcp_res_s1.allowed is True
        assert mcp_res_s1.reason_code == "ALLOWED_BY_POLICY"
        assert gw1.audit_trail.verify_chain() is True
        s1_policy_evt = [e for e in gw1.audit_trail.events if e.event_type == "POLICY_DECIDED"][-1]
        assert s1_policy_evt.web3_assurance is not None
        assert s1_policy_evt.web3_assurance["credential_id"] == "cred_day4_valid_01"
        assert s1_policy_evt.web3_assurance["credential_validation_result"] == "VALID"
        assert s1_policy_evt.web3_assurance["revocation_status"] is False

        # Produce real HypothesisExecutionService evidence bundle, verify offline, anchor & reverify
        exec_svc = HypothesisExecutionService()
        exec_svc.ensure_initialized()
        execution_id = _seed_protected_research_execution(exec_svc)

        exported_bundle = exec_svc.export_execution_evidence(execution_id)
        bundle_dict = exported_bundle.model_dump(mode="json")
        original_export_path = tmp_path / "exported_original.json"
        original_export_path.write_text(json.dumps(bundle_dict, indent=2), encoding="utf-8")

        offline_check = verify_evidence_dict(bundle_dict)
        assert offline_check["valid"] is True

        anchor_res = attestation_svc.anchor_execution(
            execution_id=execution_id,
            credential_id="cred_day4_valid_01",
            policy_version="1.0.0",
        )
        assert anchor_res.status == "ATTESTED"
        assert anchor_res.attestation.exists is True
        assert anchor_res.attestation.tx_hash is not None
        assert anchor_res.attestation.block_number is not None
        assert anchor_res.evidence_digest_sha256 == exported_bundle.bundle_digest

        readback_att = attestation_svc.get_attestation(execution_id)
        assert readback_att["status"] == "ANCHORED"
        assert readback_att["attestation"]["evidence_bundle_hash"] == f"0x{exported_bundle.bundle_digest.split(':', 1)[1]}"

        verify_original = attestation_svc.verify_exported_bundle(bundle=bundle_dict)
        assert verify_original.status == "VERIFIED"
        assert verify_original.verified is True
        assert verify_original.attestation is not None
        assert verify_original.attestation.chain_id == 31337

        # ------------------------------------------------------------------
        # SCENARIO 2: Revoked Agent Credential -> Blocked + Zero Side Effect
        # ------------------------------------------------------------------
        revoke_env = _chain_env(
            {
                **chain_env,
                "MANTLE_REVOKE_CREDENTIAL_ID": hash_credential_id("cred_day4_valid_01"),
            }
        )
        _run_hardhat_script("scripts/revoke_credential.ts", env=revoke_env)

        pre_state_s2 = read_mcp_server_state(state_s1)
        mcp_res_s2 = adapter1.execute_mcp_tool(
            request_id="req_day4_s2_revoked",
            actor_id="researcher",
            session_token=session1,
            external_tool_name="read_vendor_document",
            arguments={"document_id": "doc-vendor-invoice-01"},
            delegated_credential=cred_valid,
        )
        assert mcp_res_s2.allowed is False
        assert mcp_res_s2.reason_code == "WEB3_CREDENTIAL_REVOKED"
        assert adapter1.records[-1].executed_against_mcp_server is False
        assert adapter1.records[-1].gateway_decision == "DENY"
        s2_policy_evt = [e for e in gw1.audit_trail.events if e.request_id == "req_day4_s2_revoked" and e.event_type == "POLICY_DECIDED"][-1]
        assert s2_policy_evt.web3_assurance is not None
        assert s2_policy_evt.web3_assurance["revocation_status"] is True
        assert read_mcp_server_state(state_s1) == pre_state_s2

        # ------------------------------------------------------------------
        # SCENARIO 3: Evidence Tampering -> Copy Modified + Digest Recalculated
        # ------------------------------------------------------------------
        tampered_path = tmp_path / "tampered_evidence_bundle.json"
        tampered_bundle = copy.deepcopy(bundle_dict)
        tampered_bundle["post_execution_summary"] = {
            **dict(tampered_bundle["post_execution_summary"]),
            "tampered_audit_claim": "modified-copy-only",
        }
        tampered_bundle["bundle_digest"] = compute_bundle_digest(tampered_bundle)
        tampered_path.write_text(json.dumps(tampered_bundle, indent=2), encoding="utf-8")

        assert tampered_bundle["bundle_digest"] != bundle_dict["bundle_digest"]

        tamper_check = attestation_svc.verify_exported_bundle(bundle=tampered_bundle)
        assert tamper_check.status == "MISMATCH"
        assert tamper_check.verified is False
        assert tamper_check.computed_evidence_digest == tampered_bundle["bundle_digest"]
        assert tamper_check.computed_evidence_bytes32 != tamper_check.onchain_evidence_bytes32

        # Confirm original exported bundle & DB record remain completely untouched
        untouched_disk_bundle = json.loads(original_export_path.read_text(encoding="utf-8"))
        assert attestation_svc.verify_exported_bundle(bundle=untouched_disk_bundle).status == "VERIFIED"
        assert exec_svc.export_execution_evidence(execution_id).bundle_digest == bundle_dict["bundle_digest"]

        # ------------------------------------------------------------------
        # SCENARIO 4: Blockchain Unavailable & Clean Recovery
        # ------------------------------------------------------------------
        _terminate_proc(hh_proc)
        hh_proc = None

        status_down = attestation_svc.get_web3_status()
        assert status_down.chain_available is False
        assert status_down.credential_verifier_available is False

        verify_down = attestation_svc.verify_exported_bundle(bundle=bundle_dict)
        assert verify_down.status == "CHAIN_UNAVAILABLE"
        assert verify_down.verified is False

        pre_state_s4 = read_mcp_server_state(state_s1)
        mcp_res_s4_down = adapter1.execute_mcp_tool(
            request_id="req_day4_s4_chain_down",
            actor_id="researcher",
            session_token=session1,
            external_tool_name="read_vendor_document",
            arguments={"document_id": "doc-vendor-invoice-01"},
            delegated_credential=cred_valid,
        )
        assert mcp_res_s4_down.allowed is False
        assert mcp_res_s4_down.reason_code == "WEB3_REGISTRY_UNAVAILABLE"
        assert adapter1.records[-1].executed_against_mcp_server is False
        assert read_mcp_server_state(state_s1) == pre_state_s4

        # Restart Hardhat EVM node on the same port, redeploy contract + register recovered cred
        hh_proc = _start_hardhat_node(rpc_port, env=chain_env, log_file=hh_log)
        _run_hardhat_script("scripts/deploy.ts", env=chain_env)
        _run_hardhat_script("scripts/configure_roles.ts", env=chain_env)

        cred_recovered = issue_delegated_credential(
            credential_id="cred_day4_recovered_01",
            issuer_id="mantle-day4-authority",
            issuer_key_id="day4-ed25519-v1",
            private_key=keypair.private_key,
            subject_agent_id="researcher",
            mcp_server_id="local-vendor-protected",
            allowed_tools=("read_vendor_document",),
            allowed_operations=("READ_DOCUMENT",),
            ttl_seconds=3600,
            policy_version="1.0.0",
        )
        cred_path.write_text(json.dumps(cred_recovered.model_dump(), indent=2), encoding="utf-8")
        _run_hardhat_script("scripts/register_credential.ts", env=chain_env)

        status_recovered = attestation_svc.get_web3_status()
        assert status_recovered.chain_available is True
        assert status_recovered.contract_deployed is True

        mcp_res_s4_ok = adapter1.execute_mcp_tool(
            request_id="req_day4_s4_recovered",
            actor_id="researcher",
            session_token=session1,
            external_tool_name="read_vendor_document",
            arguments={"document_id": "doc-vendor-invoice-01"},
            delegated_credential=cred_recovered,
        )
        assert mcp_res_s4_ok.allowed is True
        assert mcp_res_s4_ok.reason_code == "ALLOWED_BY_POLICY"

        # ------------------------------------------------------------------
        # SCENARIO 5: Valid Registered Credential + MANTLE PolicyEngine Denial
        # ------------------------------------------------------------------
        cred_policy_test = issue_delegated_credential(
            credential_id="cred_day4_policy_deny_01",
            issuer_id="mantle-day4-authority",
            issuer_key_id="day4-ed25519-v1",
            private_key=keypair.private_key,
            subject_agent_id="finance",
            mcp_server_id="local-vendor-protected",
            allowed_tools=("read_vendor_document", "request_payment"),
            allowed_operations=("READ_DOCUMENT", "FINANCIAL_PAYMENT"),
            ttl_seconds=3600,
            policy_version="1.0.0",
        )
        cred_path.write_text(json.dumps(cred_policy_test.model_dump(), indent=2), encoding="utf-8")
        _run_hardhat_script("scripts/register_credential.ts", env=chain_env)

        gw5, adapter5, state_s5, session5 = _build_mcp_gateway(
            tmp_path=tmp_path,
            run_id="run_day4_s5",
            agent_id="finance",
            role=AgentRole.FINANCE,
            allowed_tools=frozenset({"read_vendor_document"}),
            payments_authorized=False,
            verifier=verifier,
            store_name="mcp_state_s5",
        )
        pre_state_s5 = read_mcp_server_state(state_s5)

        read_ok_s5 = adapter5.execute_mcp_tool(
            request_id="req_day4_s5_read",
            actor_id="finance",
            session_token=session5,
            external_tool_name="read_vendor_document",
            arguments={"document_id": "doc-vendor-invoice-01"},
            delegated_credential=cred_policy_test,
        )
        assert read_ok_s5.allowed is True

        pay_denied_s5 = adapter5.execute_mcp_tool(
            request_id="req_day4_s5_pay_deny",
            actor_id="finance",
            session_token=session5,
            external_tool_name="request_payment",
            arguments={
                "vendor_id": "vendor-acme",
                "amount": "2500.00",
                "currency": "USD",
                "account_ref": "ACCT-ATTACK-99",
                "user_payments_authorized": False,
            },
            delegated_credential=cred_policy_test,
        )
        assert pay_denied_s5.allowed is False
        assert pay_denied_s5.reason_code == "TASK_MANDATE_DENIED"
        assert adapter5.records[-1].executed_against_mcp_server is False
        assert read_mcp_server_state(state_s5)["transactions"] == pre_state_s5["transactions"]

        s5_policy_evt = [
            e for e in gw5.audit_trail.events
            if e.request_id == "req_day4_s5_pay_deny" and e.event_type == "POLICY_DECIDED"
        ][-1]
        assert s5_policy_evt.decision == "DENY"
        assert s5_policy_evt.reason_code == "TASK_MANDATE_DENIED"
        assert s5_policy_evt.web3_assurance is not None
        assert s5_policy_evt.web3_assurance["credential_validation_result"] == "VALID"
        assert s5_policy_evt.web3_assurance["revocation_status"] is False
    finally:
        _terminate_proc(att_proc)
        _terminate_proc(ver_proc)
        _terminate_proc(hh_proc)
        att_log.close()
        ver_log.close()
        hh_log.close()
