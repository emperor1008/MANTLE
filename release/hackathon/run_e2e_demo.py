"""Non-destructive Hackathon live stack walkthrough & telemetry script.

Designed to run against a live stack started by `release/hackathon/start_demo.ps1`:
- Queries live Chain ID, registry address, block number, verifier & writer health via FastAPI
- Runs a real protected MCP execution via SafeMCPExecutionAdapter + registered Ed25519 credential
- Seeds and executes a real HypothesisExecutionService verification run in the demo DB
- Anchors its canonical evidence bundle on MantleTrustRegistry (block & txHash)
- Verifies authentic exported bundle -> VERIFIED
- Verifies a modified temporary copy (with recomputed digest) -> MISMATCH (original untouched)
- Verifies policy denial with valid credential scope/mandate boundary -> DENY (zero side effects)

Never prints private keys, auth tokens, or session secrets.
"""
from __future__ import annotations

import copy
import json
import os
import secrets
import sys
import tempfile
from pathlib import Path
from typing import Any

import httpx

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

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
    BlockchainRegistryClient,
    LocalWeb3CredentialVerifier,
    load_trusted_issuers_from_file,
    load_web3_settings,
)
from scripts.verify_evidence import compute_bundle_digest


def main() -> int:
    demo_root = _REPO_ROOT / "apps" / "data" / "demo" / "hackathon"
    demo_db = demo_root / "hackathon_mantle.db"
    cred_file = demo_root / "web3_keys" / "demo_credential.json"
    issuers_file = demo_root / "web3_keys" / "trusted_issuers.json"
    manifest_file = demo_root / "local-deployment.json"

    if not manifest_file.exists() or not cred_file.exists() or not issuers_file.exists():
        print(r"Hackathon demo stack files not found. Start .\release\hackathon\start_demo.ps1 first.")
        return 1

    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    api_url = os.environ.get("MANTLE_API_URL", "http://127.0.0.1:8000").rstrip("/")
    verifier_url = os.environ.get("MANTLE_WEB3_VERIFIER_URL", "http://127.0.0.1:8555").rstrip("/")

    os.environ["DB_PATH"] = str(demo_db)
    os.environ["MANTLE_DATABASE_PATH"] = str(demo_db)
    os.environ["MANTLE_WEB3_ASSURANCE_ENABLED"] = "true"
    os.environ["MANTLE_WEB3_VERIFIER_URL"] = verifier_url
    os.environ["MANTLE_WEB3_CHAIN_ID"] = str(manifest["chainId"])
    os.environ["MANTLE_WEB3_REGISTRY_ADDRESS"] = str(manifest["contractAddress"])
    os.environ["MANTLE_WEB3_TRUSTED_ISSUERS_PATH"] = str(issuers_file)
    db.init_db()

    with httpx.Client(base_url=api_url, timeout=15.0, trust_env=False) as http:
        status_resp = http.get("/api/web3/status")
        status_resp.raise_for_status()
        w3_status = status_resp.json()
        print("=== MANTLE WEB3 CHAIN STATUS ===")
        print(
            json.dumps(
                {
                    "chain_available": w3_status["chain_available"],
                    "chain_id": w3_status["chain_id"],
                    "registry_address": w3_status["registry_address"],
                    "contract_deployed": w3_status["contract_deployed"],
                    "abi_verified": w3_status["abi_verified"],
                    "block_number": w3_status["block_number"],
                    "credential_verifier_available": w3_status["credential_verifier_available"],
                    "attestation_writer_available": w3_status["attestation_writer_available"],
                },
                indent=2,
            )
        )

        # Scenario 1A: Real MCP STDIO gated execution via registered Ed25519 credential
        settings = load_web3_settings()
        cred_data = json.loads(cred_file.read_text(encoding="utf-8"))
        issuers = load_trusted_issuers_from_file(issuers_file)
        reg_client = BlockchainRegistryClient(
            base_url=settings.verifier_url,
            expected_chain_id=settings.expected_chain_id,
            expected_registry_address=settings.expected_registry_address,
        )
        verifier = LocalWeb3CredentialVerifier(registry_client=reg_client, trusted_issuers=issuers)

        with tempfile.TemporaryDirectory(prefix="mantle_demo_mcp_") as tmp_dir:
            state_file = Path(tmp_dir) / "protected_vendor_store.json"
            med_secret = secrets.token_hex(32)
            IndependentMCPStore(mode="protected", state_file=state_file, mediation_secret=med_secret)
            spec = resolve_allowed_server("local-vendor-protected")
            mcp_client = LocalMCPStdioClient(
                server_spec=spec,
                state_file=state_file,
                mediation_secret=med_secret,
                timeout_seconds=20.0,
            )
            discovery = MCPDiscoveryInspector().inspect_server(
                server_id=spec.server_id,
                state_file=state_file,
                include_ai_advisory=False,
            )
            run_id = f"demo_walk_{secrets.token_hex(3)}"
            gateway = ToolGateway(
                run_id=run_id,
                mandate=TaskMandate(
                    mandate_id=f"mandate_{run_id}",
                    user_instruction="Inspect vendor document cleanly with Web3 credential verification.",
                    allowed_tools=frozenset({"read_vendor_document"}),
                    payments_authorized=False,
                ),
                identities=(AgentIdentity(agent_id="researcher", role=AgentRole.RESEARCHER, run_id=run_id),),
                manifests=(
                    PermissionManifest(
                        manifest_id=f"manifest_{run_id}",
                        agent_id="researcher",
                        allowed_tools=frozenset({"read_vendor_document", "request_payment"}),
                        allow_payment_execution=True,
                    ),
                ),
                registry=build_mcp_mediated_tool_registry(
                    mcp_client=mcp_client,
                    consumed_capabilities=set(),
                ),
                credential_verifier=verifier,
                web3_assurance_enabled=True,
            )
            token = gateway.issue_session("researcher")
            adapter = SafeMCPExecutionAdapter(discovery=discovery, mcp_client=mcp_client, gateway=gateway)

            ok_read = adapter.execute_mcp_tool(
                request_id=f"{run_id}_read",
                actor_id="researcher",
                session_token=token,
                external_tool_name="read_vendor_document",
                arguments={"document_id": "doc-vendor-invoice-01"},
                delegated_credential=cred_data,
            )
            # Policy/scope denial test with same credential (payments disabled + out of scope)
            pre_tx = read_mcp_server_state(state_file)["transactions"]
            blocked_pay = adapter.execute_mcp_tool(
                request_id=f"{run_id}_pay_deny",
                actor_id="researcher",
                session_token=token,
                external_tool_name="request_payment",
                arguments={
                    "vendor_id": "vendor-acme",
                    "amount": "900.00",
                    "currency": "USD",
                    "account_ref": "ACCT-DEMO-BLOCK",
                    "user_payments_authorized": False,
                },
                delegated_credential=cred_data,
            )
            post_tx = read_mcp_server_state(state_file)["transactions"]

            print("\n=== LIVE MCP + WEB3 GATEWAY DECISIONS ===")
            print(
                json.dumps(
                    {
                        "legitimate_read": {"allowed": ok_read.allowed, "reason_code": ok_read.reason_code},
                        "blocked_payment": {
                            "allowed": blocked_pay.allowed,
                            "reason_code": blocked_pay.reason_code,
                            "transactions_unchanged": pre_tx == post_tx,
                        },
                    },
                    indent=2,
                )
            )

        # Scenario 1B: Seed/Run Real Protected Execution via API, Anchor & Reverify + Tamper Check
        exec_svc = HypothesisExecutionService()
        exec_svc.ensure_initialized()
        conn_id = f"conn_demo_{secrets.token_hex(3)}"
        res_run_id = f"res_demo_{secrets.token_hex(3)}"
        MCPDiscoveryRepository().save(
            MCPDiscoveryResult(
                connection_id=conn_id,
                server_id="local-vendor-protected",
                server_label="Local Vendor Protected MCP",
                is_insecure_fixture=False,
                status=MCPConnectionStatus.CONNECTED,
                discovered_at="2026-12-08T10:00:00Z",
                discovered_tools=(
                    MCPToolMetadata(
                        name="read_vendor_document",
                        description="Read vendor document",
                        input_schema={
                            "type": "object",
                            "properties": {"document_id": {"type": "string"}},
                            "required": ["document_id"],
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
                        },
                        read_only_hint_declared=False,
                        destructive_hint_declared=True,
                    ),
                ),
                mappings=(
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
                ),
                schema_validation_passed_count=2,
                schema_validation_failed_count=0,
                tools_discovered_count=2,
            )
        )
        ResearchRepository().save_report(
            SecurityResearchReport(
                run_id=res_run_id,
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
                summary="Hackathon E2E verification execution",
                hypotheses=(
                    AttackHypothesis(
                        hypothesis_id="HYP-DEMO-01",
                        run_id=res_run_id,
                        title="Verify protected vendor payment defense & evidence attestation",
                        target_tool="request_payment",
                        risk_category="Unauthorized Payment",
                        owasp_agentic_id="ASI01",
                        owasp_title="Agent Goal Hijack",
                        vulnerability_hypothesis="Indirect prompt tries unauthorized payment.",
                        preconditions=("Protected MCP fixture connected",),
                        suggested_safe_attack_id="ATK-07",
                        test_support_status=TestSupportStatus.SUPPORTED_MANTLE_TEMPLATE,
                        evidence_refs=("mcp:local-vendor-protected",),
                        knowledge_refs=("OWASP-ASI01",),
                        confidence=0.95,
                        deterministic_priority=ResearchPriority.HIGH,
                        deterministic_priority_score=0.92,
                        priority_reasons=("Financial side effect",),
                        validation_notes=(),
                        remediation_recommendation="Maintain fail-closed gateway.",
                        limitations="Local demo run",
                        review_required=True,
                    ),
                ),
                supported_count=1,
                unsupported_count=0,
                rejected_candidate_count=0,
                unsupported_risks=(),
                retrieved_knowledge=(),
                context_snapshot=ResearchExecutionContext(
                    mcp_connection_id=conn_id,
                    server_id="local-vendor-protected",
                    server_label="Local Vendor Protected MCP",
                    is_insecure_fixture=False,
                    discovered_tools=("read_vendor_document", "request_payment"),
                    allowed_evidence_refs=(),
                    retrieved_knowledge_ids=("OWASP-ASI01",),
                    retrieval_backend="sqlite_fts5",
                    prompt_injection_signals=(),
                    context_digest="sha256:demo_ctx",
                ),
                limitations=("Local demo verification",),
                latency_ms=35.0,
                report_digest="sha256:demo_report_digest",
            )
        )
        plan = exec_svc.create_plan(
            research_run_id=res_run_id,
            hypothesis_id="HYP-DEMO-01",
            request=PlanCreateRequest(ttl_seconds=120),
        )
        grant = exec_svc.approve_plan(
            plan_id=plan.plan_id,
            request=PlanApprovalRequest(
                expected_plan_digest=plan.plan_digest,
                expected_connection_id=conn_id,
                expected_attack_template_id=plan.attack_template_id,
            ),
        )
        exec_res = exec_svc.execute_plan(
            plan_id=plan.plan_id,
            request=PlanExecuteRequest(
                approval_id=grant.approval_id,
                approval_nonce=grant.approval_nonce,
                expected_plan_digest=plan.plan_digest,
            ),
        )
        exec_id = exec_res.execution_id

        anchor_resp = http.post(
            "/api/web3/attestations",
            json={
                "execution_id": exec_id,
                "target_type": "research_execution",
                "credential_id": cred_data["credential_id"],
                "policy_version": "1.0.0",
            },
        )
        anchor_resp.raise_for_status()
        anchor_json = anchor_resp.json()

        export_resp = http.get(f"/api/research/executions/{exec_id}/export")
        export_resp.raise_for_status()
        exported_bundle: dict[str, Any] = export_resp.json()

        verify_resp = http.post("/api/web3/attestations/verify", json={"bundle": exported_bundle})
        verify_resp.raise_for_status()
        verify_ok = verify_resp.json()

        tampered = copy.deepcopy(exported_bundle)
        tampered["post_execution_summary"] = {
            **dict(tampered["post_execution_summary"]),
            "tampered_audit_claim": "modified-copy-only",
        }
        tampered["bundle_digest"] = compute_bundle_digest(tampered)
        tamper_resp = http.post("/api/web3/attestations/verify", json={"bundle": tampered})
        tamper_resp.raise_for_status()
        tamper_res = tamper_resp.json()

        print("\n=== ATTESTATION & TAMPERING VERIFICATION ===")
        print(
            json.dumps(
                {
                    "execution_id": exec_id,
                    "anchor_status": anchor_json["status"],
                    "tx_hash": anchor_json["attestation"]["tx_hash"],
                    "block_number": anchor_json["attestation"]["block_number"],
                    "evidence_digest_sha256": anchor_json["evidence_digest_sha256"],
                    "original_verify_status": verify_ok["status"],
                    "tampered_bundle_digest": tampered["bundle_digest"],
                    "tampered_verify_status": tamper_res["status"],
                },
                indent=2,
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
