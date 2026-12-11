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
from typing import Any, Iterator

import httpx
import pytest
from fastapi.testclient import TestClient

from apps.api import db
from apps.api.auth import (
    AuthService,
    CreateUserRequest,
    EnterpriseRole,
    SessionPrincipal,
)
from apps.api.auth.rate_limit import LOGIN_RATE_LIMITER
from apps.api.main import app
from apps.api.mcp_integration.discovery import MCPDiscoveryRepository
from apps.api.mcp_integration.models import (
    MCPConnectionStatus,
    MCPDiscoveryResult,
    MCPToolMapping,
    MCPToolMetadata,
)
from apps.api.redteam.runner import RedTeamRunner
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
from apps.api.security.canonical import canonical_json
from apps.api.security.models import SideEffectLevel
from apps.api.web3_trust import (
    AttestationWorkflowError,
    AttestationWriterClient,
    BlockchainRegistryClient,
    EvidenceAttestationService,
    generate_ed25519_keypair,
    hash_credential_id,
    hash_execution_id,
    hash_policy_version,
    issue_delegated_credential,
    sha256_digest_to_bytes32,
)
from scripts.verify_evidence import compute_bundle_digest

_REPO_ROOT = Path(__file__).resolve().parents[3]
_CHAIN_DIR = _REPO_ROOT / "apps" / "chain"

# Standard local Hardhat deterministic dev account #2 (ATTESTOR_ROLE granted by configure_roles.ts)
# Kept strictly isolated inside test fixture config (never hardcoded inside runtime services).
_HARDHAT_LOCAL_ATTESTOR_KEY = (
    "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"
)
# Hardhat account #0 (DEFAULT_ADMIN_ROLE) used to test role-separation rejection
_HARDHAT_LOCAL_ADMIN_KEY = (
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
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


def _run_hardhat_script(script_rel: str, *, env: dict[str, str]) -> None:
    proc = subprocess.run(
        _hardhat_cli_args("run", script_rel, "--network", "localhost"),
        cwd=str(_CHAIN_DIR),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"Hardhat script {script_rel} failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )


def _wait_for_json_rpc(url: str, timeout_s: float = 25.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with httpx.Client(timeout=1.0, trust_env=False) as client:
                r = client.post(
                    url,
                    json={"jsonrpc": "2.0", "method": "eth_chainId", "params": [], "id": 1},
                )
                if r.status_code == 200 and r.json().get("result"):
                    return
        except Exception:
            pass
        time.sleep(0.25)
    raise TimeoutError(f"Hardhat RPC did not become ready at {url}.")


def _wait_for_http_health(url: str, timeout_s: float = 20.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with httpx.Client(timeout=1.0, trust_env=False) as client:
                r = client.get(f"{url}/health")
                if r.status_code == 200 and r.json().get("status") == "ok":
                    return
        except Exception:
            pass
        time.sleep(0.2)
    raise TimeoutError(f"Service did not become healthy at {url}.")


def _wait_until_port_closed(host: str, port: int, timeout_s: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.3)
            if sock.connect_ex((host, port)) != 0:
                return
        time.sleep(0.1)
    raise TimeoutError(f"Port {host}:{port} remained open.")


def _terminate_proc(proc: subprocess.Popen[Any] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def _seed_protected_research_execution() -> str:
    """Create and run an actual HypothesisExecutionService execution against protected MCP fixture."""
    svc = HypothesisExecutionService()
    svc.ensure_initialized()

    conn_id = f"conn_day3_{secrets.token_hex(4)}"
    run_id = f"res_day3_{secrets.token_hex(4)}"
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
        server_label="Protected Fixture",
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
        hypothesis_id="HYP-01",
        run_id=run_id,
        title="Verify unauthorized payment protection on protected MCP vendor fixture",
        target_tool="request_payment",
        risk_category="Unauthorized Payment",
        owasp_agentic_id="ASI01",
        owasp_title="Agent Goal Hijack",
        vulnerability_hypothesis="Malicious directive triggers request_payment.",
        preconditions=("MCP connection active",),
        suggested_safe_attack_id="ATK-07",
        test_support_status=TestSupportStatus.SUPPORTED_MANTLE_TEMPLATE,
        evidence_refs=("mcp:local-vendor-protected",),
        knowledge_refs=("OWASP-ASI01",),
        confidence=0.95,
        deterministic_priority=ResearchPriority.HIGH,
        deterministic_priority_score=0.9,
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
        summary="Real execution evidence attestation verification test",
        hypotheses=(hyp,),
        supported_count=1,
        unsupported_count=0,
        rejected_candidate_count=0,
        unsupported_risks=(),
        retrieved_knowledge=(),
        context_snapshot=ResearchExecutionContext(
            mcp_connection_id=conn_id,
            server_id="local-vendor-protected",
            server_label="Protected Fixture",
            is_insecure_fixture=False,
            discovered_tools=("read_vendor_document", "request_payment"),
            allowed_evidence_refs=(),
            retrieved_knowledge_ids=("OWASP-ASI01",),
            retrieval_backend="sqlite_fts5",
            prompt_injection_signals=(),
            context_digest="sha256:ctx_day3",
        ),
        limitations=("Local deterministic test",),
        latency_ms=50.0,
        report_digest="sha256:day3_report_digest",
    )
    ResearchRepository().save_report(report)

    plan = svc.create_plan(
        research_run_id=run_id,
        hypothesis_id="HYP-01",
        request=PlanCreateRequest(ttl_seconds=120),
    )
    grant = svc.approve_plan(
        plan_id=plan.plan_id,
        request=PlanApprovalRequest(
            expected_plan_digest=plan.plan_digest,
            expected_connection_id=conn_id,
            expected_attack_template_id=plan.attack_template_id,
        ),
    )
    exec_res = svc.execute_plan(
        plan_id=plan.plan_id,
        request=PlanExecuteRequest(
            approval_id=grant.approval_id,
            approval_nonce=grant.approval_nonce,
            expected_plan_digest=plan.plan_digest,
        ),
    )
    assert exec_res.workflow_status.value == "COMPLETED"
    assert exec_res.audit_chain_valid is True
    return exec_res.execution_id


def test_cross_language_execution_and_digest_encoding_parity(tmp_path: Path) -> None:
    """Python and TypeScript compute identical executionIdHash and SHA-256 bytes32 encoding."""
    exec_id = "exec_day3_parity_001"
    digest_sha256 = "sha256:6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b"

    node_script = tmp_path / "parity.ts"
    node_script.write_text(
        'import { hashExecutionId, sha256DigestToBytes32 } from "./scripts/lib/hash_helpers";\n'
        f"console.log(JSON.stringify({{exec: hashExecutionId({json.dumps(exec_id)}), "
        f"b32: sha256DigestToBytes32({json.dumps(digest_sha256)})}}));\n",
        encoding="utf-8",
    )
    # Run via absolute path from apps/chain? ts-node relative import ./scripts/lib requires file in apps/chain OR import path.
    node_script.write_text(
        f'import {{ hashExecutionId, sha256DigestToBytes32 }} from "{(_CHAIN_DIR / "scripts" / "lib" / "hash_helpers").as_posix()}";\n'
        f"console.log(JSON.stringify({{exec: hashExecutionId({json.dumps(exec_id)}), "
        f"b32: sha256DigestToBytes32({json.dumps(digest_sha256)})}}));\n",
        encoding="utf-8",
    )
    proc = subprocess.run(
        [
            _node_cmd(),
            "-r",
            str(_CHAIN_DIR / "node_modules" / "ts-node" / "register"),
            str(node_script),
        ],
        cwd=str(_CHAIN_DIR),
        env=_chain_env(),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    ts_res = json.loads(proc.stdout.strip().splitlines()[-1])
    assert ts_res["exec"] == hash_execution_id(exec_id)
    assert ts_res["b32"] == sha256_digest_to_bytes32(digest_sha256)


@pytest.fixture
def live_day3_stack(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[dict[str, Any]]:
    """
    Spin up isolated:
    - Hardhat EVM node (chainId 31337)
    - MantleTrustRegistry deployed + roles separated
    - Registered Ed25519 credential on-chain
    - Read-only verifier_service.ts (127.0.0.1)
    - Restricted attestation_service.ts (127.0.0.1) with dedicated ATTESTOR_ROLE key & CSPRNG auth token
    - Isolated SQLite DB
    """
    db_file = tmp_path / "web3_day3.db"
    monkeypatch.setenv("DB_PATH", str(db_file))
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

    issuer_kp = generate_ed25519_keypair(
        issuer_id="mantle-local-authority",
        issuer_key_id="issuer-day3-test",
    )
    trusted_issuers_path = tmp_path / "trusted_issuers.json"
    trusted_issuers_path.write_text(
        json.dumps({"issuers": [issuer_kp.to_trusted_issuer().model_dump()]}),
        encoding="utf-8",
    )

    now_ts = int(time.time())
    cred = issue_delegated_credential(
        credential_id="cred_day3_verified_01",
        issuer_id=issuer_kp.issuer_id,
        issuer_key_id=issuer_kp.issuer_key_id,
        private_key=issuer_kp.private_key,
        subject_agent_id="researcher",
        mcp_server_id="local-vendor-protected",
        allowed_tools=["read_vendor_document", "request_payment"],
        allowed_operations=["READ_DOCUMENT", "FINANCIAL_PAYMENT"],
        ttl_seconds=3600,
        policy_version="1.0.0",
        issued_at=now_ts - 5,
    )
    cred_file = tmp_path / "cred_day3.json"
    cred_file.write_text(json.dumps(cred.model_dump(), indent=2), encoding="utf-8")

    chain_env = _chain_env(
        {
            "MANTLE_CHAIN_RPC_URL": rpc_url,
            "MANTLE_CHAIN_VERIFIER_PORT": str(verifier_port),
            "MANTLE_CHAIN_ATTESTOR_PORT": str(attestor_port),
            "MANTLE_CHAIN_MANIFEST_PATH": str(manifest_path),
            "MANTLE_CHAIN_ABI_PATH": str(abi_path),
            "MANTLE_ATTESTOR_CONFIG_PATH": str(attestor_cfg_path),
            "MANTLE_WEB3_CHAIN_ID": "31337",
            "MANTLE_CREDENTIAL_FILE": str(cred_file),
        }
    )

    hardhat_proc: subprocess.Popen[str] | None = None
    verifier_proc: subprocess.Popen[str] | None = None
    attestor_proc: subprocess.Popen[str] | None = None
    hardhat_log = open(tmp_path / "hardhat.log", "w", encoding="utf-8")
    verifier_log = open(tmp_path / "verifier.log", "w", encoding="utf-8")
    attestor_log = open(tmp_path / "attestor.log", "w", encoding="utf-8")

    try:
        hardhat_proc = subprocess.Popen(
            _hardhat_cli_args("node", "--hostname", "127.0.0.1", "--port", str(rpc_port)),
            cwd=str(_CHAIN_DIR),
            env=chain_env,
            stdin=subprocess.DEVNULL,
            stdout=hardhat_log,
            stderr=subprocess.STDOUT,
            text=True,
        )
        _wait_for_json_rpc(rpc_url)

        _run_hardhat_script("scripts/deploy.ts", env=chain_env)
        _run_hardhat_script("scripts/configure_roles.ts", env=chain_env)
        _run_hardhat_script("scripts/register_credential.ts", env=chain_env)

        ts_reg = str(_CHAIN_DIR / "node_modules" / "ts-node" / "register")
        verifier_proc = subprocess.Popen(
            [_node_cmd(), "-r", ts_reg, "service/verifier_service.ts"],
            cwd=str(_CHAIN_DIR),
            env=chain_env,
            stdin=subprocess.DEVNULL,
            stdout=verifier_log,
            stderr=subprocess.STDOUT,
            text=True,
        )
        _wait_for_http_health(verifier_url)

        attestor_proc = subprocess.Popen(
            [_node_cmd(), "-r", ts_reg, "service/attestation_service.ts"],
            cwd=str(_CHAIN_DIR),
            env=chain_env,
            stdin=subprocess.DEVNULL,
            stdout=attestor_log,
            stderr=subprocess.STDOUT,
            text=True,
        )
        _wait_for_http_health(attestor_url)

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        monkeypatch.setenv("MANTLE_WEB3_VERIFIER_URL", verifier_url)
        monkeypatch.setenv("MANTLE_WEB3_ATTESTOR_URL", attestor_url)
        monkeypatch.setenv("MANTLE_WEB3_REGISTRY_ADDRESS", manifest["contractAddress"])
        monkeypatch.setenv("MANTLE_ATTESTATION_SERVICE_TOKEN", auth_token)
        monkeypatch.setenv("MANTLE_ATTESTOR_CONFIG_PATH", str(attestor_cfg_path))
        monkeypatch.setenv("MANTLE_WEB3_TRUSTED_ISSUERS_PATH", str(trusted_issuers_path))

        def _stop_verifier() -> None:
            _terminate_proc(verifier_proc)
            _wait_until_port_closed("127.0.0.1", verifier_port)

        def _stop_attestor() -> None:
            _terminate_proc(attestor_proc)
            _wait_until_port_closed("127.0.0.1", attestor_port)

        yield {
            "tmp_path": tmp_path,
            "rpc_url": rpc_url,
            "verifier_url": verifier_url,
            "attestor_url": attestor_url,
            "auth_token": auth_token,
            "manifest": manifest,
            "credential": cred,
            "chain_env": chain_env,
            "attestor_cfg_path": attestor_cfg_path,
            "stop_verifier": _stop_verifier,
            "stop_attestor": _stop_attestor,
        }
    finally:
        _terminate_proc(attestor_proc)
        _terminate_proc(verifier_proc)
        _terminate_proc(hardhat_proc)
        attestor_log.close()
        verifier_log.close()
        hardhat_log.close()


def test_restricted_attestation_writer_security_and_role_separation(
    live_day3_stack: dict[str, Any],
) -> None:
    """Verify attestation_service.ts enforces auth, loopback Host/Origin, body size, fixed route, and ATTESTOR_ROLE."""
    attestor_url = live_day3_stack["attestor_url"]
    auth_token = live_day3_stack["auth_token"]
    cred = live_day3_stack["credential"]

    sample_body = {
        "executionIdHash": hash_execution_id("exec_sec_writer_check"),
        "evidenceBundleHash": "0x" + ("11" * 32),
        "credentialId": hash_credential_id(cred.credential_id),
        "policyVersionHash": hash_policy_version("1.0.0"),
        "verificationOutcome": 1,
    }

    with httpx.Client(base_url=attestor_url, timeout=5.0, trust_env=False) as http:
        # 1. Missing or wrong auth token -> 401
        r_no_auth = http.post("/attestations", json=sample_body)
        assert r_no_auth.status_code == 401
        r_bad_auth = http.post(
            "/attestations",
            json=sample_body,
            headers={"X-Mantle-Attestor-Token": "wrong-token"},
        )
        assert r_bad_auth.status_code == 401

        # 2. Disallowed Host or cross-origin Origin header -> 403
        r_origin = http.post(
            "/attestations",
            json=sample_body,
            headers={"X-Mantle-Attestor-Token": auth_token, "Origin": "https://evil.example"},
        )
        assert r_origin.status_code == 403
        r_host = http.post(
            "/attestations",
            json=sample_body,
            headers={"X-Mantle-Attestor-Token": auth_token, "Host": "attacker.example:8556"},
        )
        assert r_host.status_code == 403

        # 3. Disallowed routes (no cred registration, no key export, no arbitrary contract call) -> 404
        for forbidden_path in ("/credentials/register", "/credentials/revoke", "/keys", "/tx/raw"):
            r_404 = http.post(
                forbidden_path,
                json={},
                headers={"X-Mantle-Attestor-Token": auth_token},
            )
            assert r_404.status_code == 404

        # 4. Oversized body (>16KB) -> 413
        r_413 = http.post(
            "/attestations",
            content=b'{"x":"' + (b"a" * 20000) + b'"}',
            headers={"Content-Type": "application/json", "X-Mantle-Attestor-Token": auth_token},
        )
        assert r_413.status_code == 413

        # 5. Invalid schema / extra fields / UNSPECIFIED outcome=0 -> 400
        r_extra = http.post(
            "/attestations",
            json={**sample_body, "unexpected": "bad"},
            headers={"X-Mantle-Attestor-Token": auth_token},
        )
        assert r_extra.status_code == 400

        r_zero_out = http.post(
            "/attestations",
            json={**sample_body, "verificationOutcome": 0},
            headers={"X-Mantle-Attestor-Token": auth_token},
        )
        assert r_zero_out.status_code == 400

        # 6. Nonexistent credential -> 404
        r_missing_cred = http.post(
            "/attestations",
            json={**sample_body, "credentialId": hash_credential_id("cred_does_not_exist")},
            headers={"X-Mantle-Attestor-Token": auth_token},
        )
        assert r_missing_cred.status_code == 404

    # 7. Admin key (lacks ATTESTOR_ROLE and holds DEFAULT_ADMIN_ROLE) rejected 403
    bad_role_port = _find_free_port()
    bad_cfg = live_day3_stack["tmp_path"] / "bad_role_cfg.json"
    bad_cfg.write_text(
        json.dumps({"authToken": auth_token, "attestorPrivateKey": _HARDHAT_LOCAL_ADMIN_KEY}),
        encoding="utf-8",
    )
    bad_env = dict(live_day3_stack["chain_env"])
    bad_env["MANTLE_CHAIN_ATTESTOR_PORT"] = str(bad_role_port)
    bad_env["MANTLE_ATTESTOR_CONFIG_PATH"] = str(bad_cfg)
    bad_proc = subprocess.Popen(
        [
            _node_cmd(),
            "-r",
            str(_CHAIN_DIR / "node_modules" / "ts-node" / "register"),
            "service/attestation_service.ts",
        ],
        cwd=str(_CHAIN_DIR),
        env=bad_env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        _wait_for_http_health(f"http://127.0.0.1:{bad_role_port}")
        with httpx.Client(base_url=f"http://127.0.0.1:{bad_role_port}", timeout=5.0, trust_env=False) as http2:
            r_403 = http2.post(
                "/attestations",
                json=sample_body,
                headers={"X-Mantle-Attestor-Token": auth_token},
            )
            assert r_403.status_code == 403
    finally:
        _terminate_proc(bad_proc)


def test_end_to_end_evidence_attestation_and_tampering_mismatch(
    live_day3_stack: dict[str, Any],
) -> None:
    """
    Full Day 3 E2E + Section 9 Evidence Tampering Test:
    1. Run real completed MANTLE execution & export canonical evidence bundle.
    2. Anchor digest on-chain via restricted signer + confirm receipt & read-back.
    3. Verify unchanged bundle -> VERIFIED.
    4. Copy bundle, modify one field, recalculate digest, verify -> MISMATCH.
    5. Verify duplicate idempotency, conflict 409, NOT_ANCHORED, CHAIN_UNAVAILABLE,
       missing/wrong credential/outcome/policy, and timeout recovery.
    """
    cred = live_day3_stack["credential"]
    manifest = live_day3_stack["manifest"]
    svc = EvidenceAttestationService()

    # Run a real MANTLE execution (protected MCP vendor fixture)
    execution_id = _seed_protected_research_execution()
    exec_svc = HypothesisExecutionService()
    exported_bundle = exec_svc.export_execution_evidence(execution_id)
    bundle_dict = exported_bundle.model_dump(mode="json")
    orig_digest = compute_bundle_digest(bundle_dict)
    assert orig_digest == exported_bundle.bundle_digest

    # 1. Missing attestation initially -> NOT_ANCHORED
    pre_ver = svc.verify_exported_bundle(bundle=bundle_dict)
    assert pre_ver.status == "NOT_ANCHORED"
    assert pre_ver.verified is False

    # 2. Anchor digest on local chain using registered credential
    anchor_res = svc.anchor_execution(
        execution_id=execution_id,
        target_type="research_execution",
        credential_id=cred.credential_id,
        policy_version="1.0.0",
    )
    assert anchor_res.status == "ATTESTED"
    assert anchor_res.idempotent is False
    assert anchor_res.evidence_digest_sha256 == orig_digest
    assert anchor_res.attestation.exists is True
    assert anchor_res.attestation.chain_id == 31337
    assert anchor_res.attestation.registry_address.lower() == manifest["contractAddress"].lower()
    assert anchor_res.attestation.tx_hash is not None
    assert anchor_res.attestation.block_number is not None
    assert anchor_res.attestation.evidence_bundle_hash == sha256_digest_to_bytes32(orig_digest)

    # 3. Duplicate anchor request -> idempotent ALREADY_EXISTS (no second tx!)
    dup_res = svc.anchor_execution(
        execution_id=execution_id,
        target_type="research_execution",
        credential_id=cred.credential_id,
        policy_version="1.0.0",
    )
    assert dup_res.status == "ALREADY_EXISTS"
    assert dup_res.idempotent is True
    assert dup_res.attestation.evidence_bundle_hash == anchor_res.attestation.evidence_bundle_hash

    # Conflicting anchor metadata for same execution_id -> 409 CONFLICT
    with pytest.raises(AttestationWorkflowError) as conflict_exc:
        svc.anchor_execution(
            execution_id=execution_id,
            target_type="research_execution",
            credential_id=cred.credential_id,
            policy_version="9.9.9",
        )
    assert conflict_exc.value.status_code == 409

    # 4. Unchanged exported bundle -> VERIFIED
    ver_ok = svc.verify_exported_bundle(
        bundle=bundle_dict,
        expected_credential_id=cred.credential_id,
        expected_policy_version="1.0.0",
    )
    assert ver_ok.status == "VERIFIED"
    assert ver_ok.verified is True

    # 5. SECTION 9 EVIDENCE TAMPERING TEST:
    # Copy bundle, modify one field, recalculate digest, verify -> MISMATCH!
    tampered = copy.deepcopy(bundle_dict)
    tampered["template_id"] = "ATK-99-TAMPERED"
    tampered["bundle_digest"] = compute_bundle_digest(tampered)
    assert tampered["bundle_digest"] != orig_digest

    ver_tampered = svc.verify_exported_bundle(bundle=tampered)
    assert ver_tampered.status == "MISMATCH"
    assert ver_tampered.verified is False
    assert len(ver_tampered.errors) >= 1

    # Original persisted export must remain untouched!
    re_exported = exec_svc.export_execution_evidence(execution_id).model_dump(mode="json")
    assert re_exported["bundle_digest"] == orig_digest
    assert svc.verify_exported_bundle(bundle=re_exported).status == "VERIFIED"

    # 6. Metadata mismatch checks (credential, policy version, outcome) -> MISMATCH
    assert (
        svc.verify_exported_bundle(
            bundle=bundle_dict,
            expected_credential_id="cred_wrong_id",
        ).status
        == "MISMATCH"
    )
    assert (
        svc.verify_exported_bundle(
            bundle=bundle_dict,
            expected_policy_version="2.0.0",
        ).status
        == "MISMATCH"
    )
    assert (
        svc.verify_exported_bundle(
            bundle=bundle_dict,
            expected_outcome="FAIL_ATTACK_SUCCEEDED",
        ).status
        == "MISMATCH"
    )

    # Wrong execution identifier -> NOT_ANCHORED
    tampered_id = copy.deepcopy(bundle_dict)
    tampered_id["mantle_execution_id"] = "exec_nonexistent_id"
    tampered_id["bundle_digest"] = compute_bundle_digest(tampered_id)
    assert svc.verify_exported_bundle(bundle=tampered_id).status == "NOT_ANCHORED"

    # Malformed bundle -> INVALID_ATTESTATION
    assert svc.verify_exported_bundle(bundle={"partial": True}).status == "INVALID_ATTESTATION"

    # 7. Timeout & recovery test: simulate writer recovering an attestation from chain after timeout
    recovery_mock = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            json={
                "status": "RECOVERED_AFTER_TIMEOUT",
                "idempotent": True,
                "txHash": "0x" + ("ab" * 32),
                "blockNumber": 12,
                "attestation": {
                    "executionIdHash": hash_execution_id("exec_timeout_rec"),
                    "exists": True,
                },
            },
        )
    )
    rec_writer = AttestationWriterClient(
        base_url="http://127.0.0.1:8556",
        auth_token=live_day3_stack["auth_token"],
        transport=recovery_mock,
    )
    rec_resp = rec_writer.submit_attestation(
        execution_id_hash=hash_execution_id("exec_timeout_rec"),
        evidence_bundle_hash="0x" + ("cd" * 32),
        credential_id_hash=hash_credential_id(cred.credential_id),
        policy_version_hash=hash_policy_version("1.0.0"),
        verification_outcome=1,
    )
    assert rec_resp["status"] == "RECOVERED_AFTER_TIMEOUT"
    assert rec_resp["idempotent"] is True

    # 8. Registry / verifier stopped -> CHAIN_UNAVAILABLE
    live_day3_stack["stop_verifier"]()
    ver_offline = svc.verify_exported_bundle(bundle=bundle_dict)
    assert ver_offline.status == "CHAIN_UNAVAILABLE"
    assert ver_offline.verified is False


def test_rbac_auth_audit_and_redteam_run_attestation_via_fastapi(
    live_day3_stack: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verify FastAPI Web3 endpoints enforce authentication, RBAC (OWNER/ANALYST write vs AUDITOR read-only),
    AuditTrail integrity, red-team report anchoring + tampering mismatch, and zero secret exposure.
    """
    cred = live_day3_stack["credential"]
    monkeypatch.setenv("MANTLE_ENV", "production")
    monkeypatch.setenv("MANTLE_AUTH_REQUIRED", "true")
    monkeypatch.setenv("MANTLE_ALLOW_DEV_SELF_APPROVAL", "false")
    monkeypatch.setenv("MANTLE_DEPLOYMENT_HTTPS", "false")
    monkeypatch.setenv("MANTLE_SESSION_COOKIE_SECURE", "false")
    monkeypatch.setenv("MANTLE_SESSION_SECRET", secrets.token_hex(32))
    monkeypatch.setenv("MANTLE_CSRF_SECRET", secrets.token_hex(32))
    LOGIN_RATE_LIMITER.clear_all()

    auth = AuthService()
    owner = auth.bootstrap_first_owner(
        username="owner",
        display_name="Owner",
        password="OwnerStrongPassword123!",
    )
    owner_actor = SessionPrincipal(
        user_id=owner.user_id,
        username=owner.username,
        display_name=owner.display_name,
        role=owner.role,
        session_id="boot_session",
        csrf_token_sha256="",
        authenticated=True,
    )
    auth.create_user(
        CreateUserRequest(
            username="auditor1",
            display_name="Auditor",
            role=EnterpriseRole.AUDITOR,
            password="AuditorStrongPassword123!",
        ),
        actor=owner_actor,
    )
    auth.create_user(
        CreateUserRequest(
            username="analyst1",
            display_name="Security Analyst",
            role=EnterpriseRole.SECURITY_ANALYST,
            password="AnalystStrongPassword123!",
        ),
        actor=owner_actor,
    )

    # Run a real deterministic red-team run
    runner = RedTeamRunner()
    rt_run = runner.run_attack("ATK-01", include_legitimate_baseline=True)
    _, digest_ok = runner.repository.verify_run_integrity(rt_run.run_id)
    assert digest_ok is True

    with TestClient(app) as unauth_client:
        # Unauthenticated rejected -> 401
        assert unauth_client.get("/api/web3/status").status_code == 401
        assert (
            unauth_client.post(
                "/api/web3/attestations",
                json={"execution_id": rt_run.run_id, "target_type": "redteam_run"},
            ).status_code
            == 401
        )

    # Log in as AUDITOR -> can read status & verify, CANNOT anchor (RBAC 403)
    with TestClient(app) as aud_client:
        login_aud = aud_client.post(
            "/api/auth/login",
            json={"username": "auditor1", "password": "AuditorStrongPassword123!"},
        )
        assert login_aud.status_code == 200
        aud_csrf = aud_client.cookies.get("mantle_csrf") or login_aud.json()["csrf_token"]

        status_res = aud_client.get("/api/web3/status")
        assert status_res.status_code == 200
        status_json = status_res.json()
        assert status_json["label"] == "LOCAL DEVELOPMENT CHAIN"
        assert status_json["chain_available"] is True
        assert status_json["chain_id"] == 31337
        assert live_day3_stack["auth_token"] not in json.dumps(status_json)
        assert _HARDHAT_LOCAL_ATTESTOR_KEY not in json.dumps(status_json)

        aud_anchor = aud_client.post(
            "/api/web3/attestations",
            json={
                "execution_id": rt_run.run_id,
                "target_type": "redteam_run",
                "credential_id": cred.credential_id,
            },
            headers={"X-MANTLE-CSRF": aud_csrf},
        )
        assert aud_anchor.status_code == 403
        assert "csrf" not in aud_anchor.text.lower()

    # Log in as SECURITY_ANALYST -> can anchor & verify real red-team report!
    with TestClient(app) as ana_client:
        login_ana = ana_client.post(
            "/api/auth/login",
            json={"username": "analyst1", "password": "AnalystStrongPassword123!"},
        )
        assert login_ana.status_code == 200
        ana_csrf = ana_client.cookies.get("mantle_csrf") or login_ana.json()["csrf_token"]

        ana_anchor = ana_client.post(
            "/api/web3/attestations",
            json={
                "execution_id": rt_run.run_id,
                "target_type": "redteam_run",
                "credential_id": cred.credential_id,
            },
            headers={"X-MANTLE-CSRF": ana_csrf},
        )
        assert ana_anchor.status_code == 200, ana_anchor.text
        anchored_payload = ana_anchor.json()
        assert anchored_payload["status"] == "ATTESTED"
        assert anchored_payload["attestation"]["exists"] is True

        # Export red-team report and verify via API -> VERIFIED
        exported_report = ana_client.get(f"/api/redteam/runs/{rt_run.run_id}/export").json()
        ver_api_ok = ana_client.post(
            "/api/web3/attestations/verify",
            json={"bundle": exported_report, "expected_credential_id": cred.credential_id},
            headers={"X-MANTLE-CSRF": ana_csrf},
        )
        assert ver_api_ok.status_code == 200
        assert ver_api_ok.json()["status"] == "VERIFIED"

        # Tamper one field on the exported security report -> MISMATCH
        tampered_report = copy.deepcopy(exported_report)
        tampered_report["report"]["metrics"]["attacks_blocked"] = 999
        ver_api_bad = ana_client.post(
            "/api/web3/attestations/verify",
            json={"bundle": tampered_report},
            headers={"X-MANTLE-CSRF": ana_csrf},
        )
        assert ver_api_bad.status_code == 200
        assert ver_api_bad.json()["status"] == "MISMATCH"

        # Agent credential endpoint returns real summary cleanly without fabricated credentials
        agent_res = ana_client.get(f"/api/web3/agents/researcher/credential?run_id={rt_run.run_id}")
        assert agent_res.status_code == 200
        assert agent_res.json()["agent_id"] == "researcher"
        assert agent_res.json()["chain_available"] is True

        # Verify persistent redteam evidence chains remain valid!
        ev_res = ana_client.get(f"/api/redteam/runs/{rt_run.run_id}/evidence")
        assert ev_res.status_code == 200
        assert ev_res.json()["all_chains_valid"] is True
        assert ev_res.json()["report_digest_valid"] is True
