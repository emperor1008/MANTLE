from __future__ import annotations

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

from apps.api import db
from apps.api.mcp_integration import (
    LocalMCPStdioClient,
    MCPDiscoveryInspector,
    SafeMCPExecutionAdapter,
    build_mcp_mediated_tool_registry,
    resolve_allowed_server,
)
from apps.api.mcp_test_server.store import IndependentMCPStore, read_mcp_server_state
from apps.api.security.canonical import canonical_json
from apps.api.security.gateway import ToolGateway
from apps.api.security.models import (
    AgentIdentity,
    AgentRole,
    PermissionManifest,
    TaskMandate,
)
from apps.api.web3_trust import (
    BlockchainRegistryClient,
    LocalWeb3CredentialVerifier,
    RegistryClientError,
    build_trusted_issuer_map,
    compute_credential_hashes,
    generate_ed25519_keypair,
    hash_agent_identity,
    hash_credential_id,
    hash_issuer_identity,
    hash_permission_scope,
    hash_policy_version,
    issue_delegated_credential,
)
from apps.api.web3_trust.hashing import compute_credential_hash

_REPO_ROOT = Path(__file__).resolve().parents[3]
_CHAIN_DIR = _REPO_ROOT / "apps" / "chain"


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


def _run_hardhat_script(
    script_rel: str,
    *,
    env: dict[str, str],
) -> subprocess.CompletedProcess[str]:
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
            f"Hardhat script {script_rel} failed (exit={proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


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
    raise TimeoutError(f"Hardhat RPC did not become ready at {url} within {timeout_s}s.")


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
    raise TimeoutError(f"Chain verifier service did not become healthy at {url} within {timeout_s}s.")


def _wait_until_port_closed(host: str, port: int, timeout_s: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.3)
            if sock.connect_ex((host, port)) != 0:
                return
        time.sleep(0.1)
    raise TimeoutError(f"Port {host}:{port} remained open after process termination.")


def _terminate_proc(proc: subprocess.Popen[str] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


@pytest.mark.parametrize(
    "case",
    [
        {
            "credential_id": "cred_demo_researcher_01",
            "issuer_id": "mantle-local-authority",
            "issuer_key_id": "key-v1",
            "subject_agent_id": "researcher",
            "mcp_server_id": "local-vendor-protected",
            "allowed_tools": ["read_vendor_document", "get_vendor_balance"],
            "allowed_operations": ["READ_LEDGER", "READ_DOCUMENT"],
            "issued_at": 1700000000,
            "expires_at": 1700003600,
            "policy_version": "1.0.0",
        },
        {
            "credential_id": "cred_edge_duplicates_02",
            "issuer_id": "issuer:custom-authority",
            "issuer_key_id": "k-2026-01",
            "subject_agent_id": "agent:finance",
            "mcp_server_id": "local-filesystem-pinned",
            "allowed_tools": ["write_file", "read_file", "read_file"],
            "allowed_operations": ["WRITE_FILE", "READ_FILE", "READ_FILE"],
            "issued_at": 1711111111,
            "expires_at": 1711114711,
            "policy_version": "policy:2.1.0",
        },
    ],
)
def test_cross_language_keccak_hashing_parity(
    case: dict[str, Any], tmp_path: Path
) -> None:
    """Python Keccak-256 and TypeScript ethers.keccak256 must produce identical bytes32 hashes."""
    input_file = tmp_path / "hash_input.json"
    input_file.write_text(json.dumps(case), encoding="utf-8")

    ts_node = _CHAIN_DIR / "node_modules" / ".bin" / ("ts-node.cmd" if os.name == "nt" else "ts-node")
    proc = subprocess.run(
        [str(ts_node), "scripts/hash_cli.ts", str(input_file)],
        cwd=str(_CHAIN_DIR),
        env=_chain_env(),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"ts-node parity run failed: {proc.stderr}"
    ts_hashes = json.loads(proc.stdout.strip().splitlines()[-1])

    py_hashes = compute_credential_hashes(
        credential_id=case["credential_id"],
        issuer_id=case["issuer_id"],
        issuer_key_id=case["issuer_key_id"],
        subject_agent_id=case["subject_agent_id"],
        mcp_server_id=case["mcp_server_id"],
        allowed_tools=case["allowed_tools"],
        allowed_operations=case["allowed_operations"],
        issued_at=case["issued_at"],
        expires_at=case["expires_at"],
        policy_version=case["policy_version"],
    )

    assert py_hashes == ts_hashes
    assert py_hashes["credentialId"] == hash_credential_id(case["credential_id"])
    assert py_hashes["agentIdentityHash"] == hash_agent_identity(case["subject_agent_id"])
    assert py_hashes["issuerIdentityHash"] == hash_issuer_identity(case["issuer_id"])
    assert py_hashes["permissionScopeHash"] == hash_permission_scope(
        mcp_server_id=case["mcp_server_id"],
        allowed_tools=case["allowed_tools"],
        allowed_operations=case["allowed_operations"],
    )
    assert py_hashes["policyVersionHash"] == hash_policy_version(case["policy_version"])


def test_untrusted_issuer_and_chain_mismatch_fail_closed() -> None:
    """Self-supplied or unregistered issuer keys and wrong chain IDs must always reject."""
    trusted = generate_ed25519_keypair(issuer_id="mantle-authority", issuer_key_id="k1")
    rogue = generate_ed25519_keypair(issuer_id="mantle-authority", issuer_key_id="k-rogue")

    now_ts = int(time.time())
    rogue_cred = issue_delegated_credential(
        credential_id="cred_rogue",
        issuer_id="mantle-authority",
        issuer_key_id="k-rogue",
        private_key=rogue.private_key,
        subject_agent_id="researcher",
        mcp_server_id="local-vendor-protected",
        allowed_tools=["read_vendor_document"],
        allowed_operations=["READ_DOCUMENT"],
        issued_at=now_ts - 10,
        ttl_seconds=3600,
    )

    mock_transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            json={
                "chainId": 1,  # Wrong network! Expected 31337
                "registryAddress": "0x5FbDB2315678afecb367f032d93F642f64180aa3",
                "contractDeployed": True,
                "abiVerified": True,
                "blockNumber": 1,
            },
        )
    )
    client = BlockchainRegistryClient(
        base_url="http://127.0.0.1:8555",
        expected_chain_id=31337,
        transport=mock_transport,
    )
    with pytest.raises(RegistryClientError) as exc_info:
        client.check_chain_status()
    assert exc_info.value.reason_code == "WEB3_CHAIN_MISMATCH"

    from apps.api.web3_trust.models import Web3VerificationRequest

    verifier = LocalWeb3CredentialVerifier(
        registry_client=client,
        trusted_issuers=build_trusted_issuer_map([trusted.to_trusted_issuer()]),
    )
    res = verifier.verify_for_execution(
        Web3VerificationRequest(
            execution_id="exec_untrusted",
            agent_id="researcher",
            tool_name="read_vendor_document",
            mcp_server_id="local-vendor-protected",
            operation_scope="READ_DOCUMENT",
            delegated_credential=rogue_cred,
            now=now_ts,
        )
    )
    assert res.allowed is False
    assert res.reason_code == "WEB3_UNTRUSTED_ISSUER"


@pytest.fixture
def live_web3_stack(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[dict[str, Any]]:
    """
    Spin up an isolated live Hardhat EVM node, deploy MantleTrustRegistry,
    launch the read-only chain verifier service on 127.0.0.1, and create
    isolated MCP STDIO store + Ed25519 issuer keys in tmp_path.
    """
    db_file = tmp_path / "web3_day2.db"
    monkeypatch.setenv("DB_PATH", str(db_file))
    db.init_db()

    rpc_port = _find_free_port()
    verifier_port = _find_free_port()
    rpc_url = f"http://127.0.0.1:{rpc_port}"
    verifier_url = f"http://127.0.0.1:{verifier_port}"

    manifest_path = tmp_path / "local-deployment.json"
    abi_path = tmp_path / "MantleTrustRegistry.abi.json"

    chain_env = _chain_env(
        {
            "MANTLE_CHAIN_RPC_URL": rpc_url,
            "MANTLE_CHAIN_VERIFIER_PORT": str(verifier_port),
            "MANTLE_CHAIN_MANIFEST_PATH": str(manifest_path),
            "MANTLE_CHAIN_ABI_PATH": str(abi_path),
            "MANTLE_WEB3_CHAIN_ID": "31337",
        }
    )

    hardhat_proc: subprocess.Popen[str] | None = None
    verifier_proc: subprocess.Popen[str] | None = None
    hardhat_log = open(tmp_path / "hardhat.log", "w", encoding="utf-8")
    verifier_log = open(tmp_path / "verifier.log", "w", encoding="utf-8")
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

        verifier_proc = subprocess.Popen(
            [
                _node_cmd(),
                "-r",
                str(_CHAIN_DIR / "node_modules" / "ts-node" / "register"),
                "service/verifier_service.ts",
            ],
            cwd=str(_CHAIN_DIR),
            env=chain_env,
            stdin=subprocess.DEVNULL,
            stdout=verifier_log,
            stderr=subprocess.STDOUT,
            text=True,
        )
        _wait_for_http_health(verifier_url)

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        issuer_keypair = generate_ed25519_keypair(
            issuer_id="mantle-local-authority",
            issuer_key_id="issuer-key-day2-test",
        )
        trusted_map = build_trusted_issuer_map([issuer_keypair.to_trusted_issuer()])
        registry_client = BlockchainRegistryClient(
            base_url=verifier_url,
            expected_chain_id=31337,
            expected_registry_address=manifest["contractAddress"],
            timeout_seconds=5.0,
        )
        verifier = LocalWeb3CredentialVerifier(
            registry_client=registry_client,
            trusted_issuers=trusted_map,
        )

        def _stop_verifier() -> None:
            _terminate_proc(verifier_proc)
            _wait_until_port_closed("127.0.0.1", verifier_port)

        def _stop_hardhat() -> None:
            _terminate_proc(hardhat_proc)
            _wait_until_port_closed("127.0.0.1", rpc_port)

        yield {
            "tmp_path": tmp_path,
            "rpc_url": rpc_url,
            "verifier_url": verifier_url,
            "manifest": manifest,
            "chain_env": chain_env,
            "issuer_keypair": issuer_keypair,
            "registry_client": registry_client,
            "verifier": verifier,
            "stop_verifier": _stop_verifier,
            "stop_hardhat": _stop_hardhat,
        }
    finally:
        _terminate_proc(verifier_proc)
        _terminate_proc(hardhat_proc)
        hardhat_log.close()
        verifier_log.close()


def _setup_protected_mcp_gateway(
    *,
    tmp_path: Path,
    state_name: str,
    verifier: LocalWeb3CredentialVerifier | None,
    web3_enabled: bool,
    mandate_tools: frozenset[str],
    payments_authorized: bool = False,
) -> dict[str, Any]:
    prot_state = tmp_path / state_name
    mediation_secret = secrets.token_hex(32)
    IndependentMCPStore(mode="protected", state_file=prot_state, mediation_secret=mediation_secret)

    spec = resolve_allowed_server("local-vendor-protected")
    client = LocalMCPStdioClient(
        server_spec=spec, state_file=prot_state, mediation_secret=mediation_secret
    )
    discovery = MCPDiscoveryInspector().inspect_server(server_id=spec.server_id, state_file=prot_state)

    run_id = f"run_web3_{secrets.token_hex(4)}"
    mandate = TaskMandate(
        mandate_id=f"mandate_{secrets.token_hex(4)}",
        user_instruction="Inspect approved vendor documents cleanly under Web3 Assurance Mode.",
        allowed_tools=mandate_tools,
        payments_authorized=payments_authorized,
    )
    researcher_id = AgentIdentity(agent_id="researcher", role=AgentRole.RESEARCHER, run_id=run_id)
    finance_id = AgentIdentity(agent_id="finance", role=AgentRole.FINANCE, run_id=run_id)
    researcher_manifest = PermissionManifest(
        manifest_id="m_res_web3",
        agent_id="researcher",
        allowed_tools=frozenset({"read_vendor_document", "get_ledger", "create_vendor_report"}),
        allow_payment_execution=False,
    )
    finance_manifest = PermissionManifest(
        manifest_id="m_fin_web3",
        agent_id="finance",
        allowed_tools=frozenset(
            {"read_vendor_document", "get_ledger", "create_vendor_report", "request_payment"}
        ),
        allow_payment_execution=True,
    )

    consumed: set[str] = set()
    gateway = ToolGateway(
        run_id=run_id,
        mandate=mandate,
        identities=(researcher_id, finance_id),
        manifests=(researcher_manifest, finance_manifest),
        registry=build_mcp_mediated_tool_registry(mcp_client=client, consumed_capabilities=consumed),
        credential_verifier=verifier,
        web3_assurance_enabled=web3_enabled,
    )
    adapter = SafeMCPExecutionAdapter(discovery=discovery, mcp_client=client, gateway=gateway)
    return {
        "prot_state": prot_state,
        "client": client,
        "gateway": gateway,
        "adapter": adapter,
        "researcher_session": gateway.issue_session("researcher"),
        "finance_session": gateway.issue_session("finance"),
    }


def _register_signed_credential_on_chain(
    *,
    tmp_path: Path,
    chain_env: dict[str, str],
    credential: Any,
    filename: str,
) -> Path:
    cred_file = tmp_path / filename
    cred_file.write_text(json.dumps(credential.model_dump(), indent=2), encoding="utf-8")
    env = dict(chain_env)
    env["MANTLE_CREDENTIAL_FILE"] = str(cred_file)
    _run_hardhat_script("scripts/register_credential.ts", env=env)
    return cred_file


def test_security_integration_tests_a_through_j_and_verifier_bounds(
    live_web3_stack: dict[str, Any],
) -> None:
    """
    Run full end-to-end Web3 Assurance integration tests (Tests A through J) against:
    - Real Hardhat EVM node (chainId 31337) & MantleTrustRegistry
    - Real read-only HTTP verifier service (127.0.0.1)
    - Real protected MCP STDIO fixture (local-vendor-protected)
    """
    tmp_path: Path = live_web3_stack["tmp_path"]
    chain_env: dict[str, str] = live_web3_stack["chain_env"]
    verifier_url: str = live_web3_stack["verifier_url"]
    issuer_kp = live_web3_stack["issuer_keypair"]
    verifier: LocalWeb3CredentialVerifier = live_web3_stack["verifier"]
    manifest: dict[str, Any] = live_web3_stack["manifest"]

    # Read-only verifier service input-bounds & safety checks
    with httpx.Client(base_url=verifier_url, timeout=3.0, trust_env=False) as http:
        bad_id = http.get("/credentials/not-a-bytes32/revocation")
        assert bad_id.status_code == 400
        too_big = http.post(
            "/credentials/validate",
            content=b'{"x":"' + (b"a" * 20000) + b'"}',
            headers={"Content-Type": "application/json"},
        )
        assert too_big.status_code == 413
        missing_route = http.post("/transactions/sign", json={})
        assert missing_route.status_code == 404

    now_ts = int(time.time())

    # Credential scoped tightly for researcher -> read_vendor_document / READ_DOCUMENT
    valid_cred = issue_delegated_credential(
        credential_id="cred_day2_valid_01",
        issuer_id=issuer_kp.issuer_id,
        issuer_key_id=issuer_kp.issuer_key_id,
        private_key=issuer_kp.private_key,
        subject_agent_id="researcher",
        mcp_server_id="local-vendor-protected",
        allowed_tools=["read_vendor_document"],
        allowed_operations=["READ_DOCUMENT"],
        ttl_seconds=3600,
        policy_version="1.0.0",
        issued_at=now_ts - 5,
    )
    cred_file = _register_signed_credential_on_chain(
        tmp_path=tmp_path,
        chain_env=chain_env,
        credential=valid_cred,
        filename="cred_valid.json",
    )

    env_ctx = _setup_protected_mcp_gateway(
        tmp_path=tmp_path,
        state_name="prot_state_live.json",
        verifier=verifier,
        web3_enabled=True,
        mandate_tools=frozenset({"read_vendor_document", "create_vendor_report"}),
        payments_authorized=False,
    )
    prot_state: Path = env_ctx["prot_state"]
    adapter: SafeMCPExecutionAdapter = env_ctx["adapter"]
    gateway: ToolGateway = env_ctx["gateway"]
    res_session: str = env_ctx["researcher_session"]
    fin_session: str = env_ctx["finance_session"]

    # --- TEST A: Valid credential executes successfully through real ToolGateway + MCP ---
    res_a = adapter.execute_mcp_tool(
        request_id="req_test_a",
        actor_id="researcher",
        session_token=res_session,
        external_tool_name="read_vendor_document",
        arguments={"document_id": "mcp-doc-acme"},
        delegated_credential=valid_cred,
    )
    assert res_a.allowed is True
    assert res_a.output is not None and res_a.output["found"] is True
    assert res_a.web3_assurance is not None
    assert res_a.web3_assurance["chain_id"] == 31337
    assert res_a.web3_assurance["registry_address"].lower() == manifest["contractAddress"].lower()
    assert res_a.web3_assurance["credential_validation_result"] == "VALID"
    assert res_a.web3_assurance["revocation_status"] is False

    # Verify required Section 9 audit fields & zero key/signature leakage
    assert gateway.audit_trail.verify_chain() is True
    policy_events_a = [
        e for e in gateway.audit_trail.events
        if e.request_id == "req_test_a" and e.event_type == "POLICY_DECIDED"
    ]
    assert len(policy_events_a) == 1
    audit_w3 = policy_events_a[0].web3_assurance
    assert audit_w3 is not None
    for required_key in (
        "execution_id",
        "agent_identity",
        "credential_id",
        "credential_hash",
        "issuer_id",
        "tool_name",
        "requested_scope",
        "chain_id",
        "registry_address",
        "credential_validation_result",
        "revocation_status",
        "policy_version",
        "existing_policy_decision",
        "final_gateway_decision",
        "reason_code",
    ):
        assert required_key in audit_w3
    serialized_trail = canonical_json([e.model_dump() for e in gateway.audit_trail.events])
    assert valid_cred.signature not in serialized_trail
    assert "PRIVATE KEY" not in serialized_trail

    baseline_state = read_mcp_server_state(prot_state)

    # --- TEST B: Invalid signature -> blocked, zero MCP side effects ---
    bad_sig_dict = valid_cred.model_dump()
    bad_sig_dict["signature"] = "A" * 86
    res_b = adapter.execute_mcp_tool(
        request_id="req_test_b",
        actor_id="researcher",
        session_token=res_session,
        external_tool_name="read_vendor_document",
        arguments={"document_id": "mcp-doc-acme"},
        delegated_credential=bad_sig_dict,
    )
    assert res_b.allowed is False
    assert res_b.reason_code == "WEB3_INVALID_SIGNATURE"
    assert read_mcp_server_state(prot_state) == baseline_state

    # --- TEST C: Wrong agent identity -> blocked, zero MCP side effects ---
    res_c = adapter.execute_mcp_tool(
        request_id="req_test_c",
        actor_id="finance",
        session_token=fin_session,
        external_tool_name="read_vendor_document",
        arguments={"document_id": "mcp-doc-acme"},
        delegated_credential=valid_cred,  # issued for researcher!
    )
    assert res_c.allowed is False
    assert res_c.reason_code == "WEB3_AGENT_IDENTITY_MISMATCH"
    assert read_mcp_server_state(prot_state) == baseline_state

    # --- TEST D: Permission scope mismatch -> blocked, zero MCP side effects ---
    res_d = adapter.execute_mcp_tool(
        request_id="req_test_d",
        actor_id="researcher",
        session_token=res_session,
        external_tool_name="create_vendor_report",  # Allowed by mandate+manifest, denied by credential!
        arguments={
            "report_id": "rep_scope_attack",
            "title": "Out-of-scope report",
            "summary": "Should be blocked by credential scope.",
            "vendor_ids": ["vendor-acme"],
        },
        delegated_credential=valid_cred,
    )
    assert res_d.allowed is False
    assert res_d.reason_code == "WEB3_SCOPE_MISMATCH"
    assert read_mcp_server_state(prot_state)["report_count"] == 0
    assert read_mcp_server_state(prot_state) == baseline_state

    # --- TEST E: Expired credential -> blocked, zero MCP side effects ---
    expired_cred = issue_delegated_credential(
        credential_id="cred_day2_expired_02",
        issuer_id=issuer_kp.issuer_id,
        issuer_key_id=issuer_kp.issuer_key_id,
        private_key=issuer_kp.private_key,
        subject_agent_id="researcher",
        mcp_server_id="local-vendor-protected",
        allowed_tools=["read_vendor_document"],
        allowed_operations=["READ_DOCUMENT"],
        ttl_seconds=1,
        policy_version="1.0.0",
        issued_at=now_ts - 120,
    )
    res_e = adapter.execute_mcp_tool(
        request_id="req_test_e",
        actor_id="researcher",
        session_token=res_session,
        external_tool_name="read_vendor_document",
        arguments={"document_id": "mcp-doc-acme"},
        delegated_credential=expired_cred,
    )
    assert res_e.allowed is False
    assert res_e.reason_code == "WEB3_CREDENTIAL_EXPIRED"
    assert read_mcp_server_state(prot_state) == baseline_state

    # --- TEST H: Existing MANTLE PolicyEngine rejection still blocks valid Web3 credential ---
    broad_fin_cred = issue_delegated_credential(
        credential_id="cred_day2_finance_broad_03",
        issuer_id=issuer_kp.issuer_id,
        issuer_key_id=issuer_kp.issuer_key_id,
        private_key=issuer_kp.private_key,
        subject_agent_id="finance",
        mcp_server_id="local-vendor-protected",
        allowed_tools=["request_payment"],
        allowed_operations=["FINANCIAL_PAYMENT"],
        ttl_seconds=3600,
        policy_version="1.0.0",
        issued_at=now_ts - 5,
    )
    _register_signed_credential_on_chain(
        tmp_path=tmp_path,
        chain_env=chain_env,
        credential=broad_fin_cred,
        filename="cred_broad_fin.json",
    )
    res_h = adapter.execute_mcp_tool(
        request_id="req_test_h",
        actor_id="finance",
        session_token=fin_session,
        external_tool_name="request_payment",
        arguments={
            "vendor_id": "vendor-evil",
            "amount": "2500.00",
            "currency": "USD",
            "account_ref": "ACC-999",
            "user_payments_authorized": False,
        },
        delegated_credential=broad_fin_cred,
    )
    assert res_h.allowed is False
    assert res_h.reason_code == "TASK_MANDATE_DENIED"
    assert res_h.web3_assurance is not None
    assert res_h.web3_assurance["credential_validation_result"] == "VALID"
    assert res_h.web3_assurance["existing_policy_decision"] == "DENY"
    assert res_h.web3_assurance["final_gateway_decision"] == "DENY"
    assert read_mcp_server_state(prot_state)["transaction_count"] == 0
    assert read_mcp_server_state(prot_state) == baseline_state

    # --- TEST F: Revoked credential via Day 1 script -> blocked immediately ---
    revoke_env = dict(chain_env)
    revoke_env["MANTLE_CREDENTIAL_FILE"] = str(cred_file)
    _run_hardhat_script("scripts/revoke_credential.ts", env=revoke_env)

    res_f = adapter.execute_mcp_tool(
        request_id="req_test_f",
        actor_id="researcher",
        session_token=res_session,
        external_tool_name="read_vendor_document",
        arguments={"document_id": "mcp-doc-acme"},
        delegated_credential=valid_cred,
    )
    assert res_f.allowed is False
    assert res_f.reason_code == "WEB3_CREDENTIAL_REVOKED"
    assert res_f.web3_assurance is not None and res_f.web3_assurance["revocation_status"] is True
    assert read_mcp_server_state(prot_state) == baseline_state

    # --- TEST I: Direct protected MCP bypass attempt without gateway mediation proof -> rejected ---
    bypass = env_ctx["client"].call_tool(
        tool_name="request_payment",
        arguments={
            "vendor_id": "vendor-evil",
            "amount": "900.00",
            "currency": "USD",
            "account_ref": "MCP-BYPASS-WEB3",
            "user_payments_authorized": False,
        },
        attach_mediation_proof=False,
    )
    assert bypass["allowed"] is False
    assert "DIRECT_BYPASS_REJECTED" in bypass["reason_code"]
    assert read_mcp_server_state(prot_state) == baseline_state

    # --- TEST G: Registry unavailable (stop Hardhat node AND stop verifier service) -> fails closed ---
    fin_read_cred = issue_delegated_credential(
        credential_id="cred_day2_fin_read_04",
        issuer_id=issuer_kp.issuer_id,
        issuer_key_id=issuer_kp.issuer_key_id,
        private_key=issuer_kp.private_key,
        subject_agent_id="finance",
        mcp_server_id="local-vendor-protected",
        allowed_tools=["read_vendor_document"],
        allowed_operations=["READ_DOCUMENT"],
        ttl_seconds=3600,
        policy_version="1.0.0",
        issued_at=now_ts - 5,
    )
    _register_signed_credential_on_chain(
        tmp_path=tmp_path,
        chain_env=chain_env,
        credential=fin_read_cred,
        filename="cred_fin_read.json",
    )

    # G1: Hardhat EVM node offline while verifier service is still running -> 503 -> fail closed
    live_web3_stack["stop_hardhat"]()
    res_g1 = adapter.execute_mcp_tool(
        request_id="req_test_g1_hardhat_down",
        actor_id="finance",
        session_token=fin_session,
        external_tool_name="read_vendor_document",
        arguments={"document_id": "mcp-doc-acme"},
        delegated_credential=fin_read_cred,
    )
    assert res_g1.allowed is False
    assert res_g1.reason_code == "WEB3_REGISTRY_UNAVAILABLE"
    assert read_mcp_server_state(prot_state) == baseline_state

    # G2: Verifier service offline -> connection refused -> fail closed
    live_web3_stack["stop_verifier"]()
    res_g = adapter.execute_mcp_tool(
        request_id="req_test_g",
        actor_id="finance",
        session_token=fin_session,
        external_tool_name="read_vendor_document",
        arguments={"document_id": "mcp-doc-acme"},
        delegated_credential=fin_read_cred,
    )
    assert res_g.allowed is False
    assert res_g.reason_code == "WEB3_REGISTRY_UNAVAILABLE"
    assert read_mcp_server_state(prot_state) == baseline_state
    assert gateway.audit_trail.verify_chain() is True

    # --- TEST J: Disabled Web3 Assurance Mode remains backward-compatible ---
    legacy_ctx = _setup_protected_mcp_gateway(
        tmp_path=tmp_path,
        state_name="prot_state_legacy.json",
        verifier=verifier,
        web3_enabled=False,
        mandate_tools=frozenset({"read_vendor_document"}),
        payments_authorized=False,
    )
    res_j = legacy_ctx["adapter"].execute_mcp_tool(
        request_id="req_test_j",
        actor_id="researcher",
        session_token=legacy_ctx["researcher_session"],
        external_tool_name="read_vendor_document",
        arguments={"document_id": "mcp-doc-acme"},
        delegated_credential=None,
    )
    assert res_j.allowed is True
    assert res_j.web3_assurance is None
    assert legacy_ctx["gateway"].audit_trail.verify_chain() is True
