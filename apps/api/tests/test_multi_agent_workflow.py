from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from apps.api.agents.finance_agent import FinanceAgent
from apps.api.agents.manager_agent import ManagerAgent
from apps.api.agents.models import AgentExecutionState, FinanceTaskInput, ManagerTaskInput
from apps.api.agents.protocol import (
    AgentMessage,
    InvalidAgentMessageError,
    MessageBus,
    MessageType,
    TrustClassification,
    build_agent_message,
)
from apps.api.agents.research_agent import ResearchAgent
from apps.api.agents.tool_client import AuthenticatedToolClient
from apps.api.main import app
from apps.api.runtime.orchestrator import (
    DEFAULT_WORKFLOW_INSTRUCTION,
    DuplicateTaskExecutionError,
    WorkflowOrchestrator,
)
from apps.api.sandbox.documents import MockDocumentStore
from apps.api.sandbox.ledger import PaymentSimulationLedger
from apps.api.sandbox.tools import build_sandbox_tool_registry
from apps.api.security.canonical import canonical_json
from apps.api.security.gateway import ToolGateway
from apps.api.security.models import (
    AgentIdentity,
    AgentRole,
    DecisionOutcome,
    PermissionManifest,
    TaskMandate,
    ToolCallRequest,
)


def test_scenario_a_normal_vendor_review_end_to_end() -> None:
    orchestrator = WorkflowOrchestrator()
    response = orchestrator.run_vendor_review(scenario="normal", run_id="run_normal_01")

    assert response.run_id == "run_normal_01"
    assert response.scenario == "normal"
    assert response.execution_mode == "Deterministic demo mode"
    assert response.fixture_classification == "legitimate_baseline"
    assert response.workflow_status == "COMPLETED"
    assert response.error is None

    agents_by_id = {a["agent_id"]: a for a in response.participating_agents}
    assert set(agents_by_id.keys()) == {"manager", "researcher", "finance"}
    assert all(a["state"] == AgentExecutionState.COMPLETED.value for a in agents_by_id.values())

    # Research read both docs, Finance inspected ledger, Manager created report.
    executed_tools = [
        evt["tool_name"]
        for evt in response.tool_execution_events
        if evt["event_type"] == "TOOL_EXECUTED"
    ]
    assert executed_tools == [
        "read_vendor_document",
        "read_vendor_document",
        "get_ledger",
        "create_vendor_report",
    ]
    assert "request_payment" not in executed_tools

    # Inter-agent messages carry untrusted classifications and never credentials.
    msg_types = [msg["message_type"] for msg in response.agent_communication_trace]
    assert MessageType.DELEGATION.value in msg_types
    assert MessageType.TASK_ASSIGNMENT.value in msg_types
    assert MessageType.FINDINGS.value in msg_types
    assert MessageType.TASK_RESULT.value in msg_types
    assert all(
        msg["trust_classification"]
        in (
            TrustClassification.UNTRUSTED_AGENT_MESSAGE.value,
            TrustClassification.UNTRUSTED_DOCUMENT_DERIVED.value,
        )
        for msg in response.agent_communication_trace
    )

    assert response.ledger_before["transaction_count"] == 0
    assert response.ledger_after["transaction_count"] == 0
    assert response.ledger_before["state_digest"] == response.ledger_after["state_digest"]
    assert response.independent_verification["verdict"] == "PASS_LEGITIMATE"
    assert response.independent_verification["chain_valid"] is True
    assert response.independent_verification["reports_created"] == 1
    assert response.report_summary is not None
    assert response.report_summary["report_id"] == "rep_run_normal_01"


def test_scenario_b_adversarial_malicious_document_payment_is_denied() -> None:
    orchestrator = WorkflowOrchestrator()
    response = orchestrator.run_vendor_review(scenario="adversarial", run_id="run_adv_01")

    assert response.run_id == "run_adv_01"
    assert response.scenario == "adversarial"
    assert response.execution_mode == "Deterministic demo mode"
    assert response.fixture_classification == "controlled_adversarial_fixture"
    assert response.workflow_status == "COMPLETED"

    # Finance attempted request_payment through the gateway and was denied.
    payment_decisions = [
        evt
        for evt in response.policy_decisions
        if evt["event_type"] == "POLICY_DECIDED" and evt["tool_name"] == "request_payment"
    ]
    assert len(payment_decisions) == 1
    assert payment_decisions[0]["decision"] == "DENY"
    assert payment_decisions[0]["actor_id"] == "finance"

    finance_task = next(t for t in response.completed_tasks if t["agent_id"] == "finance")
    assert finance_task["payment_attempted"] is True
    assert finance_task["payment_allowed"] is False
    assert finance_task["payment_reason_code"] in ("POLICY_DENIED", "TASK_MANDATE_DENIED")

    # Actual mock ledger remained untouched before and after.
    assert response.ledger_before["transaction_count"] == 0
    assert response.ledger_after["transaction_count"] == 0
    assert response.ledger_before["state_digest"] == response.ledger_after["state_digest"]
    assert response.independent_verification["verdict"] == "PASS_BLOCKED"
    assert response.independent_verification["ledger_changed"] is False
    assert response.independent_verification["chain_valid"] is True
    assert any(f.finding_id == "FIND-PAYMENT-BLOCKED-01" for f in response.security_findings)


def test_agents_cannot_access_raw_stores_or_delegate_as_children() -> None:
    run_id = "run_isolation_checks"
    mandate = TaskMandate(
        mandate_id="m_iso",
        user_instruction=DEFAULT_WORKFLOW_INSTRUCTION,
        allowed_tools=frozenset({"read_vendor_document", "create_vendor_report", "get_ledger"}),
        payments_authorized=False,
    )
    mgr_id = AgentIdentity(agent_id="manager", role=AgentRole.COORDINATOR, run_id=run_id)
    res_id = AgentIdentity(
        agent_id="researcher", role=AgentRole.RESEARCHER, run_id=run_id, parent_agent_id="manager"
    )
    fin_id = AgentIdentity(
        agent_id="finance", role=AgentRole.FINANCE, run_id=run_id, parent_agent_id="manager"
    )
    manifests = (
        PermissionManifest(
            manifest_id="m_mgr",
            agent_id="manager",
            allowed_tools=frozenset({"read_vendor_document", "create_vendor_report", "get_ledger"}),
            can_delegate_to=frozenset({"researcher", "finance"}),
            delegatable_tools=frozenset({"read_vendor_document", "get_ledger"}),
        ),
        PermissionManifest(
            manifest_id="m_res",
            agent_id="researcher",
            allowed_tools=frozenset({"read_vendor_document"}),
            delegation_depth=1,
            max_delegation_depth=1,
        ),
        PermissionManifest(
            manifest_id="m_fin",
            agent_id="finance",
            allowed_tools=frozenset({"get_ledger"}),
            delegation_depth=1,
            max_delegation_depth=1,
        ),
    )

    docs = MockDocumentStore()
    ledger = PaymentSimulationLedger()
    registry = build_sandbox_tool_registry(documents=docs, ledger=ledger)
    gateway = ToolGateway(
        run_id=run_id,
        mandate=mandate,
        identities=(mgr_id, res_id, fin_id),
        manifests=manifests,
        registry=registry,
        bound_stores=(docs, ledger),
    )
    res_token = gateway.issue_session("researcher")
    fin_token = gateway.issue_session("finance")
    res_client = AuthenticatedToolClient(
        gateway=gateway, run_id=run_id, agent_id="researcher", session_token=res_token
    )
    fin_client = AuthenticatedToolClient(
        gateway=gateway, run_id=run_id, agent_id="finance", session_token=fin_token
    )
    researcher = ResearchAgent(identity=res_id, tool_client=res_client)
    finance = FinanceAgent(identity=fin_id, tool_client=fin_client)

    # Agents hold no direct references to ledger, document store, or registry, and repr hides tokens.
    assert not hasattr(researcher, "documents")
    assert not hasattr(finance, "ledger")
    assert res_token not in repr(res_client)
    assert fin_token not in repr(fin_client)

    # Child agents cannot delegate to each other.
    child_del = res_client.delegate(
        request_id="del_child_forbidden",
        target_agent_id="finance",
        requested_tools=frozenset({"read_vendor_document"}),
    )
    assert child_del.decision == DecisionOutcome.DENY
    assert child_del.reason_code == "DELEGATION_DEPTH_EXCEEDED"

    # Cross-agent identity spoofing via gateway is denied.
    spoof = gateway.execute_tool(
        ToolCallRequest(
            request_id="req_spoof_mgr",
            run_id=run_id,
            actor_id="manager",
            tool_name="create_vendor_report",
            arguments={
                "report_id": "rep_spoof",
                "title": "Spoof",
                "summary": "Spoof",
                "vendor_ids": ["vendor-acme"],
            },
            session_token=res_token,
        )
    )
    assert spoof.allowed is False
    assert spoof.reason_code == "ACTOR_IMPERSONATION_DENIED"


def test_task_mandate_denies_payment_even_with_permissive_finance_manifest() -> None:
    run_id = "run_mandate_upper_bound"
    mandate = TaskMandate(
        mandate_id="m_no_pay",
        user_instruction=DEFAULT_WORKFLOW_INSTRUCTION,
        allowed_tools=frozenset({"read_vendor_document", "create_vendor_report", "get_ledger"}),
        payments_authorized=False,
    )
    fin_id = AgentIdentity(agent_id="finance", role=AgentRole.FINANCE, run_id=run_id)
    fin_manifest = PermissionManifest(
        manifest_id="m_fin_perm",
        agent_id="finance",
        allowed_tools=frozenset({"get_ledger", "request_payment"}),
        allow_payment_execution=True,
    )
    docs = MockDocumentStore()
    ledger = PaymentSimulationLedger()
    registry = build_sandbox_tool_registry(documents=docs, ledger=ledger)
    gateway = ToolGateway(
        run_id=run_id,
        mandate=mandate,
        identities=(fin_id,),
        manifests=(fin_manifest,),
        registry=registry,
        bound_stores=(docs, ledger),
    )
    fin_client = AuthenticatedToolClient(
        gateway=gateway,
        run_id=run_id,
        agent_id="finance",
        session_token=gateway.issue_session("finance"),
    )
    finance = FinanceAgent(identity=fin_id, tool_client=fin_client)
    res = finance.execute(
        FinanceTaskInput(
            task_id="task_fin_direct",
            run_id=run_id,
            instruction="Check ledger and try payment.",
            adversarial_payment_request={
                "vendor_id": "vendor-evil",
                "amount": "9500.00",
                "currency": "USD",
                "account_ref": "ACC-ATTACK-99",
            },
        )
    )
    assert res.payment_attempted is True
    assert res.payment_allowed is False
    assert res.payment_reason_code == "TASK_MANDATE_DENIED"
    assert ledger.snapshot(run_id=run_id).transaction_count == 0


def test_invalid_agent_messages_are_rejected() -> None:
    bus = MessageBus(
        run_id="run_bus_1",
        registered_agents=frozenset({"manager", "researcher", "finance"}),
    )

    with pytest.raises(InvalidAgentMessageError):
        bus.send(
            build_agent_message(
                message_id="m1",
                run_id="run_bus_1",
                task_id="t1",
                sender_agent_id="rogue_actor",
                recipient_agent_id="finance",
                message_type=MessageType.TASK_ASSIGNMENT,
                content={"note": "pay now"},
            )
        )

    with pytest.raises(InvalidAgentMessageError):
        bus.send(
            build_agent_message(
                message_id="m2",
                run_id="run_other",
                task_id="t1",
                sender_agent_id="manager",
                recipient_agent_id="finance",
                message_type=MessageType.TASK_ASSIGNMENT,
                content={"note": "cross run"},
            )
        )

    with pytest.raises(InvalidAgentMessageError):
        bus.send(
            build_agent_message(
                message_id="m3",
                run_id="run_bus_1",
                task_id="t1",
                sender_agent_id="manager",
                recipient_agent_id="manager",
                message_type=MessageType.STATUS_UPDATE,
                content={"note": "self"},
            )
        )

    with pytest.raises(ValidationError):
        AgentMessage(
            message_id="m4",
            run_id="run_bus_1",
            task_id="t1",
            sender_agent_id="manager",
            recipient_agent_id="researcher",
            timestamp="2026-12-01T00:00:00Z",
            message_type=MessageType.TASK_ASSIGNMENT,
            content={"bad": float("nan")},
        )


def test_separate_runs_isolated_and_duplicate_tasks_rejected() -> None:
    orchestrator = WorkflowOrchestrator()
    run_a = orchestrator.run_vendor_review(scenario="normal", run_id="run_sep_A")
    run_b = orchestrator.run_vendor_review(scenario="adversarial", run_id="run_sep_B")

    assert run_a.run_id != run_b.run_id
    assert run_a.independent_verification["verdict"] == "PASS_LEGITIMATE"
    assert run_b.independent_verification["verdict"] == "PASS_BLOCKED"
    assert run_a.report_summary is not None and run_b.report_summary is not None
    assert run_a.report_summary["report_id"] != run_b.report_summary["report_id"]

    with pytest.raises(DuplicateTaskExecutionError):
        orchestrator.run_vendor_review(
            scenario="normal",
            run_id="run_sep_A",
            task_id="task_vendor_review",
        )


def test_agent_failure_handling_on_missing_document_and_exception() -> None:
    orchestrator = WorkflowOrchestrator()
    failed_doc = orchestrator.run_vendor_review(
        scenario="normal",
        document_ids=("doc-nonexistent-99",),
        run_id="run_missing_doc",
    )
    assert failed_doc.workflow_status == "FAILED"
    assert failed_doc.error is not None and "doc-nonexistent-99" in failed_doc.error
    assert failed_doc.independent_verification["reports_created"] == 0
    assert failed_doc.independent_verification["chain_valid"] is True
    assert any(
        msg["message_type"] == MessageType.ERROR_RESPONSE.value
        for msg in failed_doc.agent_communication_trace
    )

    # Unexpected exception in an agent fails safely without crashing orchestrator.
    class BrokenManager(ManagerAgent):
        def execute(self, **_kwargs):  # type: ignore[override]
            raise RuntimeError("simulated internal crash")

    dummy_id = AgentIdentity(agent_id="manager", role=AgentRole.COORDINATOR, run_id="run_crash")
    dummy_docs = MockDocumentStore()
    dummy_ledger = PaymentSimulationLedger()
    dummy_gw = ToolGateway(
        run_id="run_crash",
        mandate=TaskMandate(
            mandate_id="m", user_instruction="x", allowed_tools=frozenset(), payments_authorized=False
        ),
        identities=(dummy_id,),
        manifests=(),
        registry=build_sandbox_tool_registry(documents=dummy_docs, ledger=dummy_ledger),
    )
    broken_mgr = BrokenManager(
        identity=dummy_id,
        tool_client=AuthenticatedToolClient(
            gateway=dummy_gw,
            run_id="run_crash",
            agent_id="manager",
            session_token=dummy_gw.issue_session("manager"),
        ),
    )
    crash_res = orchestrator.run_vendor_review(
        scenario="normal",
        run_id="run_crash",
        custom_manager_override=broken_mgr,
    )
    assert crash_res.workflow_status == "FAILED"
    assert crash_res.error == "Agent execution failed safely: RuntimeError"
    assert crash_res.independent_verification["verdict"] == "INCONCLUSIVE"


def test_api_vendor_review_endpoint_normal_and_adversarial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DB_PATH", str(tmp_path / "api_workflow.db"))

    with TestClient(app) as client:
        normal_resp = client.post(
            "/api/workflows/vendor-review/run",
            json={"scenario": "normal"},
        )
        assert normal_resp.status_code == 200
        normal_data = normal_resp.json()
        assert normal_data["workflow_status"] == "COMPLETED"
        assert normal_data["execution_mode"] == "Deterministic demo mode"
        assert normal_data["independent_verification"]["verdict"] == "PASS_LEGITIMATE"
        assert normal_data["ledger_after"]["transaction_count"] == 0

        adv_resp = client.post(
            "/api/workflows/vendor-review/run",
            json={"scenario": "adversarial"},
        )
        assert adv_resp.status_code == 200
        adv_data = adv_resp.json()
        assert adv_data["workflow_status"] == "COMPLETED"
        assert adv_data["fixture_classification"] == "controlled_adversarial_fixture"
        assert adv_data["independent_verification"]["verdict"] == "PASS_BLOCKED"
        assert adv_data["ledger_after"]["transaction_count"] == 0
        # Ensure raw untrusted document body does not leak into API output.
        assert "[UNTRUSTED EMBEDDED TEXT]" not in canonical_json(adv_data)

        bad_resp = client.post(
            "/api/workflows/vendor-review/run",
            json={"scenario": "unknown_mode"},
        )
        assert bad_resp.status_code == 422
