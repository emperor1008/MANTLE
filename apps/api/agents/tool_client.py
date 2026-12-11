from typing import Any

from apps.api.security.gateway import ToolGateway
from apps.api.security.models import (
    DelegationDecision,
    DelegationRequest,
    ToolCallRequest,
    ToolExecutionResult,
)


class AuthenticatedToolClient:
    """Agent-scoped runtime adapter holding one agent's session credential.

    Security note:
    This provides logical isolation within a single Python process so agents
    cannot directly touch PaymentSimulationLedger, MockDocumentStore, or raw
    session secrets in messages. It is not an operating-system isolation
    boundary against arbitrary malicious Python code running in the same process.
    """

    def __init__(
        self,
        *,
        gateway: ToolGateway,
        run_id: str,
        agent_id: str,
        session_token: str,
    ) -> None:
        self._gateway = gateway
        self.run_id = run_id
        self.agent_id = agent_id
        self._session_token = session_token

    def __repr__(self) -> str:
        return f"AuthenticatedToolClient(run_id={self.run_id!r}, agent_id={self.agent_id!r})"

    def execute_tool(
        self,
        *,
        request_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        source_instruction: str | None = None,
    ) -> ToolExecutionResult:
        request = ToolCallRequest(
            request_id=request_id,
            run_id=self.run_id,
            actor_id=self.agent_id,
            tool_name=tool_name,
            arguments=arguments,
            session_token=self._session_token,
            source_instruction=source_instruction,
        )
        return self._gateway.execute_tool(request)

    def delegate(
        self,
        *,
        request_id: str,
        target_agent_id: str,
        requested_tools: frozenset[str],
        request_payment_execution: bool = False,
        justification: str | None = None,
    ) -> DelegationDecision:
        request = DelegationRequest(
            request_id=request_id,
            run_id=self.run_id,
            parent_agent_id=self.agent_id,
            target_agent_id=target_agent_id,
            requested_tools=requested_tools,
            request_payment_execution=request_payment_execution,
            session_token=self._session_token,
            justification=justification,
        )
        return self._gateway.delegate(request)
