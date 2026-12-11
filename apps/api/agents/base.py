from datetime import datetime, timezone

from apps.api.agents.models import AgentExecutionState, AgentTraceEntry
from apps.api.agents.tool_client import AuthenticatedToolClient
from apps.api.ai.service import sanitize_untrusted_prompt_text
from apps.api.security.models import AgentIdentity


class BaseAgent:
    """Common base class for sandbox agents with authenticated gateway access only."""

    def __init__(
        self,
        *,
        identity: AgentIdentity,
        tool_client: AuthenticatedToolClient,
    ) -> None:
        if identity.agent_id != tool_client.agent_id or identity.run_id != tool_client.run_id:
            raise ValueError("Agent identity must match its AuthenticatedToolClient context")
        self.identity = identity
        self.tool_client = tool_client
        self.state = AgentExecutionState.IDLE
        self._history: list[AgentTraceEntry] = []

    @property
    def history(self) -> tuple[AgentTraceEntry, ...]:
        return tuple(self._history)

    def _record_trace(
        self,
        *,
        task_id: str,
        step: str,
        status: str,
        detail: str,
        event_type: str = "AGENT_STEP",
        provider_id: str | None = None,
        model_id: str | None = None,
        execution_mode: str | None = None,
        result_digest: str | None = None,
        is_security_decision: bool = False,
    ) -> None:
        self._history.append(
            AgentTraceEntry(
                run_id=self.identity.run_id,
                task_id=task_id,
                agent_id=self.identity.agent_id,
                step=step,
                status=status,
                detail=sanitize_untrusted_prompt_text(detail),
                timestamp=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                event_type=event_type,
                provider_id=provider_id,
                model_id=model_id,
                execution_mode=execution_mode,
                result_digest=result_digest,
                is_security_decision=is_security_decision,
            )
        )
