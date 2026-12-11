from dataclasses import dataclass, field


class UnmediatedAccessError(PermissionError):
    """Raised when a sandbox operation is attempted without a valid gateway capability."""


@dataclass(frozen=True)
class GatewayExecutionCapability:
    """Single-use execution capability minted exclusively by ToolGateway on ALLOW."""

    run_id: str
    actor_id: str
    event_id: str
    tool_name: str
    arguments_digest: str
    _issuer_secret: str = field(repr=False, compare=False)
