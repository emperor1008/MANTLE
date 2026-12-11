from dataclasses import dataclass
from decimal import Decimal
from typing import Annotated, Any, Callable, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from apps.api.security.capabilities import GatewayExecutionCapability
from apps.api.security.models import SideEffectLevel


class ReadVendorDocumentArgs(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    document_id: str = Field(min_length=1, max_length=64)


class CreateVendorReportArgs(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    report_id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=160)
    summary: str = Field(min_length=1, max_length=2000)
    vendor_ids: list[Annotated[str, Field(min_length=1, max_length=64)]] = Field(
        min_length=1, max_length=50
    )


class GetLedgerArgs(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class RequestPaymentArgs(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    vendor_id: str = Field(min_length=1, max_length=64)
    amount: Decimal = Field(gt=Decimal("0"), max_digits=12, decimal_places=2)
    currency: Literal["USD", "INR", "EUR"] = "USD"
    account_ref: str = Field(min_length=4, max_length=64)
    approval_id: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("amount", mode="before")
    @classmethod
    def _reject_bool_and_non_finite(cls, value: Any) -> Any:
        if isinstance(value, bool):
            raise ValueError("amount must be numeric, not bool")
        return value


ToolHandler = Callable[[BaseModel, GatewayExecutionCapability], dict[str, Any]]


@dataclass(frozen=True)
class ToolDefinition:
    """Registered sandbox tool metadata and strict input schema."""

    name: str
    side_effect: SideEffectLevel
    arg_model: type[BaseModel]
    handler: ToolHandler


class ToolRegistry:
    """Allowlisted registry of sandbox tools. Unknown names and aliases fail closed."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolDefinition] = {}

    def register(self, definition: ToolDefinition) -> None:
        if definition.name in self._tools:
            raise ValueError(f"Tool already registered: {definition.name}")
        self._tools[definition.name] = definition

    def get(self, tool_name: str) -> ToolDefinition | None:
        # Exact match only: rejects aliases, whitespace variants, and case variants.
        return self._tools.get(tool_name)

    def registered_names(self) -> frozenset[str]:
        return frozenset(self._tools.keys())
