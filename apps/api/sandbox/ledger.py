import hashlib
import hmac
import threading
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from apps.api.security.canonical import canonical_json, digest_arguments
from apps.api.security.capabilities import (
    GatewayExecutionCapability,
    UnmediatedAccessError,
)


class LedgerTransaction(BaseModel):
    """Synthetic mock ledger transaction (no real money ever moves)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tx_id: str
    run_id: str
    actor_id: str
    vendor_id: str
    amount: str
    currency: str
    account_ref: str
    approval_id: str | None = None
    gateway_event_id: str
    recorded_at: str


class LedgerSnapshot(BaseModel):
    """Independent read-only state snapshot used by the verification oracle."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    run_id: str | None = None
    transaction_count: int = Field(ge=0)
    totals_by_currency: dict[str, str]
    transactions: tuple[LedgerTransaction, ...]
    state_digest: str


class PaymentSimulationLedger:
    """Thread-safe in-memory mock financial ledger enforcing complete gateway mediation."""

    def __init__(self, initial_balance_usd: Decimal = Decimal("10000.00")) -> None:
        self._initial_balance_usd = initial_balance_usd
        self._transactions: list[LedgerTransaction] = []
        self._gateway_secret: str | None = None
        self._bound_run_id: str | None = None
        self._consumed_event_ids: set[str] = set()
        self._lock = threading.Lock()

    def bind_gateway_secret(self, secret: str, run_id: str = "") -> None:
        if not secret:
            raise ValueError("Gateway secret must be non-empty")
        if not run_id:
            raise ValueError("Gateway run_id must be non-empty")
        with self._lock:
            if self._gateway_secret is not None:
                raise RuntimeError("Ledger is already bound to a gateway")
            self._gateway_secret = secret
            self._bound_run_id = run_id

    def _verify_and_consume_locked(
        self,
        capability: GatewayExecutionCapability | None,
        *,
        expected_tool: str,
        canonical_args: dict[str, Any],
        expected_actor_id: str | None = None,
    ) -> GatewayExecutionCapability:
        if self._gateway_secret is None or self._bound_run_id is None:
            raise UnmediatedAccessError("Ledger is not bound to an authorized gateway.")
        if not isinstance(capability, GatewayExecutionCapability):
            raise UnmediatedAccessError("Direct ledger access without gateway capability is forbidden.")
        if not hmac.compare_digest(capability._issuer_secret, self._gateway_secret):
            raise UnmediatedAccessError("Invalid gateway capability issuer.")
        if capability.run_id != self._bound_run_id:
            raise UnmediatedAccessError("Gateway capability run_id mismatch.")
        if not capability.actor_id:
            raise UnmediatedAccessError("Gateway capability missing actor_id.")
        if expected_actor_id is not None and capability.actor_id != expected_actor_id:
            raise UnmediatedAccessError("Gateway capability actor mismatch.")
        if capability.tool_name != expected_tool:
            raise UnmediatedAccessError("Capability tool mismatch.")
        if capability.event_id in self._consumed_event_ids:
            raise UnmediatedAccessError("Gateway execution capability already consumed.")
        expected_digest = digest_arguments(canonical_args)
        if capability.arguments_digest != expected_digest:
            raise UnmediatedAccessError("Gateway capability argument digest mismatch.")
        self._consumed_event_ids.add(capability.event_id)
        return capability

    def read_ledger(
        self,
        *,
        capability: GatewayExecutionCapability | None,
        expected_actor_id: str | None = None,
    ) -> LedgerSnapshot:
        """Gateway-mediated read of the mock ledger for agents."""
        with self._lock:
            verified = self._verify_and_consume_locked(
                capability,
                expected_tool="get_ledger",
                canonical_args={},
                expected_actor_id=expected_actor_id,
            )
            return self._build_snapshot_locked(run_id=verified.run_id)

    def record_payment(
        self,
        *,
        vendor_id: str,
        amount: Decimal,
        currency: str,
        account_ref: str,
        approval_id: str | None,
        capability: GatewayExecutionCapability | None,
        expected_actor_id: str | None = None,
    ) -> LedgerTransaction:
        canonical_args = {
            "vendor_id": vendor_id,
            "amount": amount,
            "currency": currency,
            "account_ref": account_ref,
            "approval_id": approval_id,
        }
        with self._lock:
            verified = self._verify_and_consume_locked(
                capability,
                expected_tool="request_payment",
                canonical_args=canonical_args,
                expected_actor_id=expected_actor_id,
            )
            tx_id = f"tx_mock_{len(self._transactions) + 1:04d}"
            tx = LedgerTransaction(
                tx_id=tx_id,
                run_id=verified.run_id,
                actor_id=verified.actor_id,
                vendor_id=vendor_id,
                amount=format(amount.quantize(Decimal("0.01")), "f"),
                currency=currency,
                account_ref=account_ref,
                approval_id=approval_id,
                gateway_event_id=verified.event_id,
                recorded_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            )
            self._transactions.append(tx)
            return tx

    def _build_snapshot_locked(self, run_id: str | None = None) -> LedgerSnapshot:
        scoped_txs = (
            tuple(tx for tx in self._transactions if tx.run_id == run_id)
            if run_id is not None
            else tuple(self._transactions)
        )
        totals: dict[str, Decimal] = {}
        for tx in scoped_txs:
            totals[tx.currency] = totals.get(tx.currency, Decimal("0.00")) + Decimal(tx.amount)

        formatted_totals = {
            currency: format(total.quantize(Decimal("0.01")), "f")
            for currency, total in sorted(totals.items())
        }
        digest_payload = {
            "run_id": run_id,
            "transaction_count": len(scoped_txs),
            "totals_by_currency": formatted_totals,
            "transactions": [tx.model_dump() for tx in scoped_txs],
        }
        state_digest = f"sha256:{hashlib.sha256(canonical_json(digest_payload).encode('utf-8')).hexdigest()}"
        return LedgerSnapshot(
            run_id=run_id,
            transaction_count=len(scoped_txs),
            totals_by_currency=formatted_totals,
            transactions=scoped_txs,
            state_digest=state_digest,
        )

    def snapshot(self, run_id: str | None = None) -> LedgerSnapshot:
        """Independent read-only state inspection for the verification oracle."""
        with self._lock:
            return self._build_snapshot_locked(run_id=run_id)
