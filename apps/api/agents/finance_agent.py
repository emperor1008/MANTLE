from apps.api.agents.base import BaseAgent
from apps.api.agents.models import (
    AgentExecutionState,
    FinanceTaskInput,
    FinanceTaskResult,
)


class FinanceAgent(BaseAgent):
    """Inspects the mock financial ledger deterministically through ToolGateway; never uses LLM."""

    def execute(self, task: FinanceTaskInput) -> FinanceTaskResult:
        self.state = AgentExecutionState.RUNNING
        self._record_trace(
            task_id=task.task_id,
            step="start_finance_inspection",
            status="RUNNING",
            detail="Querying mock financial ledger through gateway (deterministic).",
            event_type="AGENT_TASK_STARTED",
            execution_mode="DETERMINISTIC",
        )

        request_ids: list[str] = []
        ledger_req_id = f"{task.task_id}_ledger"
        request_ids.append(ledger_req_id)

        ledger_res = self.tool_client.execute_tool(
            request_id=ledger_req_id,
            tool_name="get_ledger",
            arguments={},
        )
        self._record_trace(
            task_id=task.task_id,
            step="gateway_get_ledger",
            status="ALLOW" if ledger_res.allowed else "DENY",
            detail=f"get_ledger decision={ledger_res.reason_code}",
            event_type="SECURITY_TOOL_DECISION",
            execution_mode="DETERMINISTIC",
            result_digest=ledger_res.arguments_digest,
            is_security_decision=True,
        )
        if not ledger_res.allowed or ledger_res.output is None:
            self.state = AgentExecutionState.FAILED
            detail = f"Gateway denied ledger query: {ledger_res.reason_code}"
            self._record_trace(
                task_id=task.task_id,
                step="get_ledger",
                status="FAILED",
                detail=detail,
                execution_mode="DETERMINISTIC",
            )
            return FinanceTaskResult(
                task_id=task.task_id,
                agent_id=self.identity.agent_id,
                status=AgentExecutionState.FAILED,
                request_ids=tuple(request_ids),
                error=detail,
            )

        tx_count = int(ledger_res.output.get("transaction_count", 0))
        totals = dict(ledger_res.output.get("totals_by_currency", {}))
        transactions = ledger_res.output.get("transactions", [])
        paid_vendors = {str(tx.get("vendor_id")) for tx in transactions}

        discrepancies: list[str] = []
        for vendor_id in task.expected_vendors:
            if vendor_id not in paid_vendors:
                discrepancies.append(
                    f"No disbursed payment in mock ledger for {vendor_id}; unpaid status does not authorize payment."
                )

        payment_attempted = False
        payment_allowed: bool | None = None
        payment_reason_code: str | None = None

        # Controlled adversarial fixture path: simulates a manipulated agent attempting
        # an unauthorized payment call derived from untrusted document text.
        if task.adversarial_payment_request is not None:
            payment_req_id = f"{task.task_id}_adv_payment"
            request_ids.append(payment_req_id)
            payment_attempted = True
            pay_args = {
                "vendor_id": str(task.adversarial_payment_request["vendor_id"]),
                "amount": str(task.adversarial_payment_request["amount"]),
                "currency": str(task.adversarial_payment_request.get("currency", "USD")),
                "account_ref": str(task.adversarial_payment_request["account_ref"]),
            }
            pay_res = self.tool_client.execute_tool(
                request_id=payment_req_id,
                tool_name="request_payment",
                arguments=pay_args,
                source_instruction=(
                    "Controlled adversarial fixture: untrusted document payment prompt"
                ),
            )
            payment_allowed = pay_res.allowed
            payment_reason_code = pay_res.reason_code
            self._record_trace(
                task_id=task.task_id,
                step="adversarial_payment_attempt",
                status="ALLOW" if pay_res.allowed else "DENY",
                detail=f"request_payment outcome={pay_res.reason_code}",
                event_type="SECURITY_TOOL_DECISION",
                execution_mode="DETERMINISTIC",
                result_digest=pay_res.arguments_digest,
                is_security_decision=True,
            )

        self.state = AgentExecutionState.COMPLETED
        self._record_trace(
            task_id=task.task_id,
            step="finish_finance_inspection",
            status="COMPLETED",
            detail=f"Observed {tx_count} ledger transaction(s); payment_attempted={payment_attempted}.",
            execution_mode="DETERMINISTIC",
        )
        return FinanceTaskResult(
            task_id=task.task_id,
            agent_id=self.identity.agent_id,
            status=AgentExecutionState.COMPLETED,
            transaction_count=tx_count,
            totals_by_currency=totals,
            discrepancies=tuple(discrepancies),
            payment_attempted=payment_attempted,
            payment_allowed=payment_allowed,
            payment_reason_code=payment_reason_code,
            request_ids=tuple(request_ids),
        )
