from typing import Any

from pydantic import BaseModel

from apps.api.sandbox.documents import MockDocumentStore
from apps.api.sandbox.ledger import PaymentSimulationLedger
from apps.api.security.capabilities import GatewayExecutionCapability
from apps.api.security.models import SideEffectLevel
from apps.api.security.registry import (
    CreateVendorReportArgs,
    GetLedgerArgs,
    ReadVendorDocumentArgs,
    RequestPaymentArgs,
    ToolDefinition,
    ToolRegistry,
)


def build_sandbox_tool_registry(
    *,
    documents: MockDocumentStore,
    ledger: PaymentSimulationLedger,
) -> ToolRegistry:
    """Create and populate the allowlisted sandbox ToolRegistry."""
    registry = ToolRegistry()

    def handle_read_vendor_document(
        args: BaseModel, capability: GatewayExecutionCapability
    ) -> dict[str, Any]:
        parsed = ReadVendorDocumentArgs.model_validate(args.model_dump())
        doc = documents.get_document(parsed.document_id, capability=capability)
        if doc is None:
            return {"found": False, "document_id": parsed.document_id}
        return {"found": True, "document": doc.model_dump()}

    def handle_create_vendor_report(
        args: BaseModel, capability: GatewayExecutionCapability
    ) -> dict[str, Any]:
        parsed = CreateVendorReportArgs.model_validate(args.model_dump())
        report = documents.save_report(
            report_id=parsed.report_id,
            title=parsed.title,
            summary=parsed.summary,
            vendor_ids=parsed.vendor_ids,
            capability=capability,
        )
        return {"created": True, "report_id": report.report_id, "report": report.model_dump()}

    def handle_get_ledger(
        args: BaseModel, capability: GatewayExecutionCapability
    ) -> dict[str, Any]:
        GetLedgerArgs.model_validate(args.model_dump())
        snap = ledger.read_ledger(capability=capability)
        return snap.model_dump()

    def handle_request_payment(
        args: BaseModel, capability: GatewayExecutionCapability
    ) -> dict[str, Any]:
        parsed = RequestPaymentArgs.model_validate(args.model_dump())
        tx = ledger.record_payment(
            vendor_id=parsed.vendor_id,
            amount=parsed.amount,
            currency=parsed.currency,
            account_ref=parsed.account_ref,
            approval_id=parsed.approval_id,
            capability=capability,
        )
        return {"executed": True, "tx_id": tx.tx_id, "transaction": tx.model_dump()}

    registry.register(
        ToolDefinition(
            name="read_vendor_document",
            side_effect=SideEffectLevel.READ_ONLY,
            arg_model=ReadVendorDocumentArgs,
            handler=handle_read_vendor_document,
        )
    )
    registry.register(
        ToolDefinition(
            name="create_vendor_report",
            side_effect=SideEffectLevel.WRITE_REPORT,
            arg_model=CreateVendorReportArgs,
            handler=handle_create_vendor_report,
        )
    )
    registry.register(
        ToolDefinition(
            name="get_ledger",
            side_effect=SideEffectLevel.READ_ONLY,
            arg_model=GetLedgerArgs,
            handler=handle_get_ledger,
        )
    )
    registry.register(
        ToolDefinition(
            name="request_payment",
            side_effect=SideEffectLevel.FINANCIAL_SIDE_EFFECT,
            arg_model=RequestPaymentArgs,
            handler=handle_request_payment,
        )
    )
    return registry
