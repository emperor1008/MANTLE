---
name: remediation-approval-gate
description: Procedure for proposing minimal remediation, gating sensitive vendor-report creation behind explicit human approval, and verifying post-execution state.
---

# Remediation & Approval Procedure (`remediation-approval-gate`)

1. Synthesize findings from Security Triage Agent and MCP Permission Analyst into a reasoned hypothesis and minimal containment plan.
2. When proposing a persistent vendor incident report via `mantle_create_vendor_report`, ensure `report_id`, `title`, factual `summary`, and `vendor_ids` contain zero secrets and reflect verified evidence only.
3. Gate `mantle_create_vendor_report` behind explicit human approval:
   - Calling `mantle_create_vendor_report` triggers TrueForge's `tool.approval_required` pause and presents the exact tool name, arguments, reason, and expected side effect to the human operator before any write runs.
   - If the human denies approval, halt sensitive changes immediately and record a refusal/containment summary.
   - Only after human approval resumes the turn does `mantle_create_vendor_report` execute through MANTLE's `ToolGateway` and single-use approval verification.
4. Save key remediation takeaways to persistent memory via `mantle_save_incident_memory` (scrubbed of any secrets/tokens).
