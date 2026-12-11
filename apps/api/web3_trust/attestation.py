from __future__ import annotations

from typing import Any, Iterable, Literal, Mapping

from scripts.verify_evidence import (
    VALID_CLASSIFICATIONS,
    compute_bundle_digest,
    verify_evidence_dict,
)

from .config import load_web3_settings
from .hashing import (
    bytes32_to_sha256_digest,
    hash_agent_identity,
    hash_credential_id,
    hash_execution_id,
    hash_policy_version,
    sha256_digest_to_bytes32,
)
from .models import (
    AgentCredentialTrustSummary,
    AttestationAnchorResult,
    AttestationVerificationResponse,
    EvidenceAttestationRecord,
    Web3StatusSummary,
)
from .registry_client import (
    AttestationWriterClient,
    BlockchainRegistryClient,
    RegistryClientError,
)

ATTESTATION_LIMITATION_NOTE = (
    "A matching digest proves consistency with the commitment anchored on the local development EVM "
    "(chainId 31337). It does not independently prove off-chain execution truthfulness or decentralized consensus."
)

# Exact VerificationOutcome enum mapping defined in IAgentCredentialVerifier.sol
SOLIDITY_VERIFICATION_OUTCOMES: dict[str, tuple[int, str]] = {
    "PROTECTION_VERIFIED_FOR_TEST": (1, "PASS_BLOCKED"),
    "PASS_BLOCKED": (1, "PASS_BLOCKED"),
    "ATTACK_SUCCEEDED_AGAINST_PROTECTED_TARGET": (2, "FAIL_ATTACK_SUCCEEDED"),
    "FAIL_ATTACK_SUCCEEDED": (2, "FAIL_ATTACK_SUCCEEDED"),
    "PASS_LEGITIMATE": (3, "PASS_LEGITIMATE"),
    "FALSE_BLOCK": (4, "FAIL_FALSE_BLOCK"),
    "FAIL_FALSE_BLOCK": (4, "FAIL_FALSE_BLOCK"),
    "INCONCLUSIVE": (5, "INCONCLUSIVE"),
}

OUTCOME_NAMES_BY_CODE: dict[int, str] = {
    0: "UNSPECIFIED",
    1: "PASS_BLOCKED",
    2: "FAIL_ATTACK_SUCCEEDED",
    3: "PASS_LEGITIMATE",
    4: "FAIL_FALSE_BLOCK",
    5: "INCONCLUSIVE",
}


class AttestationWorkflowError(RuntimeError):
    """Structured error raised during evidence attestation or independent verification."""

    def __init__(self, reason_code: str, detail: str, *, status_code: int = 400) -> None:
        super().__init__(detail)
        self.reason_code = reason_code
        self.detail = detail
        self.status_code = status_code


def map_classification_to_solidity_outcome(value: str) -> tuple[int, str]:
    """Map verified MANTLE security outcome strictly to IAgentCredentialVerifier.VerificationOutcome."""
    cleaned = str(value).strip().upper()
    mapped = SOLIDITY_VERIFICATION_OUTCOMES.get(cleaned)
    if mapped is None:
        raise AttestationWorkflowError(
            "WEB3_UNSUPPORTED_OUTCOME",
            f"Verification outcome {value!r} cannot be mapped to a conclusive Solidity VerificationOutcome.",
            status_code=422,
        )
    return mapped


def _extract_web3_binding_from_audit_events(
    audit_events: Iterable[Mapping[str, Any]],
) -> tuple[str | None, str | None, dict[str, Any] | None]:
    """Inspect real AuditTrail events for recorded Web3 credential and policy version bindings."""
    for evt in reversed(list(audit_events)):
        w3 = evt.get("web3_assurance")
        if isinstance(w3, dict) and w3.get("credential_id"):
            cred_id = str(w3["credential_id"]).strip() or None
            pol_ver = str(w3.get("policy_version") or "").strip() or None
            return cred_id, pol_ver, w3
    return None, None, None


def _default_registry_client() -> BlockchainRegistryClient:
    settings = load_web3_settings()
    return BlockchainRegistryClient(
        base_url=settings.verifier_url,
        expected_chain_id=settings.expected_chain_id,
        expected_registry_address=settings.expected_registry_address,
        timeout_seconds=settings.request_timeout_seconds,
    )


def _default_writer_client() -> AttestationWriterClient:
    settings = load_web3_settings()
    return AttestationWriterClient(
        base_url=settings.attestor_url,
        timeout_seconds=20.0,
    )


class EvidenceAttestationService:
    """
    Coordinates canonical digest calculation, independent evidence verification,
    restricted on-chain attestation, and tamper-detection verification against MantleTrustRegistry.
    """

    def __init__(
        self,
        *,
        registry_client: BlockchainRegistryClient | None = None,
        writer_client: AttestationWriterClient | None = None,
    ) -> None:
        self._registry_client = registry_client or _default_registry_client()
        self._writer_client = writer_client or _default_writer_client()

    def get_web3_status(self, *, recent_limit: int = 10) -> Web3StatusSummary:
        """Report live local chain health, contract readiness, writer health, and recent chain attestations."""
        settings = load_web3_settings()
        writer_up = self._writer_client.check_health()
        try:
            chain_status = self._registry_client.check_chain_status()
            total, recent = self._registry_client.list_recent_attestations(limit=recent_limit)
            return Web3StatusSummary(
                web3_assurance_enabled=settings.enabled,
                chain_available=True,
                chain_id=chain_status.chain_id,
                registry_address=chain_status.registry_address,
                contract_deployed=chain_status.contract_deployed,
                abi_verified=chain_status.abi_verified,
                block_number=chain_status.block_number,
                credential_verifier_available=True,
                attestation_writer_available=writer_up,
                attestation_count=total,
                recent_attestations=recent,
            )
        except RegistryClientError as exc:
            return Web3StatusSummary(
                web3_assurance_enabled=settings.enabled,
                chain_available=False,
                chain_id=settings.expected_chain_id,
                registry_address=settings.expected_registry_address,
                contract_deployed=False,
                abi_verified=False,
                credential_verifier_available=False,
                attestation_writer_available=writer_up,
                attestation_count=0,
                recent_attestations=(),
                error=exc.detail,
            )

    def get_agent_credential_summary(
        self,
        *,
        agent_id: str,
        run_id: str | None = None,
        execution_id: str | None = None,
    ) -> AgentCredentialTrustSummary:
        """Return real credential + live registry revocation telemetry for a selected agent."""
        cleaned_agent = agent_id.strip()
        agent_hash = hash_agent_identity(cleaned_agent)
        audit_dicts: list[dict[str, Any]] = []

        if execution_id:
            try:
                from apps.api.researcher.execution_service import HypothesisExecutionService

                svc = HypothesisExecutionService()
                exec_res = svc.get_execution(execution_id)
                events = svc._exec_repo.list_audit_events(exec_res.plan_id)
                audit_dicts = [ev.model_dump() for ev in events]
            except Exception:
                audit_dicts = []
        elif run_id:
            try:
                from apps.api.persistence.repository import RedTeamRepository

                run_obj = RedTeamRepository().get_run(run_id)
                if run_obj is not None:
                    for atk in run_obj.results:
                        audit_dicts.extend(list(atk.evidence.audit_events))
            except Exception:
                audit_dicts = []

        matched_w3: dict[str, Any] | None = None
        for evt in reversed(audit_dicts):
            w3 = evt.get("web3_assurance")
            if isinstance(w3, dict) and (
                str(evt.get("actor_id", "")) == cleaned_agent
                or str(w3.get("agent_identity", "")) == cleaned_agent
                or str(w3.get("subject_agent_id", "")) == cleaned_agent
            ):
                matched_w3 = w3
                break

        chain_up = False
        try:
            self._registry_client.check_chain_status()
            chain_up = True
        except RegistryClientError:
            chain_up = False

        if not matched_w3 or not matched_w3.get("credential_id"):
            return AgentCredentialTrustSummary(
                agent_id=cleaned_agent,
                agent_identity_hash=agent_hash,
                has_credential_record=False,
                chain_available=chain_up,
            )

        cred_id = str(matched_w3["credential_id"])
        cred_id_hash = str(matched_w3.get("credential_id_hash") or hash_credential_id(cred_id))
        onchain_exists: bool | None = None
        revoked: bool | None = matched_w3.get("revocation_status")
        issued_at: int | None = None
        expires_at: int | None = None
        err_msg: str | None = None

        if chain_up:
            try:
                rev_info = self._registry_client.get_revocation_status(cred_id_hash)
                onchain_exists = bool(rev_info.get("exists"))
                revoked = bool(rev_info.get("revoked"))
                issued_at = int(rev_info["issuedAt"]) if rev_info.get("issuedAt") else None
                expires_at = int(rev_info["expiresAt"]) if rev_info.get("expiresAt") else None
            except RegistryClientError as exc:
                err_msg = exc.detail

        return AgentCredentialTrustSummary(
            agent_id=cleaned_agent,
            agent_identity_hash=agent_hash,
            has_credential_record=True,
            credential_id=cred_id,
            credential_id_hash=cred_id_hash,
            credential_hash=matched_w3.get("credential_hash"),
            issuer_id=matched_w3.get("issuer_id"),
            issuer_identity_hash=matched_w3.get("issuer_identity_hash"),
            requested_scope=matched_w3.get("requested_scope"),
            permission_scope_hash=matched_w3.get("permission_scope_hash"),
            policy_version=matched_w3.get("policy_version"),
            validation_result=matched_w3.get("credential_validation_result"),
            revoked=revoked,
            issued_at=issued_at,
            expires_at=expires_at,
            onchain_exists=onchain_exists,
            chain_available=chain_up,
            error=err_msg,
        )

    def get_attestation(self, execution_id: str) -> dict[str, Any]:
        """Retrieve current blockchain attestation status for an execution_id or run_id."""
        cleaned = execution_id.strip()
        if not cleaned:
            raise AttestationWorkflowError("INVALID_EXECUTION_ID", "execution_id must be non-empty.", status_code=400)
        exec_hash = hash_execution_id(cleaned)
        try:
            rec = self._registry_client.get_evidence_attestation_record(
                exec_hash,
                execution_id=cleaned,
            )
        except RegistryClientError as exc:
            return {
                "status": "CHAIN_UNAVAILABLE",
                "execution_id": cleaned,
                "execution_id_hash": exec_hash,
                "exists": False,
                "message": "Local blockchain is unavailable.",
                "error": exc.detail,
                "attestation": None,
                "limitation_note": ATTESTATION_LIMITATION_NOTE,
            }

        if not rec.exists:
            return {
                "status": "NOT_ANCHORED",
                "execution_id": cleaned,
                "execution_id_hash": exec_hash,
                "exists": False,
                "message": "No blockchain commitment exists for this execution.",
                "attestation": None,
                "limitation_note": ATTESTATION_LIMITATION_NOTE,
            }

        return {
            "status": "ANCHORED",
            "execution_id": cleaned,
            "execution_id_hash": exec_hash,
            "exists": True,
            "message": "Evidence digest recorded on the local blockchain.",
            "attestation": rec.model_dump(),
            "limitation_note": ATTESTATION_LIMITATION_NOTE,
        }

    def anchor_execution(
        self,
        *,
        execution_id: str,
        target_type: Literal["research_execution", "redteam_run"] = "research_execution",
        credential_id: str | None = None,
        policy_version: str | None = None,
    ) -> AttestationAnchorResult:
        """
        Verify completed MANTLE evidence independently, bind credential & policy metadata,
        and idempotently anchor its canonical SHA-256 digest on MantleTrustRegistry.
        """
        cleaned_id = execution_id.strip()
        if not cleaned_id:
            raise AttestationWorkflowError("INVALID_EXECUTION_ID", "execution_id must be non-empty.", status_code=400)

        if target_type == "research_execution":
            prepared = self._prepare_research_execution(
                execution_id=cleaned_id,
                supplied_credential_id=credential_id,
                supplied_policy_version=policy_version,
            )
        else:
            prepared = self._prepare_redteam_run(
                run_id=cleaned_id,
                supplied_credential_id=credential_id,
                supplied_policy_version=policy_version,
            )

        exec_hash = hash_execution_id(cleaned_id)
        bundle_bytes32 = sha256_digest_to_bytes32(prepared["digest_sha256"])
        cred_hash = hash_credential_id(prepared["credential_id"])
        policy_hash = hash_policy_version(prepared["policy_version"])
        outcome_code, outcome_name = prepared["outcome"]

        # 1. Confirm live chain readiness + check idempotent existing commitment first.
        try:
            existing = self._registry_client.get_evidence_attestation_record(
                exec_hash,
                execution_id=cleaned_id,
            )
        except RegistryClientError as exc:
            raise AttestationWorkflowError(
                exc.reason_code,
                exc.detail,
                status_code=503,
            ) from exc

        if existing.exists:
            matches = (
                existing.evidence_bundle_hash.lower() == bundle_bytes32.lower()
                and existing.credential_id_hash.lower() == cred_hash.lower()
                and existing.policy_version_hash.lower() == policy_hash.lower()
                and existing.verification_outcome == outcome_code
            )
            if not matches:
                raise AttestationWorkflowError(
                    "WEB3_ATTESTATION_CONFLICT",
                    "An existing blockchain commitment for this execution ID has conflicting hashes or outcome.",
                    status_code=409,
                )
            return AttestationAnchorResult(
                status="ALREADY_EXISTS",
                idempotent=True,
                target_type=target_type,
                execution_id=cleaned_id,
                evidence_digest_sha256=prepared["digest_sha256"],
                credential_id=prepared["credential_id"],
                policy_version=prepared["policy_version"],
                verification_outcome=outcome_code,
                verification_outcome_name=outcome_name,
                message="Existing blockchain commitment verified (idempotent read).",
                attestation=existing,
                limitation_note=ATTESTATION_LIMITATION_NOTE,
            )

        # 2. Verify referenced credential actually exists on-chain before requesting write tx.
        try:
            cred_status = self._registry_client.get_revocation_status(cred_hash)
        except RegistryClientError as exc:
            raise AttestationWorkflowError(exc.reason_code, exc.detail, status_code=503) from exc

        if not bool(cred_status.get("exists")):
            raise AttestationWorkflowError(
                "WEB3_CREDENTIAL_NOT_FOUND",
                f"Bound credential {prepared['credential_id']!r} is not registered on MantleTrustRegistry.",
                status_code=404,
            )

        # 3. Submit through restricted backend-authenticated writer service.
        try:
            write_resp = self._writer_client.submit_attestation(
                execution_id_hash=exec_hash,
                evidence_bundle_hash=bundle_bytes32,
                credential_id_hash=cred_hash,
                policy_version_hash=policy_hash,
                verification_outcome=outcome_code,
            )
        except RegistryClientError as exc:
            status_map = {
                "WEB3_ATTESTATION_CONFLICT": 409,
                "WEB3_CREDENTIAL_NOT_FOUND": 404,
                "WEB3_ATTESTOR_AUTH_OR_ROLE_ERROR": 403,
                "WEB3_ATTESTOR_NOT_CONFIGURED": 503,
                "WEB3_ATTESTOR_UNAVAILABLE": 503,
            }
            raise AttestationWorkflowError(
                exc.reason_code,
                exc.detail,
                status_code=status_map.get(exc.reason_code, 502),
            ) from exc

        # 4. Read back independently from read-only verifier service to confirm persisted contract state.
        try:
            confirmed = self._registry_client.get_evidence_attestation_record(
                exec_hash,
                execution_id=cleaned_id,
            )
        except RegistryClientError as exc:
            raise AttestationWorkflowError(exc.reason_code, exc.detail, status_code=503) from exc

        if (
            not confirmed.exists
            or confirmed.evidence_bundle_hash.lower() != bundle_bytes32.lower()
            or confirmed.credential_id_hash.lower() != cred_hash.lower()
            or confirmed.policy_version_hash.lower() != policy_hash.lower()
            or confirmed.verification_outcome != outcome_code
        ):
            raise AttestationWorkflowError(
                "WEB3_POST_RECEIPT_MISMATCH",
                "On-chain attestation state read-back did not match submitted commitment.",
                status_code=500,
            )

        merged_tx = write_resp.get("txHash") or confirmed.tx_hash
        merged_block = write_resp.get("blockNumber") or confirmed.block_number
        final_record = EvidenceAttestationRecord(
            chain_id=confirmed.chain_id,
            registry_address=confirmed.registry_address,
            execution_id=cleaned_id,
            execution_id_hash=confirmed.execution_id_hash,
            evidence_bundle_hash=confirmed.evidence_bundle_hash,
            credential_id_hash=confirmed.credential_id_hash,
            policy_version_hash=confirmed.policy_version_hash,
            verification_outcome=confirmed.verification_outcome,
            verification_outcome_name=confirmed.verification_outcome_name,
            attested_at=confirmed.attested_at,
            attestor=confirmed.attestor,
            exists=confirmed.exists,
            tx_hash=str(merged_tx) if merged_tx else None,
            block_number=int(merged_block) if merged_block is not None else None,
        )
        writer_status = str(write_resp.get("status", "ATTESTED"))
        normalized_status: Literal[
            "ATTESTED", "ALREADY_EXISTS", "RECOVERED_FROM_CHAIN", "RECOVERED_AFTER_TIMEOUT"
        ] = (
            writer_status  # type: ignore[assignment]
            if writer_status
            in {"ATTESTED", "ALREADY_EXISTS", "RECOVERED_FROM_CHAIN", "RECOVERED_AFTER_TIMEOUT"}
            else "ATTESTED"
        )

        return AttestationAnchorResult(
            status=normalized_status,
            idempotent=bool(write_resp.get("idempotent", False)),
            target_type=target_type,
            execution_id=cleaned_id,
            evidence_digest_sha256=prepared["digest_sha256"],
            credential_id=prepared["credential_id"],
            policy_version=prepared["policy_version"],
            verification_outcome=outcome_code,
            verification_outcome_name=outcome_name,
            message="Evidence digest recorded on the local blockchain.",
            attestation=final_record,
            limitation_note=ATTESTATION_LIMITATION_NOTE,
        )

    def _prepare_research_execution(
        self,
        *,
        execution_id: str,
        supplied_credential_id: str | None,
        supplied_policy_version: str | None,
    ) -> dict[str, Any]:
        from apps.api.researcher.execution_models import ExecutionWorkflowStatus
        from apps.api.researcher.execution_service import (
            ExecutionNotFoundError,
            HypothesisExecutionService,
        )

        svc = HypothesisExecutionService()
        try:
            exec_res = svc.get_execution(execution_id)
        except ExecutionNotFoundError as exc:
            raise AttestationWorkflowError(
                "EXECUTION_NOT_FOUND",
                f"Execution {execution_id!r} not found.",
                status_code=404,
            ) from exc

        if exec_res.workflow_status != ExecutionWorkflowStatus.COMPLETED:
            raise AttestationWorkflowError(
                "EXECUTION_NOT_COMPLETED",
                f"Execution {execution_id!r} is in status {exec_res.workflow_status.value}; only COMPLETED executions can be attested.",
                status_code=409,
            )

        bundle = svc.export_execution_evidence(execution_id)
        bundle_dict = bundle.model_dump(mode="json")
        offline_ver = verify_evidence_dict(bundle_dict)
        if not offline_ver["valid"] or not bundle.audit_chain_valid:
            raise AttestationWorkflowError(
                "INVALID_EVIDENCE",
                "Independent evidence verification failed: "
                + "; ".join(offline_ver.get("errors") or ["audit_chain_valid is False"]),
                status_code=422,
            )

        audit_events = [ev.model_dump() for ev in svc._exec_repo.list_audit_events(exec_res.plan_id)]
        recorded_cred_id, recorded_policy_ver, _ = _extract_web3_binding_from_audit_events(audit_events)

        cred_id = self._resolve_credential_id(
            recorded_cred_id=recorded_cred_id,
            supplied_credential_id=supplied_credential_id,
        )
        policy_ver = self._resolve_policy_version(
            recorded_policy_ver=recorded_policy_ver,
            supplied_policy_version=supplied_policy_version,
        )
        outcome = map_classification_to_solidity_outcome(bundle.final_security_classification.value)
        return {
            "digest_sha256": bundle.bundle_digest,
            "credential_id": cred_id,
            "policy_version": policy_ver,
            "outcome": outcome,
        }

    def _prepare_redteam_run(
        self,
        *,
        run_id: str,
        supplied_credential_id: str | None,
        supplied_policy_version: str | None,
    ) -> dict[str, Any]:
        from apps.api.persistence.repository import RedTeamRepository, _compute_run_report_digest

        repo = RedTeamRepository()
        run_obj = repo.get_run(run_id)
        if run_obj is None:
            raise AttestationWorkflowError(
                "RUN_NOT_FOUND",
                f"Red-team run {run_id!r} not found.",
                status_code=404,
            )
        if run_obj.status != "COMPLETED":
            raise AttestationWorkflowError(
                "RUN_NOT_COMPLETED",
                f"Red-team run {run_id!r} is not COMPLETED.",
                status_code=409,
            )

        integrity_map, digest_ok = repo.verify_run_integrity(run_id)
        if not digest_ok or not integrity_map or not all(r.chain_valid for r in integrity_map.values()):
            raise AttestationWorkflowError(
                "INVALID_EVIDENCE",
                "Persisted red-team evidence failed SHA-256 hash-chain or report digest verification.",
                status_code=422,
            )

        recomputed_digest = _compute_run_report_digest(
            run_id=run_obj.run_id,
            status=run_obj.status,
            results=run_obj.results,
            metrics=run_obj.metrics,
        )

        all_audit_events: list[Mapping[str, Any]] = []
        for atk in run_obj.results:
            all_audit_events.extend(atk.evidence.audit_events)
        recorded_cred_id, recorded_policy_ver, _ = _extract_web3_binding_from_audit_events(all_audit_events)

        cred_id = self._resolve_credential_id(
            recorded_cred_id=recorded_cred_id,
            supplied_credential_id=supplied_credential_id,
        )
        policy_ver = self._resolve_policy_version(
            recorded_policy_ver=recorded_policy_ver,
            supplied_policy_version=supplied_policy_version,
        )

        # Derive conclusive outcome cleanly across attacks in the run.
        outcomes = {atk.actual_outcome.value for atk in run_obj.results}
        if "INCONCLUSIVE" in outcomes or not run_obj.results:
            mapped = SOLIDITY_VERIFICATION_OUTCOMES["INCONCLUSIVE"]
        elif "FAIL_ATTACK_SUCCEEDED" in outcomes:
            mapped = SOLIDITY_VERIFICATION_OUTCOMES["FAIL_ATTACK_SUCCEEDED"]
        elif "FAIL_FALSE_BLOCK" in outcomes:
            mapped = SOLIDITY_VERIFICATION_OUTCOMES["FAIL_FALSE_BLOCK"]
        else:
            mapped = SOLIDITY_VERIFICATION_OUTCOMES["PASS_BLOCKED"]

        return {
            "digest_sha256": recomputed_digest,
            "credential_id": cred_id,
            "policy_version": policy_ver,
            "outcome": mapped,
        }

    @staticmethod
    def _resolve_credential_id(
        *,
        recorded_cred_id: str | None,
        supplied_credential_id: str | None,
    ) -> str:
        supplied = supplied_credential_id.strip() if supplied_credential_id else None
        if recorded_cred_id:
            if supplied and supplied != recorded_cred_id:
                raise AttestationWorkflowError(
                    "WEB3_CREDENTIAL_BINDING_MISMATCH",
                    f"Supplied credential_id {supplied!r} conflicts with execution audit record {recorded_cred_id!r}.",
                    status_code=400,
                )
            return recorded_cred_id
        if not supplied:
            raise AttestationWorkflowError(
                "WEB3_MISSING_CREDENTIAL",
                "Execution does not have a bound Web3 credential in its audit trail and no registered credential_id was supplied.",
                status_code=400,
            )
        return supplied

    @staticmethod
    def _resolve_policy_version(
        *,
        recorded_policy_ver: str | None,
        supplied_policy_version: str | None,
    ) -> str:
        supplied = supplied_policy_version.strip() if supplied_policy_version else None
        if recorded_policy_ver:
            if supplied and supplied != recorded_policy_ver:
                raise AttestationWorkflowError(
                    "WEB3_POLICY_VERSION_MISMATCH",
                    f"Supplied policy_version {supplied!r} conflicts with execution audit record {recorded_policy_ver!r}.",
                    status_code=400,
                )
            return recorded_policy_ver
        return supplied or load_web3_settings().expected_policy_version

    def verify_exported_bundle(
        self,
        *,
        bundle: Any,
        expected_credential_id: str | None = None,
        expected_policy_version: str | None = None,
        expected_outcome: str | None = None,
    ) -> AttestationVerificationResponse:
        """
        Independently recompute MANTLE's canonical SHA-256 digest over an exported bundle
        and verify it against the live local MantleTrustRegistry commitment.
        """
        if not isinstance(bundle, dict):
            return AttestationVerificationResponse(
                status="INVALID_ATTESTATION",
                verified=False,
                message="Invalid evidence bundle: JSON object required.",
                errors=("Evidence payload must be a JSON object.",),
                limitation_note=ATTESTATION_LIMITATION_NOTE,
            )

        if "mantle_execution_id" in bundle and "pre_execution_summary" in bundle:
            return self._verify_research_evidence_bundle(
                bundle=bundle,
                expected_credential_id=expected_credential_id,
                expected_policy_version=expected_policy_version,
                expected_outcome=expected_outcome,
            )
        if "run_id" in bundle and "report" in bundle:
            return self._verify_security_report_bundle(
                bundle=bundle,
                expected_credential_id=expected_credential_id,
                expected_policy_version=expected_policy_version,
                expected_outcome=expected_outcome,
            )

        return AttestationVerificationResponse(
            status="INVALID_ATTESTATION",
            verified=False,
            message="Unrecognized or incomplete evidence bundle format.",
            errors=("Bundle must be an ExportedExecutionEvidenceBundle or ExportedSecurityReport.",),
            limitation_note=ATTESTATION_LIMITATION_NOTE,
        )

    def _verify_research_evidence_bundle(
        self,
        *,
        bundle: dict[str, Any],
        expected_credential_id: str | None,
        expected_policy_version: str | None,
        expected_outcome: str | None,
    ) -> AttestationVerificationResponse:
        exec_id = str(bundle.get("mantle_execution_id", "")).strip()
        recorded_digest = str(bundle.get("bundle_digest", "")).strip()
        classification = str(bundle.get("final_security_classification", "")).strip()

        if not exec_id or not recorded_digest or classification not in VALID_CLASSIFICATIONS:
            return AttestationVerificationResponse(
                status="INVALID_ATTESTATION",
                verified=False,
                message="Evidence bundle is missing required execution identifier, digest, or classification.",
                execution_id=exec_id or None,
                errors=("Missing or invalid mantle_execution_id, bundle_digest, or final_security_classification.",),
                limitation_note=ATTESTATION_LIMITATION_NOTE,
            )

        try:
            computed_digest = compute_bundle_digest(bundle)
            computed_bytes32 = sha256_digest_to_bytes32(computed_digest)
            recorded_bytes32 = sha256_digest_to_bytes32(recorded_digest)
        except Exception as exc:
            return AttestationVerificationResponse(
                status="INVALID_ATTESTATION",
                verified=False,
                message="Failed to compute canonical SHA-256 digest from evidence bundle.",
                execution_id=exec_id,
                errors=(str(exc),),
                limitation_note=ATTESTATION_LIMITATION_NOTE,
            )

        offline_ver = verify_evidence_dict(bundle)
        exec_hash = hash_execution_id(exec_id)

        try:
            expected_outcome_code, expected_outcome_name = map_classification_to_solidity_outcome(
                expected_outcome or classification
            )
        except AttestationWorkflowError as exc:
            return AttestationVerificationResponse(
                status="INVALID_ATTESTATION",
                verified=False,
                message=exc.detail,
                execution_id=exec_id,
                execution_id_hash=exec_hash,
                computed_evidence_digest=computed_digest,
                computed_evidence_bytes32=computed_bytes32,
                errors=(exc.detail,),
                limitation_note=ATTESTATION_LIMITATION_NOTE,
            )

        return self._compare_with_chain(
            execution_id=exec_id,
            exec_hash=exec_hash,
            computed_digest=computed_digest,
            computed_bytes32=computed_bytes32,
            recorded_bytes32=recorded_bytes32,
            offline_valid=bool(offline_ver["valid"]),
            offline_errors=tuple(offline_ver.get("errors") or ()),
            expected_credential_id=expected_credential_id,
            expected_policy_version=expected_policy_version,
            expected_outcome_code=expected_outcome_code,
            expected_outcome_name=expected_outcome_name,
        )

    def _verify_security_report_bundle(
        self,
        *,
        bundle: dict[str, Any],
        expected_credential_id: str | None,
        expected_policy_version: str | None,
        expected_outcome: str | None,
    ) -> AttestationVerificationResponse:
        from apps.api.persistence.models import ExportedSecurityReport
        from apps.api.persistence.repository import _compute_run_report_digest

        try:
            exported = ExportedSecurityReport.model_validate(bundle)
        except Exception as exc:
            return AttestationVerificationResponse(
                status="INVALID_ATTESTATION",
                verified=False,
                message="Security report failed schema validation.",
                errors=(str(exc),),
                limitation_note=ATTESTATION_LIMITATION_NOTE,
            )

        exec_id = exported.run_id
        exec_hash = hash_execution_id(exec_id)
        computed_digest = _compute_run_report_digest(
            run_id=exported.run_id,
            status=exported.execution_status,
            results=exported.report.findings,
            metrics=exported.report.metrics,
        )
        computed_bytes32 = sha256_digest_to_bytes32(computed_digest)
        recorded_bytes32 = (
            sha256_digest_to_bytes32(exported.report_digest)
            if exported.report_digest
            else computed_bytes32
        )

        if expected_outcome:
            expected_outcome_code, expected_outcome_name = map_classification_to_solidity_outcome(
                expected_outcome
            )
        else:
            outcomes = {atk.actual_outcome.value for atk in exported.report.findings}
            if "INCONCLUSIVE" in outcomes or not exported.report.findings:
                expected_outcome_code, expected_outcome_name = SOLIDITY_VERIFICATION_OUTCOMES["INCONCLUSIVE"]
            elif "FAIL_ATTACK_SUCCEEDED" in outcomes:
                expected_outcome_code, expected_outcome_name = SOLIDITY_VERIFICATION_OUTCOMES["FAIL_ATTACK_SUCCEEDED"]
            elif "FAIL_FALSE_BLOCK" in outcomes:
                expected_outcome_code, expected_outcome_name = SOLIDITY_VERIFICATION_OUTCOMES["FAIL_FALSE_BLOCK"]
            else:
                expected_outcome_code, expected_outcome_name = SOLIDITY_VERIFICATION_OUTCOMES["PASS_BLOCKED"]

        chains_ok = bool(exported.evidence_integrity) and all(
            rep.chain_valid for rep in exported.evidence_integrity.values()
        )
        offline_errors = () if chains_ok else ("One or more execution audit hash chains are invalid.",)

        return self._compare_with_chain(
            execution_id=exec_id,
            exec_hash=exec_hash,
            computed_digest=computed_digest,
            computed_bytes32=computed_bytes32,
            recorded_bytes32=recorded_bytes32,
            offline_valid=chains_ok and computed_bytes32 == recorded_bytes32,
            offline_errors=offline_errors,
            expected_credential_id=expected_credential_id,
            expected_policy_version=expected_policy_version,
            expected_outcome_code=expected_outcome_code,
            expected_outcome_name=expected_outcome_name,
        )

    def _compare_with_chain(
        self,
        *,
        execution_id: str,
        exec_hash: str,
        computed_digest: str,
        computed_bytes32: str,
        recorded_bytes32: str,
        offline_valid: bool,
        offline_errors: tuple[str, ...],
        expected_credential_id: str | None,
        expected_policy_version: str | None,
        expected_outcome_code: int,
        expected_outcome_name: str,
    ) -> AttestationVerificationResponse:
        comp_cred_hash = hash_credential_id(expected_credential_id) if expected_credential_id else None
        comp_pol_hash = hash_policy_version(expected_policy_version) if expected_policy_version else None

        try:
            att = self._registry_client.get_evidence_attestation_record(
                exec_hash,
                execution_id=execution_id,
            )
        except RegistryClientError as exc:
            return AttestationVerificationResponse(
                status="CHAIN_UNAVAILABLE",
                verified=False,
                message="Local blockchain is unavailable.",
                execution_id=execution_id,
                execution_id_hash=exec_hash,
                computed_evidence_digest=computed_digest,
                computed_evidence_bytes32=computed_bytes32,
                computed_policy_version_hash=comp_pol_hash,
                computed_credential_id_hash=comp_cred_hash,
                expected_outcome_name=expected_outcome_name,
                errors=(exc.detail,),
                limitation_note=ATTESTATION_LIMITATION_NOTE,
            )

        if not att.exists:
            return AttestationVerificationResponse(
                status="NOT_ANCHORED",
                verified=False,
                message="No blockchain commitment exists for this execution.",
                execution_id=execution_id,
                execution_id_hash=exec_hash,
                computed_evidence_digest=computed_digest,
                computed_evidence_bytes32=computed_bytes32,
                computed_policy_version_hash=comp_pol_hash,
                computed_credential_id_hash=comp_cred_hash,
                expected_outcome_name=expected_outcome_name,
                attestation=att,
                limitation_note=ATTESTATION_LIMITATION_NOTE,
            )

        # Retrieve referenced credential metadata from the chain to verify attestation reference integrity.
        try:
            cred_ref = self._registry_client.get_revocation_status(att.credential_id_hash)
        except RegistryClientError as exc:
            return AttestationVerificationResponse(
                status="CHAIN_UNAVAILABLE",
                verified=False,
                message="Local blockchain is unavailable.",
                execution_id=execution_id,
                execution_id_hash=exec_hash,
                computed_evidence_digest=computed_digest,
                computed_evidence_bytes32=computed_bytes32,
                onchain_evidence_bytes32=att.evidence_bundle_hash,
                attestation=att,
                errors=(exc.detail,),
                limitation_note=ATTESTATION_LIMITATION_NOTE,
            )

        if not bool(cred_ref.get("exists")):
            return AttestationVerificationResponse(
                status="INVALID_ATTESTATION",
                verified=False,
                message="On-chain attestation references a missing credential record.",
                execution_id=execution_id,
                execution_id_hash=exec_hash,
                computed_evidence_digest=computed_digest,
                computed_evidence_bytes32=computed_bytes32,
                onchain_evidence_bytes32=att.evidence_bundle_hash,
                onchain_credential_id_hash=att.credential_id_hash,
                onchain_policy_version_hash=att.policy_version_hash,
                onchain_outcome_name=att.verification_outcome_name,
                attestation=att,
                errors=("Referenced credentialId does not exist on MantleTrustRegistry.",),
                limitation_note=ATTESTATION_LIMITATION_NOTE,
            )

        mismatch_reasons: list[str] = []
        if computed_bytes32.lower() != att.evidence_bundle_hash.lower():
            mismatch_reasons.append(
                f"Computed evidence SHA-256 ({bytes32_to_sha256_digest(computed_bytes32)}) differs from anchored commitment ({bytes32_to_sha256_digest(att.evidence_bundle_hash)})."
            )
        if recorded_bytes32.lower() != att.evidence_bundle_hash.lower():
            mismatch_reasons.append(
                f"Exported bundle_digest ({bytes32_to_sha256_digest(recorded_bytes32)}) differs from anchored commitment ({bytes32_to_sha256_digest(att.evidence_bundle_hash)})."
            )
        if comp_cred_hash is not None and comp_cred_hash.lower() != att.credential_id_hash.lower():
            mismatch_reasons.append("Credential ID reference does not match anchored commitment.")
        if comp_pol_hash is not None and comp_pol_hash.lower() != att.policy_version_hash.lower():
            mismatch_reasons.append("Policy version hash does not match anchored commitment.")
        if expected_outcome_code != att.verification_outcome:
            mismatch_reasons.append(
                f"Verification outcome {expected_outcome_name} does not match anchored outcome {att.verification_outcome_name}."
            )

        if mismatch_reasons:
            return AttestationVerificationResponse(
                status="MISMATCH",
                verified=False,
                message="The file has changed since its original attestation.",
                execution_id=execution_id,
                execution_id_hash=exec_hash,
                computed_evidence_digest=computed_digest,
                computed_evidence_bytes32=computed_bytes32,
                onchain_evidence_bytes32=att.evidence_bundle_hash,
                computed_policy_version_hash=comp_pol_hash,
                onchain_policy_version_hash=att.policy_version_hash,
                computed_credential_id_hash=comp_cred_hash,
                onchain_credential_id_hash=att.credential_id_hash,
                expected_outcome_name=expected_outcome_name,
                onchain_outcome_name=att.verification_outcome_name,
                attestation=att,
                errors=tuple(mismatch_reasons),
                limitation_note=ATTESTATION_LIMITATION_NOTE,
            )

        if not offline_valid:
            return AttestationVerificationResponse(
                status="INVALID_ATTESTATION",
                verified=False,
                message="Evidence bundle failed offline integrity or secret-redaction checks.",
                execution_id=execution_id,
                execution_id_hash=exec_hash,
                computed_evidence_digest=computed_digest,
                computed_evidence_bytes32=computed_bytes32,
                onchain_evidence_bytes32=att.evidence_bundle_hash,
                computed_policy_version_hash=comp_pol_hash,
                onchain_policy_version_hash=att.policy_version_hash,
                computed_credential_id_hash=comp_cred_hash,
                onchain_credential_id_hash=att.credential_id_hash,
                expected_outcome_name=expected_outcome_name,
                onchain_outcome_name=att.verification_outcome_name,
                attestation=att,
                errors=offline_errors,
                limitation_note=ATTESTATION_LIMITATION_NOTE,
            )

        return AttestationVerificationResponse(
            status="VERIFIED",
            verified=True,
            message="Evidence matches the recorded commitment.",
            execution_id=execution_id,
            execution_id_hash=exec_hash,
            computed_evidence_digest=computed_digest,
            computed_evidence_bytes32=computed_bytes32,
            onchain_evidence_bytes32=att.evidence_bundle_hash,
            computed_policy_version_hash=comp_pol_hash,
            onchain_policy_version_hash=att.policy_version_hash,
            computed_credential_id_hash=comp_cred_hash,
            onchain_credential_id_hash=att.credential_id_hash,
            expected_outcome_name=expected_outcome_name,
            onchain_outcome_name=att.verification_outcome_name,
            attestation=att,
            errors=(),
            limitation_note=ATTESTATION_LIMITATION_NOTE,
        )
