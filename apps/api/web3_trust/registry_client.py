from __future__ import annotations

from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict

from .config import load_attestor_auth_token, load_web3_settings
from .hashing import normalize_bytes32_hex
from .models import EvidenceAttestationRecord, OnChainValidationResult


class RegistryClientError(RuntimeError):
    """Fail-closed error raised whenever the blockchain verifier service cannot be trusted."""

    def __init__(self, reason_code: str, detail: str) -> None:
        super().__init__(detail)
        self.reason_code = reason_code
        self.detail = detail


class ChainStatus(BaseModel):
    """Verified health & deployment snapshot from the read-only local EVM verifier service."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    chain_id: int
    registry_address: str
    contract_deployed: bool
    abi_verified: bool
    block_number: int


class BlockchainRegistryClient:
    """Strict read-only HTTP client communicating with the local Chain Verifier Service."""

    def __init__(
        self,
        *,
        base_url: str = "http://127.0.0.1:8555",
        expected_chain_id: int = 31337,
        expected_registry_address: str | None = None,
        timeout_seconds: float = 3.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.expected_chain_id = int(expected_chain_id)
        self.expected_registry_address = (
            expected_registry_address.strip().lower() if expected_registry_address else None
        )
        self.timeout_seconds = float(timeout_seconds)
        self._transport = transport

    def _client(self) -> httpx.Client:
        return httpx.Client(
            base_url=self.base_url,
            timeout=self.timeout_seconds,
            trust_env=False,
            transport=self._transport,
        )

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        try:
            with self._client() as client:
                resp = client.request(method, path, json=json_body)
        except httpx.HTTPError as exc:
            raise RegistryClientError(
                "WEB3_REGISTRY_UNAVAILABLE",
                f"Blockchain verifier service unreachable at {self.base_url}: {type(exc).__name__}.",
            ) from exc

        if resp.status_code != 200:
            detail = f"Blockchain verifier returned HTTP {resp.status_code}."
            code = "WEB3_REGISTRY_UNAVAILABLE" if resp.status_code >= 500 else "WEB3_REGISTRY_ERROR"
            raise RegistryClientError(code, detail)

        try:
            payload = resp.json()
        except ValueError as exc:
            raise RegistryClientError(
                "WEB3_REGISTRY_INVALID_RESPONSE",
                "Blockchain verifier returned malformed JSON.",
            ) from exc

        if not isinstance(payload, dict):
            raise RegistryClientError(
                "WEB3_REGISTRY_INVALID_RESPONSE",
                "Blockchain verifier response must be a JSON object.",
            )
        return payload

    def check_chain_status(self) -> ChainStatus:
        """Verify live local EVM chain ID, deployed bytecode, and ABI verification."""
        data = self._request_json("GET", "/chain/status")
        try:
            status = ChainStatus(
                chain_id=int(data["chainId"]),
                registry_address=str(data["registryAddress"]).strip(),
                contract_deployed=bool(data["contractDeployed"]),
                abi_verified=bool(data["abiVerified"]),
                block_number=int(data["blockNumber"]),
            )
        except Exception as exc:
            raise RegistryClientError(
                "WEB3_REGISTRY_INVALID_RESPONSE",
                f"Malformed /chain/status payload: {exc}",
            ) from exc

        if status.chain_id != self.expected_chain_id:
            raise RegistryClientError(
                "WEB3_CHAIN_MISMATCH",
                f"Expected EVM chainId {self.expected_chain_id}, got {status.chain_id}.",
            )
        if not status.contract_deployed or not status.abi_verified:
            raise RegistryClientError(
                "WEB3_CONTRACT_NOT_READY",
                "MantleTrustRegistry bytecode or ABI verification failed on local chain.",
            )
        if (
            self.expected_registry_address is not None
            and status.registry_address.lower() != self.expected_registry_address
        ):
            raise RegistryClientError(
                "WEB3_REGISTRY_ADDRESS_MISMATCH",
                f"Expected registry {self.expected_registry_address}, got {status.registry_address}.",
            )
        return status

    def validate_credential(
        self,
        *,
        credential_id_hash: str,
        agent_identity_hash: str,
        permission_scope_hash: str,
    ) -> OnChainValidationResult:
        """Query the read-only verifier service to validate credential state on-chain."""
        status = self.check_chain_status()

        cred_id_hex = normalize_bytes32_hex(credential_id_hash)
        agent_hex = normalize_bytes32_hex(agent_identity_hash)
        scope_hex = normalize_bytes32_hex(permission_scope_hash)

        data = self._request_json(
            "POST",
            "/credentials/validate",
            json_body={
                "credentialId": cred_id_hex,
                "expectedAgentIdentityHash": agent_hex,
                "expectedPermissionScopeHash": scope_hex,
            },
        )
        try:
            result = OnChainValidationResult(
                chain_id=int(data["chainId"]),
                registry_address=str(data["registryAddress"]),
                valid=bool(data["valid"]),
                status_code=int(data["statusCode"]),
                status_name=str(data["statusName"]),
                reason_code_hex=str(data["reasonCodeHex"]),
                reason_text=str(data["reasonText"]),
                revoked=bool(data["revoked"]),
                exists=bool(data["exists"]),
                credential_hash=data.get("credentialHash"),
                agent_identity_hash=data.get("agentIdentityHash"),
                issuer_identity_hash=data.get("issuerIdentityHash"),
                permission_scope_hash=data.get("permissionScopeHash"),
                policy_version_hash=data.get("policyVersionHash"),
                issued_at=int(data.get("issuedAt", 0)),
                expires_at=int(data.get("expiresAt", 0)),
            )
        except Exception as exc:
            raise RegistryClientError(
                "WEB3_REGISTRY_INVALID_RESPONSE",
                f"Malformed /credentials/validate response: {exc}",
            ) from exc

        if result.chain_id != status.chain_id:
            raise RegistryClientError(
                "WEB3_CHAIN_MISMATCH",
                f"Validation chainId {result.chain_id} disagrees with verified chainId {status.chain_id}.",
            )
        if result.registry_address.lower() != status.registry_address.lower():
            raise RegistryClientError(
                "WEB3_REGISTRY_ADDRESS_MISMATCH",
                "Validation registry address disagrees with verified registry contract.",
            )
        return result

    def get_revocation_status(self, credential_id_hash: str) -> dict[str, Any]:
        """Read revocation status from the verifier service."""
        self.check_chain_status()
        cred_id_hex = normalize_bytes32_hex(credential_id_hash)
        return self._request_json("GET", f"/credentials/{cred_id_hex}/revocation")

    def get_evidence_attestation(self, execution_id_hash: str) -> dict[str, Any]:
        """Read raw evidence attestation JSON record from the verifier service."""
        self.check_chain_status()
        exec_hex = normalize_bytes32_hex(execution_id_hash)
        return self._request_json("GET", f"/attestations/{exec_hex}")

    def get_evidence_attestation_record(
        self,
        execution_id_hash: str,
        *,
        execution_id: str | None = None,
    ) -> EvidenceAttestationRecord:
        """Read and validate structured EvidenceAttestationRecord from the read-only verifier service."""
        status = self.check_chain_status()
        exec_hex = normalize_bytes32_hex(execution_id_hash)
        data = self._request_json("GET", f"/attestations/{exec_hex}")
        try:
            record = EvidenceAttestationRecord(
                chain_id=int(data["chainId"]),
                registry_address=str(data["registryAddress"]),
                execution_id=execution_id,
                execution_id_hash=str(data["executionIdHash"]),
                evidence_bundle_hash=str(data["evidenceBundleHash"]),
                credential_id_hash=str(data["credentialId"]),
                policy_version_hash=str(data["policyVersionHash"]),
                verification_outcome=int(data["verificationOutcome"]),
                verification_outcome_name=str(data["verificationOutcomeName"]),
                attested_at=int(data["attestedAt"]),
                attestor=str(data["attestor"]),
                exists=bool(data["exists"]),
                tx_hash=data.get("txHash"),
                block_number=data.get("blockNumber"),
            )
        except Exception as exc:
            raise RegistryClientError(
                "WEB3_REGISTRY_INVALID_RESPONSE",
                f"Malformed /attestations response: {exc}",
            ) from exc
        if record.chain_id != status.chain_id:
            raise RegistryClientError(
                "WEB3_CHAIN_MISMATCH",
                f"Attestation chainId {record.chain_id} disagrees with verified chainId {status.chain_id}.",
            )
        if record.registry_address.lower() != status.registry_address.lower():
            raise RegistryClientError(
                "WEB3_REGISTRY_ADDRESS_MISMATCH",
                "Attestation registry address disagrees with verified registry contract.",
            )
        return record

    def list_recent_attestations(self, *, limit: int = 20) -> tuple[int, tuple[EvidenceAttestationRecord, ...]]:
        """Read recent EvidenceAttested chain events from the read-only verifier service."""
        status = self.check_chain_status()
        bounded = max(1, min(50, int(limit)))
        data = self._request_json("GET", f"/attestations?limit={bounded}")
        raw_items = data.get("items")
        if not isinstance(raw_items, list):
            raise RegistryClientError(
                "WEB3_REGISTRY_INVALID_RESPONSE",
                "Malformed /attestations list payload.",
            )
        items: list[EvidenceAttestationRecord] = []
        for entry in raw_items:
            try:
                rec = EvidenceAttestationRecord(
                    chain_id=int(entry["chainId"]),
                    registry_address=str(entry["registryAddress"]),
                    execution_id_hash=str(entry["executionIdHash"]),
                    evidence_bundle_hash=str(entry["evidenceBundleHash"]),
                    credential_id_hash=str(entry["credentialId"]),
                    policy_version_hash=str(entry["policyVersionHash"]),
                    verification_outcome=int(entry["verificationOutcome"]),
                    verification_outcome_name=str(entry["verificationOutcomeName"]),
                    attested_at=int(entry["attestedAt"]),
                    attestor=str(entry["attestor"]),
                    exists=bool(entry["exists"]),
                    tx_hash=entry.get("txHash"),
                    block_number=entry.get("blockNumber"),
                )
            except Exception as exc:
                raise RegistryClientError(
                    "WEB3_REGISTRY_INVALID_RESPONSE",
                    f"Malformed /attestations entry: {exc}",
                ) from exc
            if rec.chain_id != status.chain_id:
                raise RegistryClientError(
                    "WEB3_CHAIN_MISMATCH",
                    "Recent attestation chainId mismatch.",
                )
            items.append(rec)
        return int(data.get("total", len(items))), tuple(items)


class AttestationWriterClient:
    """Backend-only HTTP client for the restricted loopback attestation writer service."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        auth_token: str | None = None,
        timeout_seconds: float = 20.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        settings = load_web3_settings()
        self.base_url = (base_url or settings.attestor_url).rstrip("/")
        resolved_token = auth_token if auth_token is not None else load_attestor_auth_token(settings)
        self._auth_token = resolved_token
        self.timeout_seconds = float(timeout_seconds)
        self._transport = transport

    def _client(self) -> httpx.Client:
        return httpx.Client(
            base_url=self.base_url,
            timeout=self.timeout_seconds,
            trust_env=False,
            transport=self._transport,
        )

    def check_health(self) -> bool:
        """Check whether the restricted attestation writer service is up and configured."""
        try:
            with self._client() as client:
                resp = client.get("/health")
            if resp.status_code != 200:
                return False
            data = resp.json()
            return bool(data.get("status") == "ok" and data.get("configured") is True)
        except Exception:
            return False

    def submit_attestation(
        self,
        *,
        execution_id_hash: str,
        evidence_bundle_hash: str,
        credential_id_hash: str,
        policy_version_hash: str,
        verification_outcome: int,
    ) -> dict[str, Any]:
        """Submit fixed POST /attestations request with backend authentication secret."""
        if not self._auth_token:
            raise RegistryClientError(
                "WEB3_ATTESTOR_NOT_CONFIGURED",
                "Attestation service backend authentication token is not configured.",
            )

        payload = {
            "executionIdHash": normalize_bytes32_hex(execution_id_hash),
            "evidenceBundleHash": normalize_bytes32_hex(evidence_bundle_hash),
            "credentialId": normalize_bytes32_hex(credential_id_hash),
            "policyVersionHash": normalize_bytes32_hex(policy_version_hash),
            "verificationOutcome": int(verification_outcome),
        }
        try:
            with self._client() as client:
                resp = client.post(
                    "/attestations",
                    json=payload,
                    headers={"X-Mantle-Attestor-Token": self._auth_token},
                )
        except httpx.HTTPError as exc:
            raise RegistryClientError(
                "WEB3_ATTESTOR_UNAVAILABLE",
                f"Attestation writer service unreachable at {self.base_url}: {type(exc).__name__}.",
            ) from exc

        try:
            body = resp.json()
        except ValueError:
            body = {}

        if resp.status_code not in {200, 201}:
            err_msg = str(body.get("error") or f"Attestation writer rejected request (HTTP {resp.status_code}).")
            if resp.status_code == 409:
                raise RegistryClientError("WEB3_ATTESTATION_CONFLICT", err_msg)
            if resp.status_code == 404:
                raise RegistryClientError("WEB3_CREDENTIAL_NOT_FOUND", err_msg)
            if resp.status_code in {401, 403}:
                raise RegistryClientError("WEB3_ATTESTOR_AUTH_OR_ROLE_ERROR", err_msg)
            if resp.status_code == 503:
                raise RegistryClientError("WEB3_ATTESTOR_UNAVAILABLE", err_msg)
            raise RegistryClientError("WEB3_ATTESTATION_FAILED", err_msg)

        if not isinstance(body, dict) or not isinstance(body.get("attestation"), dict):
            raise RegistryClientError(
                "WEB3_REGISTRY_INVALID_RESPONSE",
                "Malformed response from attestation writer service.",
            )
        return body
