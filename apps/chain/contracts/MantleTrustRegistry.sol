// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {IAgentCredentialVerifier} from "./interfaces/IAgentCredentialVerifier.sol";

/**
 * @title MantleTrustRegistry
 * @notice Local EVM registry for MANTLE AI agent credential commitments,
 *         revocations, and security-verification evidence anchors.
 * @dev Stores strictly bytes32 cryptographic hashes and compact timestamps/addresses.
 *      Never store PII, private keys, full permission manifests, or confidential
 *      evidence payloads on-chain. Complements MANTLE's off-chain ToolGateway,
 *      PolicyEngine, and TaskMandate without replacing them.
 */
contract MantleTrustRegistry is AccessControl, ReentrancyGuard, IAgentCredentialVerifier {
    bytes32 public constant ISSUER_ROLE = keccak256("ISSUER_ROLE");
    bytes32 public constant ATTESTOR_ROLE = keccak256("ATTESTOR_ROLE");

    bytes32 private constant REASON_VALID = keccak256("VALID");
    bytes32 private constant REASON_NOT_FOUND = keccak256("CREDENTIAL_NOT_FOUND");
    bytes32 private constant REASON_REVOKED = keccak256("CREDENTIAL_REVOKED");
    bytes32 private constant REASON_EXPIRED = keccak256("CREDENTIAL_EXPIRED");
    bytes32 private constant REASON_NOT_YET_VALID = keccak256("CREDENTIAL_NOT_YET_VALID");
    bytes32 private constant REASON_AGENT_MISMATCH = keccak256("AGENT_IDENTITY_MISMATCH");
    bytes32 private constant REASON_SCOPE_MISMATCH = keccak256("PERMISSION_SCOPE_MISMATCH");

    struct CredentialRecord {
        bytes32 credentialId;
        bytes32 credentialHash;
        bytes32 agentIdentityHash;
        bytes32 issuerIdentityHash;
        bytes32 permissionScopeHash;
        uint64 issuedAt;
        uint64 expiresAt;
        bytes32 policyVersionHash;
        bool revoked;
        address registeredBy;
        uint64 revokedAt;
        address revokedBy;
        bool exists;
    }

    mapping(bytes32 => CredentialRecord) private _credentials;
    mapping(bytes32 => EvidenceAttestation) private _attestations;

    error InvalidZeroAddress();
    error InvalidZeroIdentifier(string fieldName);
    error InvalidExpiration(uint64 expiresAt, uint64 issuedAt);
    error CredentialAlreadyExists(bytes32 credentialId);
    error CredentialNotFound(bytes32 credentialId);
    error CredentialAlreadyRevoked(bytes32 credentialId);
    error UnauthorizedRevoker(address caller, bytes32 credentialId);
    error InvalidVerificationOutcome();
    error AttestationAlreadyExists(bytes32 executionIdHash);

    event CredentialRegistered(
        bytes32 indexed credentialId,
        bytes32 indexed agentIdentityHash,
        bytes32 indexed issuerIdentityHash,
        bytes32 credentialHash,
        bytes32 permissionScopeHash,
        uint64 issuedAt,
        uint64 expiresAt,
        bytes32 policyVersionHash,
        address registeredBy
    );

    event CredentialRevoked(
        bytes32 indexed credentialId,
        address indexed revokedBy,
        uint64 revokedAt
    );

    event EvidenceAttested(
        bytes32 indexed executionIdHash,
        bytes32 indexed credentialId,
        bytes32 indexed policyVersionHash,
        bytes32 evidenceBundleHash,
        VerificationOutcome verificationOutcome,
        uint64 attestedAt,
        address attestor
    );

    /**
     * @param initialAdmin Designated contract administrator. Does not receive
     *                     ISSUER_ROLE or ATTESTOR_ROLE automatically so duties
     *                     must be granted explicitly.
     */
    constructor(address initialAdmin) {
        if (initialAdmin == address(0)) {
            revert InvalidZeroAddress();
        }
        _grantRole(DEFAULT_ADMIN_ROLE, initialAdmin);
    }

    /**
     * @notice Register a new delegated agent credential commitment.
     * @dev Requires ISSUER_ROLE. Credential IDs are immutable once registered;
     *      permission updates require issuing a new credential ID.
     */
    function registerCredential(
        bytes32 credentialId,
        bytes32 credentialHash,
        bytes32 agentIdentityHash,
        bytes32 issuerIdentityHash,
        bytes32 permissionScopeHash,
        uint64 expiresAt,
        bytes32 policyVersionHash
    ) external onlyRole(ISSUER_ROLE) nonReentrant {
        _requireNonZero(credentialId, "credentialId");
        _requireNonZero(credentialHash, "credentialHash");
        _requireNonZero(agentIdentityHash, "agentIdentityHash");
        _requireNonZero(issuerIdentityHash, "issuerIdentityHash");
        _requireNonZero(permissionScopeHash, "permissionScopeHash");
        _requireNonZero(policyVersionHash, "policyVersionHash");

        if (_credentials[credentialId].exists) {
            revert CredentialAlreadyExists(credentialId);
        }

        uint64 issuedAt = uint64(block.timestamp);
        if (expiresAt <= issuedAt) {
            revert InvalidExpiration(expiresAt, issuedAt);
        }

        _credentials[credentialId] = CredentialRecord({
            credentialId: credentialId,
            credentialHash: credentialHash,
            agentIdentityHash: agentIdentityHash,
            issuerIdentityHash: issuerIdentityHash,
            permissionScopeHash: permissionScopeHash,
            issuedAt: issuedAt,
            expiresAt: expiresAt,
            policyVersionHash: policyVersionHash,
            revoked: false,
            registeredBy: msg.sender,
            revokedAt: 0,
            revokedBy: address(0),
            exists: true
        });

        emit CredentialRegistered(
            credentialId,
            agentIdentityHash,
            issuerIdentityHash,
            credentialHash,
            permissionScopeHash,
            issuedAt,
            expiresAt,
            policyVersionHash,
            msg.sender
        );
    }

    /**
     * @notice Validate whether a credential is active, unrevoked, unexpired, and
     *         bound to the expected agent identity and permission scope.
     */
    function validateCredential(
        bytes32 credentialId,
        bytes32 expectedAgentIdentityHash,
        bytes32 expectedPermissionScopeHash
    ) external view override returns (ValidationResult memory) {
        CredentialRecord storage cred = _credentials[credentialId];
        if (!cred.exists) {
            return ValidationResult({
                valid: false,
                status: ValidationStatus.NOT_FOUND,
                reasonCode: REASON_NOT_FOUND,
                reasonText: "CREDENTIAL_NOT_FOUND",
                policyVersionHash: bytes32(0),
                issuerIdentityHash: bytes32(0),
                issuedAt: 0,
                expiresAt: 0
            });
        }

        if (cred.revoked) {
            return ValidationResult({
                valid: false,
                status: ValidationStatus.REVOKED,
                reasonCode: REASON_REVOKED,
                reasonText: "CREDENTIAL_REVOKED",
                policyVersionHash: cred.policyVersionHash,
                issuerIdentityHash: cred.issuerIdentityHash,
                issuedAt: cred.issuedAt,
                expiresAt: cred.expiresAt
            });
        }

        uint64 currentTs = uint64(block.timestamp);
        if (currentTs < cred.issuedAt) {
            return ValidationResult({
                valid: false,
                status: ValidationStatus.NOT_YET_VALID,
                reasonCode: REASON_NOT_YET_VALID,
                reasonText: "CREDENTIAL_NOT_YET_VALID",
                policyVersionHash: cred.policyVersionHash,
                issuerIdentityHash: cred.issuerIdentityHash,
                issuedAt: cred.issuedAt,
                expiresAt: cred.expiresAt
            });
        }

        if (currentTs >= cred.expiresAt) {
            return ValidationResult({
                valid: false,
                status: ValidationStatus.EXPIRED,
                reasonCode: REASON_EXPIRED,
                reasonText: "CREDENTIAL_EXPIRED",
                policyVersionHash: cred.policyVersionHash,
                issuerIdentityHash: cred.issuerIdentityHash,
                issuedAt: cred.issuedAt,
                expiresAt: cred.expiresAt
            });
        }

        if (cred.agentIdentityHash != expectedAgentIdentityHash) {
            return ValidationResult({
                valid: false,
                status: ValidationStatus.AGENT_MISMATCH,
                reasonCode: REASON_AGENT_MISMATCH,
                reasonText: "AGENT_IDENTITY_MISMATCH",
                policyVersionHash: cred.policyVersionHash,
                issuerIdentityHash: cred.issuerIdentityHash,
                issuedAt: cred.issuedAt,
                expiresAt: cred.expiresAt
            });
        }

        if (cred.permissionScopeHash != expectedPermissionScopeHash) {
            return ValidationResult({
                valid: false,
                status: ValidationStatus.SCOPE_MISMATCH,
                reasonCode: REASON_SCOPE_MISMATCH,
                reasonText: "PERMISSION_SCOPE_MISMATCH",
                policyVersionHash: cred.policyVersionHash,
                issuerIdentityHash: cred.issuerIdentityHash,
                issuedAt: cred.issuedAt,
                expiresAt: cred.expiresAt
            });
        }

        return ValidationResult({
            valid: true,
            status: ValidationStatus.VALID,
            reasonCode: REASON_VALID,
            reasonText: "VALID",
            policyVersionHash: cred.policyVersionHash,
            issuerIdentityHash: cred.issuerIdentityHash,
            issuedAt: cred.issuedAt,
            expiresAt: cred.expiresAt
        });
    }

    /**
     * @notice Permanently revoke an existing credential.
     * @dev Only the active issuer that registered the credential or the contract
     *      administrator may revoke it. Revocation cannot be undone.
     */
    function revokeCredential(bytes32 credentialId) external nonReentrant {
        CredentialRecord storage cred = _credentials[credentialId];
        if (!cred.exists) {
            revert CredentialNotFound(credentialId);
        }

        bool isAdmin = hasRole(DEFAULT_ADMIN_ROLE, msg.sender);
        bool isOriginalActiveIssuer =
            hasRole(ISSUER_ROLE, msg.sender) && cred.registeredBy == msg.sender;
        if (!isAdmin && !isOriginalActiveIssuer) {
            revert UnauthorizedRevoker(msg.sender, credentialId);
        }

        if (cred.revoked) {
            revert CredentialAlreadyRevoked(credentialId);
        }

        uint64 revokedAt = uint64(block.timestamp);
        cred.revoked = true;
        cred.revokedAt = revokedAt;
        cred.revokedBy = msg.sender;

        emit CredentialRevoked(credentialId, msg.sender, revokedAt);
    }

    /**
     * @notice Record an immutable off-chain verification evidence commitment.
     * @dev Requires ATTESTOR_ROLE. Existing commitments for a given executionIdHash
     *      cannot be modified or overwritten.
     */
    function attestEvidence(
        bytes32 executionIdHash,
        bytes32 evidenceBundleHash,
        bytes32 credentialId,
        bytes32 policyVersionHash,
        VerificationOutcome verificationOutcome
    ) external onlyRole(ATTESTOR_ROLE) nonReentrant {
        _requireNonZero(executionIdHash, "executionIdHash");
        _requireNonZero(evidenceBundleHash, "evidenceBundleHash");
        _requireNonZero(credentialId, "credentialId");
        _requireNonZero(policyVersionHash, "policyVersionHash");

        if (verificationOutcome == VerificationOutcome.UNSPECIFIED) {
            revert InvalidVerificationOutcome();
        }
        if (!_credentials[credentialId].exists) {
            revert CredentialNotFound(credentialId);
        }
        if (_attestations[executionIdHash].exists) {
            revert AttestationAlreadyExists(executionIdHash);
        }

        uint64 attestedAt = uint64(block.timestamp);
        _attestations[executionIdHash] = EvidenceAttestation({
            executionIdHash: executionIdHash,
            evidenceBundleHash: evidenceBundleHash,
            credentialId: credentialId,
            policyVersionHash: policyVersionHash,
            verificationOutcome: verificationOutcome,
            attestedAt: attestedAt,
            attestor: msg.sender,
            exists: true
        });

        emit EvidenceAttested(
            executionIdHash,
            credentialId,
            policyVersionHash,
            evidenceBundleHash,
            verificationOutcome,
            attestedAt,
            msg.sender
        );
    }

    function getCredential(
        bytes32 credentialId
    ) external view returns (CredentialRecord memory) {
        return _credentials[credentialId];
    }

    function isCredentialRevoked(bytes32 credentialId) external view override returns (bool) {
        return _credentials[credentialId].revoked;
    }

    function getEvidenceAttestation(
        bytes32 executionIdHash
    ) external view override returns (EvidenceAttestation memory) {
        return _attestations[executionIdHash];
    }

    function _requireNonZero(bytes32 value, string memory fieldName) private pure {
        if (value == bytes32(0)) {
            revert InvalidZeroIdentifier(fieldName);
        }
    }
}
