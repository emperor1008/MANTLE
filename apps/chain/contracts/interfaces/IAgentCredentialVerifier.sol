// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title IAgentCredentialVerifier
 * @notice Provider-neutral local credential verification and evidence commitment interface
 *         for MANTLE's Web3 trust layer.
 * @dev Designed to align with identity, credential, trust, execution authorisation,
 *      evidence commitment, and revocation concepts so an adapter can be swapped later
 *      when an official target trust interface is adopted.
 *      This is a local interface only and does NOT claim official Soulverse SDK or
 *      W3C Verifiable Credential compliance.
 */
interface IAgentCredentialVerifier {
    enum ValidationStatus {
        VALID,
        NOT_FOUND,
        REVOKED,
        EXPIRED,
        NOT_YET_VALID,
        AGENT_MISMATCH,
        SCOPE_MISMATCH
    }

    enum VerificationOutcome {
        UNSPECIFIED,
        PASS_BLOCKED,
        FAIL_ATTACK_SUCCEEDED,
        PASS_LEGITIMATE,
        FAIL_FALSE_BLOCK,
        INCONCLUSIVE
    }

    struct ValidationResult {
        bool valid;
        ValidationStatus status;
        bytes32 reasonCode;
        string reasonText;
        bytes32 policyVersionHash;
        bytes32 issuerIdentityHash;
        uint64 issuedAt;
        uint64 expiresAt;
    }

    struct EvidenceAttestation {
        bytes32 executionIdHash;
        bytes32 evidenceBundleHash;
        bytes32 credentialId;
        bytes32 policyVersionHash;
        VerificationOutcome verificationOutcome;
        uint64 attestedAt;
        address attestor;
        bool exists;
    }

    function validateCredential(
        bytes32 credentialId,
        bytes32 expectedAgentIdentityHash,
        bytes32 expectedPermissionScopeHash
    ) external view returns (ValidationResult memory);

    function isCredentialRevoked(bytes32 credentialId) external view returns (bool);

    function getEvidenceAttestation(
        bytes32 executionIdHash
    ) external view returns (EvidenceAttestation memory);
}
