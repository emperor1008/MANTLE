import { ethers } from "ethers";

export const CREDENTIAL_FORMAT_VERSION = "mantle.web3.credential/v1";
export const CREDENTIAL_HASH_DOMAIN = "MANTLE_WEB3_CREDENTIAL_V1";

export function hashUtf8(label: string): string {
  return ethers.keccak256(ethers.toUtf8Bytes(label));
}

export function hashExecutionId(executionId: string): string {
  const cleaned = executionId.trim();
  if (!cleaned) throw new Error("executionId must be non-empty");
  return hashUtf8(cleaned);
}

export function sha256DigestToBytes32(digest: string): string {
  const match = /^sha256:([0-9a-fA-F]{64})$/.exec(digest.trim());
  if (!match) {
    throw new Error(`Expected canonical 'sha256:<64hex>' digest, got ${digest}`);
  }
  const out = "0x" + match[1].toLowerCase();
  if (out === "0x" + "0".repeat(64)) {
    throw new Error("Evidence digest cannot be all-zero bytes32");
  }
  return out;
}

export function canonicalAgentLabel(agentId: string): string {
  const cleaned = agentId.trim();
  if (!cleaned) throw new Error("agentId must be non-empty");
  return cleaned.startsWith("agent:") ? cleaned : `agent:${cleaned}`;
}

export function canonicalIssuerLabel(issuerId: string): string {
  const cleaned = issuerId.trim();
  if (!cleaned) throw new Error("issuerId must be non-empty");
  return cleaned.startsWith("issuer:") ? cleaned : `issuer:${cleaned}`;
}

export function canonicalPolicyLabel(policyVersion: string): string {
  const cleaned = policyVersion.trim();
  if (!cleaned) throw new Error("policyVersion must be non-empty");
  return cleaned.startsWith("policy:") ? cleaned : `policy:${cleaned}`;
}

function normalizeSortedTokens(values: readonly string[], label: string): string[] {
  const unique = Array.from(new Set(values.map((v) => v.trim()).filter(Boolean))).sort();
  if (unique.length === 0) {
    throw new Error(`${label} must contain at least one non-empty entry`);
  }
  return unique;
}

export function canonicalPermissionScopeLabel(params: {
  mcpServerId: string;
  allowedTools: readonly string[];
  allowedOperations: readonly string[];
}): string {
  const server = params.mcpServerId.trim();
  if (!server) throw new Error("mcpServerId must be non-empty");
  const tools = normalizeSortedTokens(params.allowedTools, "allowedTools");
  const ops = normalizeSortedTokens(params.allowedOperations, "allowedOperations");
  return `scope:server=${server}|tools=${tools.join(",")}|ops=${ops.join(",")}`;
}

export interface CredentialHashInput {
  credentialId: string;
  issuerId: string;
  issuerKeyId: string;
  subjectAgentId: string;
  mcpServerId: string;
  allowedTools: readonly string[];
  allowedOperations: readonly string[];
  issuedAt: number;
  expiresAt: number;
  policyVersion: string;
  formatVersion?: string;
}

export function canonicalCredentialPayloadJson(input: CredentialHashInput): string {
  const payload = {
    allowed_operations: normalizeSortedTokens(input.allowedOperations, "allowedOperations"),
    allowed_tools: normalizeSortedTokens(input.allowedTools, "allowedTools"),
    credential_id: input.credentialId.trim(),
    domain: CREDENTIAL_HASH_DOMAIN,
    expires_at: Math.trunc(input.expiresAt),
    format_version: (input.formatVersion ?? CREDENTIAL_FORMAT_VERSION).trim(),
    issued_at: Math.trunc(input.issuedAt),
    issuer_id: input.issuerId.trim(),
    issuer_key_id: input.issuerKeyId.trim(),
    mcp_server_id: input.mcpServerId.trim(),
    policy_version: input.policyVersion.trim(),
    subject_agent_id: input.subjectAgentId.trim(),
  };
  return JSON.stringify(payload);
}

export function computeCredentialHashes(input: CredentialHashInput): {
  credentialId: string;
  credentialHash: string;
  agentIdentityHash: string;
  issuerIdentityHash: string;
  permissionScopeHash: string;
  policyVersionHash: string;
} {
  return {
    credentialId: hashUtf8(input.credentialId.trim()),
    credentialHash: hashUtf8(canonicalCredentialPayloadJson(input)),
    agentIdentityHash: hashUtf8(canonicalAgentLabel(input.subjectAgentId)),
    issuerIdentityHash: hashUtf8(canonicalIssuerLabel(input.issuerId)),
    permissionScopeHash: hashUtf8(
      canonicalPermissionScopeLabel({
        mcpServerId: input.mcpServerId,
        allowedTools: input.allowedTools,
        allowedOperations: input.allowedOperations,
      })
    ),
    policyVersionHash: hashUtf8(canonicalPolicyLabel(input.policyVersion)),
  };
}
