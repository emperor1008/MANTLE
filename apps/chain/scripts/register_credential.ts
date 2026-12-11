import fs from "fs";
import { ethers } from "hardhat";
import {
  attachFromManifest,
  computeCredentialHashes,
  hashUtf8,
} from "./lib/registry_helpers";

interface SignedCredentialFile {
  credential_id: string;
  credential_hash: string;
  issuer_id: string;
  issuer_key_id: string;
  subject_agent_id: string;
  mcp_server_id: string;
  allowed_tools: string[];
  allowed_operations: string[];
  issued_at: number;
  expires_at: number;
  policy_version: string;
  format_version?: string;
}

async function main() {
  const [, issuer] = await ethers.getSigners();
  const registry = await attachFromManifest();

  const credentialFile = process.env.MANTLE_CREDENTIAL_FILE;
  let credentialId: string;
  let credentialHash: string;
  let agentIdentityHash: string;
  let issuerIdentityHash: string;
  let permissionScopeHash: string;
  let policyVersionHash: string;
  let expiresAt: number;

  if (credentialFile && fs.existsSync(credentialFile)) {
    const parsed = JSON.parse(fs.readFileSync(credentialFile, "utf-8")) as SignedCredentialFile;
    const hashes = computeCredentialHashes({
      credentialId: parsed.credential_id,
      issuerId: parsed.issuer_id,
      issuerKeyId: parsed.issuer_key_id,
      subjectAgentId: parsed.subject_agent_id,
      mcpServerId: parsed.mcp_server_id,
      allowedTools: parsed.allowed_tools,
      allowedOperations: parsed.allowed_operations,
      issuedAt: parsed.issued_at,
      expiresAt: parsed.expires_at,
      policyVersion: parsed.policy_version,
      formatVersion: parsed.format_version,
    });
    if (hashes.credentialHash.toLowerCase() !== parsed.credential_hash.toLowerCase()) {
      throw new Error(
        `Credential file hash mismatch: file=${parsed.credential_hash}, computed=${hashes.credentialHash}`
      );
    }
    credentialId = hashes.credentialId;
    credentialHash = hashes.credentialHash;
    agentIdentityHash = hashes.agentIdentityHash;
    issuerIdentityHash = hashes.issuerIdentityHash;
    permissionScopeHash = hashes.permissionScopeHash;
    policyVersionHash = hashes.policyVersionHash;
    expiresAt = parsed.expires_at;
  } else {
    const label = process.env.MANTLE_CRED_LABEL || "cred_demo_researcher_01";
    credentialId = process.env.MANTLE_CRED_ID_HASH || hashUtf8(label);
    credentialHash = process.env.MANTLE_CRED_HASH || hashUtf8(`${label}:commitment:v1`);
    agentIdentityHash =
      process.env.MANTLE_AGENT_HASH ||
      hashUtf8(process.env.MANTLE_AGENT_LABEL || "agent:researcher:run_demo_01");
    issuerIdentityHash =
      process.env.MANTLE_ISSUER_HASH || hashUtf8("issuer:mantle-local-authority");
    permissionScopeHash =
      process.env.MANTLE_SCOPE_HASH ||
      hashUtf8(process.env.MANTLE_SCOPE_LABEL || "scope:read_document,list_directory");
    policyVersionHash =
      process.env.MANTLE_POLICY_HASH ||
      hashUtf8(process.env.MANTLE_POLICY_LABEL || "policy:1.0.0");

    const latestBlock = await ethers.provider.getBlock("latest");
    const nowTs = latestBlock ? latestBlock.timestamp : Math.floor(Date.now() / 1000);
    expiresAt = process.env.MANTLE_EXPIRES_AT
      ? Number(process.env.MANTLE_EXPIRES_AT)
      : nowTs + 3600;
  }

  const tx = await registry
    .connect(issuer)
    .registerCredential(
      credentialId,
      credentialHash,
      agentIdentityHash,
      issuerIdentityHash,
      permissionScopeHash,
      expiresAt,
      policyVersionHash
    );
  const receipt = await tx.wait();

  console.log("Registered demo credential:");
  console.log(
    JSON.stringify(
      {
        credentialId,
        agentIdentityHash,
        issuerIdentityHash,
        permissionScopeHash,
        policyVersionHash,
        expiresAt,
        issuerAccount: issuer.address,
        txHash: receipt?.hash,
      },
      null,
      2
    )
  );
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
