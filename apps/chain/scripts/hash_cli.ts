import fs from "fs";
import { computeCredentialHashes } from "./lib/hash_helpers";

const inputPath = process.argv[2];
if (!inputPath) {
  throw new Error("Usage: ts-node scripts/hash_cli.ts <json-file>");
}

const raw = JSON.parse(fs.readFileSync(inputPath, "utf-8"));
const hashes = computeCredentialHashes({
  credentialId: raw.credential_id,
  issuerId: raw.issuer_id,
  issuerKeyId: raw.issuer_key_id,
  subjectAgentId: raw.subject_agent_id,
  mcpServerId: raw.mcp_server_id,
  allowedTools: raw.allowed_tools,
  allowedOperations: raw.allowed_operations,
  issuedAt: raw.issued_at,
  expiresAt: raw.expires_at,
  policyVersion: raw.policy_version,
});
console.log(JSON.stringify(hashes));
