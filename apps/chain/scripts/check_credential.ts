import { attachFromManifest, hashUtf8 } from "./lib/registry_helpers";

async function main() {
  const registry = await attachFromManifest();
  const label = process.env.MANTLE_CRED_LABEL || "cred_demo_researcher_01";
  const credentialId = hashUtf8(label);
  const agentIdentityHash = hashUtf8(
    process.env.MANTLE_AGENT_LABEL || "agent:researcher:run_demo_01"
  );
  const permissionScopeHash = hashUtf8(
    process.env.MANTLE_SCOPE_LABEL || "scope:read_document,list_directory"
  );

  const res = await registry.validateCredential(
    credentialId,
    agentIdentityHash,
    permissionScopeHash
  );

  console.log("Credential validation result:");
  console.log(
    JSON.stringify(
      {
        credentialId,
        valid: res.valid,
        status: Number(res.status),
        reasonText: res.reasonText,
        policyVersionHash: res.policyVersionHash,
        issuerIdentityHash: res.issuerIdentityHash,
        issuedAt: Number(res.issuedAt),
        expiresAt: Number(res.expiresAt),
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
