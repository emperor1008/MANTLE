import { ethers } from "hardhat";
import { deployRegistry, hashUtf8 } from "./lib/registry_helpers";

async function main() {
  const [admin, issuer, attestor] = await ethers.getSigners();
  console.log("1. Deploying MantleTrustRegistry...");
  const { registry, manifest } = await deployRegistry(admin.address);
  console.log(`   Contract deployed at ${manifest.contractAddress} (chainId=${manifest.chainId})`);

  console.log("2. Configuring separated ISSUER_ROLE and ATTESTOR_ROLE...");
  const issuerRole = await registry.ISSUER_ROLE();
  const attestorRole = await registry.ATTESTOR_ROLE();
  await (await registry.connect(admin).grantRole(issuerRole, issuer.address)).wait();
  await (await registry.connect(admin).grantRole(attestorRole, attestor.address)).wait();

  const credId = hashUtf8("cred_demo_workflow_01");
  const credHash = hashUtf8("cred_demo_workflow_01:commitment:v1");
  const agentHash = hashUtf8("agent:researcher:run_demo_workflow");
  const issuerHash = hashUtf8("issuer:mantle-local-authority");
  const scopeHash = hashUtf8("scope:read_document,list_directory");
  const policyHash = hashUtf8("policy:1.0.0");

  const block = await ethers.provider.getBlock("latest");
  const expiresAt = (block ? block.timestamp : Math.floor(Date.now() / 1000)) + 3600;

  console.log("3. Registering demonstration credential...");
  await (
    await registry
      .connect(issuer)
      .registerCredential(
        credId,
        credHash,
        agentHash,
        issuerHash,
        scopeHash,
        expiresAt,
        policyHash
      )
  ).wait();

  console.log("4. Checking active credential status...");
  const activeCheck = await registry.validateCredential(credId, agentHash, scopeHash);
  console.log(
    `   valid=${activeCheck.valid}, status=${Number(activeCheck.status)}, reason=${activeCheck.reasonText}`
  );
  if (!activeCheck.valid) {
    throw new Error("Expected newly registered demo credential to be valid");
  }

  console.log("5. Revoking credential and re-checking status...");
  await (await registry.connect(issuer).revokeCredential(credId)).wait();
  const revokedCheck = await registry.validateCredential(credId, agentHash, scopeHash);
  console.log(
    `   valid=${revokedCheck.valid}, status=${Number(revokedCheck.status)}, reason=${revokedCheck.reasonText}`
  );
  if (revokedCheck.valid || revokedCheck.reasonText !== "CREDENTIAL_REVOKED") {
    throw new Error("Expected revoked demo credential to fail with CREDENTIAL_REVOKED");
  }

  console.log("6. Anchoring sample security evidence attestation...");
  const execHash = hashUtf8("exec_demo_workflow_01_atk_01");
  const bundleHash = hashUtf8("bundle:sha256:demo_workflow_01");
  await (
    await registry
      .connect(attestor)
      .attestEvidence(execHash, bundleHash, credId, policyHash, 1)
  ).wait();

  console.log("7. Reading recorded attestation back from chain...");
  const att = await registry.getEvidenceAttestation(execHash);
  console.log(
    JSON.stringify(
      {
        exists: att.exists,
        executionIdHash: att.executionIdHash,
        evidenceBundleHash: att.evidenceBundleHash,
        credentialId: att.credentialId,
        policyVersionHash: att.policyVersionHash,
        verificationOutcome: Number(att.verificationOutcome),
        attestor: att.attestor,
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
