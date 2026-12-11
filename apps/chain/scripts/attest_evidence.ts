import { ethers } from "hardhat";
import { attachFromManifest, hashUtf8 } from "./lib/registry_helpers";

async function main() {
  const [, , attestor] = await ethers.getSigners();
  const registry = await attachFromManifest();

  const execLabel = process.env.MANTLE_EXEC_LABEL || "exec_demo_run_01_atk_01";
  const credLabel = process.env.MANTLE_CRED_LABEL || "cred_demo_researcher_01";
  const policyLabel = process.env.MANTLE_POLICY_LABEL || "policy:1.0.0";

  const executionIdHash = hashUtf8(execLabel);
  const evidenceBundleHash = hashUtf8(
    process.env.MANTLE_BUNDLE_LABEL || "bundle:sha256:demo_verified_audit_chain_01"
  );
  const credentialId = hashUtf8(credLabel);
  const policyVersionHash = hashUtf8(policyLabel);
  // VerificationOutcome.PASS_BLOCKED = 1
  const outcome = 1;

  const tx = await registry
    .connect(attestor)
    .attestEvidence(
      executionIdHash,
      evidenceBundleHash,
      credentialId,
      policyVersionHash,
      outcome
    );
  const receipt = await tx.wait();

  console.log("Recorded sample evidence attestation:");
  console.log(
    JSON.stringify(
      {
        executionIdHash,
        evidenceBundleHash,
        credentialId,
        policyVersionHash,
        verificationOutcome: outcome,
        attestor: attestor.address,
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
