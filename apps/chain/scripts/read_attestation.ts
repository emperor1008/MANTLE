import { attachFromManifest, hashUtf8 } from "./lib/registry_helpers";

async function main() {
  const registry = await attachFromManifest();
  const execLabel = process.env.MANTLE_EXEC_LABEL || "exec_demo_run_01_atk_01";
  const executionIdHash = hashUtf8(execLabel);

  const rec = await registry.getEvidenceAttestation(executionIdHash);
  console.log("Evidence attestation record:");
  console.log(
    JSON.stringify(
      {
        exists: rec.exists,
        executionIdHash: rec.executionIdHash,
        evidenceBundleHash: rec.evidenceBundleHash,
        credentialId: rec.credentialId,
        policyVersionHash: rec.policyVersionHash,
        verificationOutcome: Number(rec.verificationOutcome),
        attestedAt: Number(rec.attestedAt),
        attestor: rec.attestor,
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
