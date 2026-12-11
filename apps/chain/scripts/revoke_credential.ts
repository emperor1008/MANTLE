import fs from "fs";
import { ethers } from "hardhat";
import { attachFromManifest, hashUtf8 } from "./lib/registry_helpers";

async function main() {
  const [, issuer] = await ethers.getSigners();
  const registry = await attachFromManifest();

  const credentialFile = process.env.MANTLE_CREDENTIAL_FILE;
  let credentialId: string;
  if (process.env.MANTLE_CRED_ID_HASH) {
    credentialId = process.env.MANTLE_CRED_ID_HASH;
  } else if (credentialFile && fs.existsSync(credentialFile)) {
    const parsed = JSON.parse(fs.readFileSync(credentialFile, "utf-8")) as {
      credential_id: string;
    };
    credentialId = hashUtf8(parsed.credential_id.trim());
  } else {
    const label = process.env.MANTLE_CRED_LABEL || "cred_demo_researcher_01";
    credentialId = hashUtf8(label);
  }

  const tx = await registry.connect(issuer).revokeCredential(credentialId);
  const receipt = await tx.wait();

  console.log("Revoked credential:");
  console.log(
    JSON.stringify(
      {
        credentialId,
        revokedBy: issuer.address,
        txHash: receipt?.hash,
        revokedNow: await registry.isCredentialRevoked(credentialId),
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
