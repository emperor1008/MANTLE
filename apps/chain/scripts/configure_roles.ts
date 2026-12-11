import { ethers } from "hardhat";
import { attachFromManifest } from "./lib/registry_helpers";

async function main() {
  const [admin, issuer, attestor] = await ethers.getSigners();
  const registry = await attachFromManifest();
  const connected = registry.connect(admin);

  const issuerRole = await registry.ISSUER_ROLE();
  const attestorRole = await registry.ATTESTOR_ROLE();

  if (!(await registry.hasRole(issuerRole, issuer.address))) {
    const tx1 = await connected.grantRole(issuerRole, issuer.address);
    await tx1.wait();
    console.log(`Granted ISSUER_ROLE to ${issuer.address}`);
  } else {
    console.log(`ISSUER_ROLE already configured for ${issuer.address}`);
  }

  if (!(await registry.hasRole(attestorRole, attestor.address))) {
    const tx2 = await connected.grantRole(attestorRole, attestor.address);
    await tx2.wait();
    console.log(`Granted ATTESTOR_ROLE to ${attestor.address}`);
  } else {
    console.log(`ATTESTOR_ROLE already configured for ${attestor.address}`);
  }

  console.log("Role separation verification:");
  console.log(
    JSON.stringify(
      {
        admin: admin.address,
        adminHasIssuer: await registry.hasRole(issuerRole, admin.address),
        adminHasAttestor: await registry.hasRole(attestorRole, admin.address),
        issuer: issuer.address,
        issuerHasIssuer: await registry.hasRole(issuerRole, issuer.address),
        issuerHasAttestor: await registry.hasRole(attestorRole, issuer.address),
        attestor: attestor.address,
        attestorHasAttestor: await registry.hasRole(attestorRole, attestor.address),
        attestorHasIssuer: await registry.hasRole(issuerRole, attestor.address),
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
