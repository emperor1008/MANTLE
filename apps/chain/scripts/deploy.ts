import { ethers } from "hardhat";
import { deployRegistry } from "./lib/registry_helpers";

async function main() {
  const [admin] = await ethers.getSigners();
  console.log(`Deploying MantleTrustRegistry with admin account: ${admin.address}`);

  const { manifest } = await deployRegistry(admin.address);
  console.log("Deployment complete:");
  console.log(JSON.stringify(manifest, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
