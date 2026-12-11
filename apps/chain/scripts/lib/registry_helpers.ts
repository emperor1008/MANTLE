import fs from "fs";
import path from "path";
import { ethers } from "hardhat";
import type { MantleTrustRegistry } from "../../typechain-types";

export interface DeploymentManifest {
  chainId: number;
  networkName: string;
  contractName: string;
  contractAddress: string;
  deploymentBlock: number;
  abiLocation: string;
  artifactLocation: string;
  deployedAt: string;
  adminAddress: string;
}

export const CHAIN_ROOT = path.resolve(__dirname, "..", "..");
export const DEPLOYMENTS_DIR = path.join(CHAIN_ROOT, "deployments");
export const MANIFEST_PATH =
  process.env.MANTLE_CHAIN_MANIFEST_PATH || path.join(DEPLOYMENTS_DIR, "local-deployment.json");
export const ABI_OUTPUT_PATH =
  process.env.MANTLE_CHAIN_ABI_PATH || path.join(DEPLOYMENTS_DIR, "MantleTrustRegistry.abi.json");
export const ARTIFACT_PATH = path.join(
  CHAIN_ROOT,
  "artifacts",
  "contracts",
  "MantleTrustRegistry.sol",
  "MantleTrustRegistry.json"
);

export {
  CREDENTIAL_FORMAT_VERSION,
  CREDENTIAL_HASH_DOMAIN,
  canonicalAgentLabel,
  canonicalCredentialPayloadJson,
  canonicalIssuerLabel,
  canonicalPermissionScopeLabel,
  canonicalPolicyLabel,
  computeCredentialHashes,
  hashUtf8,
  type CredentialHashInput,
} from "./hash_helpers";

export async function deployRegistry(adminAddress: string): Promise<{
  registry: MantleTrustRegistry;
  manifest: DeploymentManifest;
}> {
  const Factory = await ethers.getContractFactory("MantleTrustRegistry");
  const registry = (await Factory.deploy(adminAddress)) as unknown as MantleTrustRegistry;
  const tx = registry.deploymentTransaction();
  const receipt = tx ? await tx.wait() : null;
  const network = await ethers.provider.getNetwork();
  const address = await registry.getAddress();
  const blockNumber = receipt ? receipt.blockNumber : await ethers.provider.getBlockNumber();
  const block = await ethers.provider.getBlock(blockNumber);
  const deployedAt = block
    ? new Date(block.timestamp * 1000).toISOString()
    : new Date().toISOString();

  fs.mkdirSync(path.dirname(ABI_OUTPUT_PATH), { recursive: true });
  if (fs.existsSync(ARTIFACT_PATH)) {
    const artifact = JSON.parse(fs.readFileSync(ARTIFACT_PATH, "utf-8"));
    fs.writeFileSync(ABI_OUTPUT_PATH, JSON.stringify(artifact.abi, null, 2), "utf-8");
  }

  const abiLocation = process.env.MANTLE_CHAIN_ABI_PATH
    ? ABI_OUTPUT_PATH
    : "apps/chain/deployments/MantleTrustRegistry.abi.json";

  const manifest: DeploymentManifest = {
    chainId: Number(network.chainId),
    networkName: network.name,
    contractName: "MantleTrustRegistry",
    contractAddress: address,
    deploymentBlock: blockNumber,
    abiLocation,
    artifactLocation:
      "apps/chain/artifacts/contracts/MantleTrustRegistry.sol/MantleTrustRegistry.json",
    deployedAt,
    adminAddress,
  };

  fs.mkdirSync(path.dirname(MANIFEST_PATH), { recursive: true });
  fs.writeFileSync(MANIFEST_PATH, JSON.stringify(manifest, null, 2) + "\n", "utf-8");
  return { registry, manifest };
}

export function loadManifest(): DeploymentManifest {
  if (!fs.existsSync(MANIFEST_PATH)) {
    throw new Error(
      `Deployment manifest not found at ${MANIFEST_PATH}. Run deploy script first.`
    );
  }
  return JSON.parse(fs.readFileSync(MANIFEST_PATH, "utf-8")) as DeploymentManifest;
}

export async function attachFromManifest(): Promise<MantleTrustRegistry> {
  const manifest = loadManifest();
  const code = await ethers.provider.getCode(manifest.contractAddress);
  if (code === "0x") {
    throw new Error(
      `No contract code at ${manifest.contractAddress}. Ensure local blockchain is running and deploy script has executed.`
    );
  }
  return (await ethers.getContractAt(
    "MantleTrustRegistry",
    manifest.contractAddress
  )) as unknown as MantleTrustRegistry;
}
