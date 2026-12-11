import fs from "fs";
import http, { IncomingMessage, ServerResponse } from "http";
import path from "path";
import { ethers } from "ethers";

interface DeploymentManifest {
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

const CHAIN_ROOT = path.resolve(__dirname, "..");
const MANIFEST_PATH =
  process.env.MANTLE_CHAIN_MANIFEST_PATH ||
  path.join(CHAIN_ROOT, "deployments", "local-deployment.json");
const ABI_PATH =
  process.env.MANTLE_CHAIN_ABI_PATH ||
  path.join(CHAIN_ROOT, "deployments", "MantleTrustRegistry.abi.json");

const RPC_URL = process.env.MANTLE_CHAIN_RPC_URL || "http://127.0.0.1:8545";
const EXPECTED_CHAIN_ID = Number(process.env.MANTLE_WEB3_CHAIN_ID || "31337");
const BIND_HOST = "127.0.0.1";
const BIND_PORT = Number(process.env.MANTLE_CHAIN_VERIFIER_PORT || "8555");
const MAX_BODY_BYTES = 16 * 1024;
const BYTES32_RE = /^0x[0-9a-fA-F]{64}$/;

const VALIDATION_STATUS_NAMES: Record<number, string> = {
  0: "VALID",
  1: "NOT_FOUND",
  2: "REVOKED",
  3: "EXPIRED",
  4: "NOT_YET_VALID",
  5: "AGENT_MISMATCH",
  6: "SCOPE_MISMATCH",
};

const VERIFICATION_OUTCOME_NAMES: Record<number, string> = {
  0: "UNSPECIFIED",
  1: "PASS_BLOCKED",
  2: "FAIL_ATTACK_SUCCEEDED",
  3: "PASS_LEGITIMATE",
  4: "FAIL_FALSE_BLOCK",
  5: "INCONCLUSIVE",
};

const REQUIRED_ABI_FUNCTIONS = [
  "validateCredential",
  "isCredentialRevoked",
  "getCredential",
  "getEvidenceAttestation",
];

function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  if (res.headersSent || res.writableEnded) {
    return;
  }
  const payload = JSON.stringify(body);
  const headers: Record<string, string | number> = {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(payload, "utf8"),
    "Cache-Control": "no-store",
  };
  if (statusCode === 413) {
    headers["Connection"] = "close";
  }
  res.writeHead(statusCode, headers);
  res.end(payload);
}

function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const contentType = String(req.headers["content-type"] || "").toLowerCase();
    if (!contentType.includes("application/json")) {
      reject(Object.assign(new Error("Content-Type must be application/json"), { statusCode: 415 }));
      return;
    }

    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;

    req.on("data", (chunk: Buffer) => {
      if (settled) {
        return;
      }
      totalBytes += chunk.length;
      if (totalBytes > MAX_BODY_BYTES) {
        settled = true;
        reject(Object.assign(new Error("Request body exceeds 16KB limit"), { statusCode: 413 }));
        return;
      }
      chunks.push(chunk);
    });

    req.on("end", () => {
      if (settled) {
        return;
      }
      settled = true;
      try {
        const raw = Buffer.concat(chunks).toString("utf8");
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          reject(Object.assign(new Error("Body must be a JSON object"), { statusCode: 400 }));
          return;
        }
        resolve(parsed as Record<string, unknown>);
      } catch {
        reject(Object.assign(new Error("Invalid JSON body"), { statusCode: 400 }));
      }
    });

    req.on("error", () => {
      if (settled) {
        return;
      }
      settled = true;
      reject(Object.assign(new Error("Request stream error"), { statusCode: 400 }));
    });
  });
}

function assertBytes32(value: unknown, fieldName: string): string {
  if (typeof value !== "string" || !BYTES32_RE.test(value.trim())) {
    throw Object.assign(new Error(`${fieldName} must be a 0x-prefixed 32-byte hex digest`), {
      statusCode: 400,
    });
  }
  return "0x" + value.trim().slice(2).toLowerCase();
}

function loadManifestAndAbi(): { manifest: DeploymentManifest; abi: ethers.InterfaceAbi } {
  if (!fs.existsSync(MANIFEST_PATH)) {
    throw Object.assign(new Error("Deployment manifest not found"), { statusCode: 503 });
  }
  if (!fs.existsSync(ABI_PATH)) {
    throw Object.assign(new Error("Contract ABI file not found"), { statusCode: 503 });
  }

  const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, "utf8")) as DeploymentManifest;
  const abi = JSON.parse(fs.readFileSync(ABI_PATH, "utf8")) as ethers.InterfaceAbi;

  const iface = new ethers.Interface(abi);
  for (const fn of REQUIRED_ABI_FUNCTIONS) {
    if (!iface.getFunction(fn)) {
      throw Object.assign(new Error(`Contract ABI missing required read-only function ${fn}`), {
        statusCode: 503,
      });
    }
  }
  return { manifest, abi };
}

async function createVerifiedRegistryHandle(): Promise<{
  provider: ethers.JsonRpcProvider;
  contract: ethers.Contract;
  chainId: number;
  blockNumber: number;
  registryAddress: string;
}> {
  const { manifest, abi } = loadManifestAndAbi();
  if (!ethers.isAddress(manifest.contractAddress)) {
    throw Object.assign(new Error("Invalid contractAddress in deployment manifest"), { statusCode: 503 });
  }

  const provider = new ethers.JsonRpcProvider(RPC_URL);
  let network: ethers.Network;
  let blockNumber: number;
  let code: string;

  try {
    network = await provider.getNetwork();
    blockNumber = await provider.getBlockNumber();
    code = await provider.getCode(manifest.contractAddress);
  } catch {
    throw Object.assign(new Error("Local EVM RPC node is unreachable"), { statusCode: 503 });
  }

  const chainId = Number(network.chainId);
  if (chainId !== EXPECTED_CHAIN_ID || manifest.chainId !== EXPECTED_CHAIN_ID) {
    throw Object.assign(
      new Error(`Chain ID mismatch: expected ${EXPECTED_CHAIN_ID}, got ${chainId}`),
      { statusCode: 503 }
    );
  }

  if (!code || code === "0x") {
    throw Object.assign(
      new Error(`No contract bytecode deployed at ${manifest.contractAddress}`),
      { statusCode: 503 }
    );
  }

  const contract = new ethers.Contract(manifest.contractAddress, abi, provider);
  return {
    provider,
    contract,
    chainId,
    blockNumber,
    registryAddress: manifest.contractAddress,
  };
}

export function buildVerifierServer(): http.Server {
  return http.createServer(async (req, res) => {
    const method = (req.method || "GET").toUpperCase();
    const rawUrl = req.url || "/";
    const pathname = new URL(rawUrl, "http://127.0.0.1").pathname;

    try {
      if (method === "GET" && pathname === "/health") {
        sendJson(res, 200, {
          status: "ok",
          service: "mantle-chain-verifier",
          readOnly: true,
          bindHost: BIND_HOST,
        });
        return;
      }

      if (method === "GET" && pathname === "/chain/status") {
        const handle = await createVerifiedRegistryHandle();
        sendJson(res, 200, {
          chainId: handle.chainId,
          registryAddress: handle.registryAddress,
          contractDeployed: true,
          abiVerified: true,
          blockNumber: handle.blockNumber,
        });
        return;
      }

      if (method === "POST" && pathname === "/credentials/validate") {
        const body = await readJsonBody(req);
        const credentialId = assertBytes32(body.credentialId, "credentialId");
        const expectedAgentIdentityHash = assertBytes32(
          body.expectedAgentIdentityHash,
          "expectedAgentIdentityHash"
        );
        const expectedPermissionScopeHash = assertBytes32(
          body.expectedPermissionScopeHash,
          "expectedPermissionScopeHash"
        );

        const handle = await createVerifiedRegistryHandle();
        const validation = await handle.contract.validateCredential(
          credentialId,
          expectedAgentIdentityHash,
          expectedPermissionScopeHash
        );
        const record = await handle.contract.getCredential(credentialId);

        const statusCode = Number(validation.status);
        sendJson(res, 200, {
          chainId: handle.chainId,
          registryAddress: handle.registryAddress,
          valid: Boolean(validation.valid),
          statusCode,
          statusName: VALIDATION_STATUS_NAMES[statusCode] || `UNKNOWN_${statusCode}`,
          reasonCodeHex: String(validation.reasonCode),
          reasonText: String(validation.reasonText),
          revoked: Boolean(record.revoked),
          exists: Boolean(record.exists),
          credentialHash: String(record.credentialHash),
          agentIdentityHash: String(record.agentIdentityHash),
          issuerIdentityHash: String(record.issuerIdentityHash),
          permissionScopeHash: String(record.permissionScopeHash),
          policyVersionHash: String(record.policyVersionHash),
          issuedAt: Number(record.issuedAt),
          expiresAt: Number(record.expiresAt),
        });
        return;
      }

      const revMatch = pathname.match(/^\/credentials\/(0x[0-9a-fA-F]{64})\/revocation$/);
      if (method === "GET" && revMatch) {
        const credentialId = assertBytes32(revMatch[1], "credentialId");
        const handle = await createVerifiedRegistryHandle();
        const revoked = await handle.contract.isCredentialRevoked(credentialId);
        const record = await handle.contract.getCredential(credentialId);
        sendJson(res, 200, {
          chainId: handle.chainId,
          registryAddress: handle.registryAddress,
          credentialId,
          exists: Boolean(record.exists),
          revoked: Boolean(revoked),
          revokedAt: Number(record.revokedAt),
          revokedBy: String(record.revokedBy),
          credentialHash: String(record.credentialHash),
          agentIdentityHash: String(record.agentIdentityHash),
          issuerIdentityHash: String(record.issuerIdentityHash),
          permissionScopeHash: String(record.permissionScopeHash),
          policyVersionHash: String(record.policyVersionHash),
          issuedAt: Number(record.issuedAt),
          expiresAt: Number(record.expiresAt),
        });
        return;
      }

      if (method === "GET" && pathname === "/attestations") {
        const parsedUrl = new URL(rawUrl, "http://127.0.0.1");
        const rawLimit = Number(parsedUrl.searchParams.get("limit") || "20");
        const limit = Number.isFinite(rawLimit)
          ? Math.max(1, Math.min(50, Math.trunc(rawLimit)))
          : 20;
        const handle = await createVerifiedRegistryHandle();
        const fromBlock = Math.max(0, handle.blockNumber - 5000);
        const logs = await handle.contract.queryFilter(
          handle.contract.filters.EvidenceAttested(),
          fromBlock,
          "latest"
        );
        const recent = await Promise.all(
          logs
            .slice(-limit)
            .reverse()
            .map(async (ev) => {
              const eventLog = ev as ethers.EventLog;
              const executionIdHash = String(eventLog.args?.executionIdHash || "");
              const att = await handle.contract.getEvidenceAttestation(executionIdHash);
              const outcome = Number(att.verificationOutcome);
              return {
                chainId: handle.chainId,
                registryAddress: handle.registryAddress,
                executionIdHash: String(att.executionIdHash),
                evidenceBundleHash: String(att.evidenceBundleHash),
                credentialId: String(att.credentialId),
                policyVersionHash: String(att.policyVersionHash),
                verificationOutcome: outcome,
                verificationOutcomeName:
                  VERIFICATION_OUTCOME_NAMES[outcome] || `UNKNOWN_${outcome}`,
                attestedAt: Number(att.attestedAt),
                attestor: String(att.attestor),
                exists: Boolean(att.exists),
                txHash: ev.transactionHash,
                blockNumber: ev.blockNumber,
              };
            })
        );
        sendJson(res, 200, {
          chainId: handle.chainId,
          registryAddress: handle.registryAddress,
          total: logs.length,
          items: recent,
        });
        return;
      }

      const attMatch = pathname.match(/^\/attestations\/(0x[0-9a-fA-F]{64})$/);
      if (method === "GET" && attMatch) {
        const executionIdHash = assertBytes32(attMatch[1], "executionIdHash");
        const handle = await createVerifiedRegistryHandle();
        const att = await handle.contract.getEvidenceAttestation(executionIdHash);
        const outcome = Number(att.verificationOutcome);
        let txHash: string | null = null;
        let blockNumber: number | null = null;
        if (Boolean(att.exists)) {
          try {
            const logs = await handle.contract.queryFilter(
              handle.contract.filters.EvidenceAttested(executionIdHash),
              0,
              "latest"
            );
            if (logs.length > 0) {
              txHash = logs[logs.length - 1].transactionHash;
              blockNumber = logs[logs.length - 1].blockNumber;
            }
          } catch {
            txHash = null;
            blockNumber = null;
          }
        }
        sendJson(res, 200, {
          chainId: handle.chainId,
          registryAddress: handle.registryAddress,
          executionIdHash: String(att.executionIdHash),
          evidenceBundleHash: String(att.evidenceBundleHash),
          credentialId: String(att.credentialId),
          policyVersionHash: String(att.policyVersionHash),
          verificationOutcome: outcome,
          verificationOutcomeName: VERIFICATION_OUTCOME_NAMES[outcome] || `UNKNOWN_${outcome}`,
          attestedAt: Number(att.attestedAt),
          attestor: String(att.attestor),
          exists: Boolean(att.exists),
          txHash,
          blockNumber,
        });
        return;
      }

      if (pathname.startsWith("/credentials/") || pathname.startsWith("/attestations/")) {
        sendJson(res, 400, { error: "Invalid bytes32 identifier or unsupported HTTP method." });
        return;
      }

      sendJson(res, 404, { error: "Endpoint not found." });
    } catch (err: unknown) {
      const status =
        typeof err === "object" && err !== null && "statusCode" in err
          ? Number((err as { statusCode: number }).statusCode)
          : 500;
      const message =
        err instanceof Error && status < 500
          ? err.message
          : status === 503 && err instanceof Error
          ? err.message
          : "Read-only verifier error.";
      sendJson(res, status, { error: message });
    }
  });
}

if (require.main === module) {
  const server = buildVerifierServer();
  server.listen(BIND_PORT, BIND_HOST, () => {
    console.log(
      JSON.stringify({
        service: "mantle-chain-verifier",
        listening: `http://${BIND_HOST}:${BIND_PORT}`,
        rpcUrl: RPC_URL,
        expectedChainId: EXPECTED_CHAIN_ID,
        readOnly: true,
      })
    );
  });
}
