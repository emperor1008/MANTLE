import crypto from "crypto";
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

interface AttestorConfigFile {
  attestorPrivateKey?: string;
  authToken?: string;
}

const CHAIN_ROOT = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(CHAIN_ROOT, "..", "..");
const MANIFEST_PATH =
  process.env.MANTLE_CHAIN_MANIFEST_PATH ||
  path.join(CHAIN_ROOT, "deployments", "local-deployment.json");
const ABI_PATH =
  process.env.MANTLE_CHAIN_ABI_PATH ||
  path.join(CHAIN_ROOT, "deployments", "MantleTrustRegistry.abi.json");
const DEFAULT_ATTESTOR_CONFIG_PATH = path.join(
  REPO_ROOT,
  "apps",
  "data",
  "demo",
  "web3_keys",
  "attestor_config.json"
);

const RPC_URL = process.env.MANTLE_CHAIN_RPC_URL || "http://127.0.0.1:8545";
const EXPECTED_CHAIN_ID = Number(process.env.MANTLE_WEB3_CHAIN_ID || "31337");
const BIND_HOST = "127.0.0.1";
const BIND_PORT = Number(process.env.MANTLE_CHAIN_ATTESTOR_PORT || "8556");
const MAX_BODY_BYTES = 16 * 1024;
const TX_WAIT_TIMEOUT_MS = Number(process.env.MANTLE_ATTESTOR_TX_TIMEOUT_MS || "15000");
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX_REQUESTS = 60;

const BYTES32_RE = /^0x[0-9a-fA-F]{64}$/;
const ZERO_BYTES32 = "0x" + "0".repeat(64);
const VERIFICATION_OUTCOME_NAMES: Record<number, string> = {
  0: "UNSPECIFIED",
  1: "PASS_BLOCKED",
  2: "FAIL_ATTACK_SUCCEEDED",
  3: "PASS_LEGITIMATE",
  4: "FAIL_FALSE_BLOCK",
  5: "INCONCLUSIVE",
};

const REQUIRED_ABI_FUNCTIONS = [
  "attestEvidence",
  "getEvidenceAttestation",
  "getCredential",
  "hasRole",
  "ATTESTOR_ROLE",
  "ISSUER_ROLE",
  "DEFAULT_ADMIN_ROLE",
];

// Per-source fixed-window rate limiter (strictly loopback-only service).
const _rateHits: number[] = [];

function checkRateLimit(): boolean {
  const now = Date.now();
  while (_rateHits.length > 0 && now - _rateHits[0] > RATE_LIMIT_WINDOW_MS) {
    _rateHits.shift();
  }
  if (_rateHits.length >= RATE_LIMIT_MAX_REQUESTS) {
    return false;
  }
  _rateHits.push(now);
  return true;
}

function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  if (res.headersSent || res.writableEnded) {
    return;
  }
  const payload = JSON.stringify(body);
  const headers: Record<string, string | number> = {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(payload, "utf8"),
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  };
  if (statusCode === 413) {
    headers["Connection"] = "close";
  }
  res.writeHead(statusCode, headers);
  res.end(payload);
}

function validateLoopbackHost(req: IncomingMessage): void {
  const host = String(req.headers.host || "").trim().toLowerCase();
  if (!host) {
    throw Object.assign(new Error("Missing Host header."), { statusCode: 403 });
  }
  const hostname = host.split(":")[0];
  if (hostname !== "127.0.0.1" && hostname !== "localhost") {
    throw Object.assign(new Error("Host header rejected; only loopback allowed."), {
      statusCode: 403,
    });
  }
  if (req.headers.origin) {
    throw Object.assign(new Error("Cross-origin browser requests are forbidden."), {
      statusCode: 403,
    });
  }
}

function loadAttestorSecrets(): { authToken: string; privateKey: string } {
  let fileCfg: AttestorConfigFile = {};
  const configPath = process.env.MANTLE_ATTESTOR_CONFIG_PATH || DEFAULT_ATTESTOR_CONFIG_PATH;
  if (fs.existsSync(configPath)) {
    try {
      fileCfg = JSON.parse(fs.readFileSync(configPath, "utf8")) as AttestorConfigFile;
    } catch {
      fileCfg = {};
    }
  }
  const authToken = (process.env.MANTLE_ATTESTATION_SERVICE_TOKEN || fileCfg.authToken || "").trim();
  const privateKey = (process.env.MANTLE_ATTESTOR_PRIVATE_KEY || fileCfg.attestorPrivateKey || "").trim();

  if (!authToken || authToken.length < 16) {
    throw Object.assign(
      new Error("Attestation service authentication token is not configured."),
      { statusCode: 503 }
    );
  }
  if (!privateKey || !/^0x[0-9a-fA-F]{64}$/.test(privateKey)) {
    throw Object.assign(
      new Error("Dedicated ATTESTOR_ROLE private key is not configured."),
      { statusCode: 503 }
    );
  }
  return { authToken, privateKey };
}

function constantTimeEquals(provided: string, expected: string): boolean {
  const a = crypto.createHash("sha256").update(provided, "utf8").digest();
  const b = crypto.createHash("sha256").update(expected, "utf8").digest();
  return crypto.timingSafeEqual(a, b) && provided.length === expected.length;
}

function verifyAuthToken(req: IncomingMessage, expectedToken: string): void {
  const headerToken = String(req.headers["x-mantle-attestor-token"] || "").trim();
  const authHeader = String(req.headers["authorization"] || "").trim();
  const bearerToken = authHeader.toLowerCase().startsWith("bearer ")
    ? authHeader.slice(7).trim()
    : "";
  const provided = headerToken || bearerToken;
  if (!provided || !constantTimeEquals(provided, expectedToken)) {
    throw Object.assign(new Error("Unauthorized attestation writer request."), {
      statusCode: 401,
    });
  }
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
      if (settled) return;
      totalBytes += chunk.length;
      if (totalBytes > MAX_BODY_BYTES) {
        settled = true;
        reject(Object.assign(new Error("Request body exceeds 16KB limit"), { statusCode: 413 }));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (settled) return;
      settled = true;
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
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
      if (settled) return;
      settled = true;
      reject(Object.assign(new Error("Request stream error"), { statusCode: 400 }));
    });
  });
}

function assertNonZeroBytes32(value: unknown, fieldName: string): string {
  if (typeof value !== "string" || !BYTES32_RE.test(value.trim())) {
    throw Object.assign(new Error(`${fieldName} must be a 0x-prefixed 32-byte hex digest`), {
      statusCode: 400,
    });
  }
  const normalized = "0x" + value.trim().slice(2).toLowerCase();
  if (normalized === ZERO_BYTES32) {
    throw Object.assign(new Error(`${fieldName} cannot be zero bytes32`), { statusCode: 400 });
  }
  return normalized;
}

function assertAllowedKeys(body: Record<string, unknown>, allowed: readonly string[]): void {
  const allowedSet = new Set(allowed);
  for (const key of Object.keys(body)) {
    if (!allowedSet.has(key)) {
      throw Object.assign(new Error(`Unexpected request field: ${key}`), { statusCode: 400 });
    }
  }
}

function loadManifestAndAbi(): { manifest: DeploymentManifest; abi: ethers.InterfaceAbi } {
  if (!fs.existsSync(MANIFEST_PATH) || !fs.existsSync(ABI_PATH)) {
    throw Object.assign(new Error("Deployment manifest or ABI not found."), { statusCode: 503 });
  }
  const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, "utf8")) as DeploymentManifest;
  const abi = JSON.parse(fs.readFileSync(ABI_PATH, "utf8")) as ethers.InterfaceAbi;
  const iface = new ethers.Interface(abi);
  for (const fn of REQUIRED_ABI_FUNCTIONS) {
    if (!iface.getFunction(fn)) {
      throw Object.assign(new Error(`Contract ABI missing required function ${fn}`), {
        statusCode: 503,
      });
    }
  }
  return { manifest, abi };
}

async function formatAttestation(
  contract: ethers.Contract,
  executionIdHash: string,
  chainId: number,
  registryAddress: string,
  fromBlock = 0
): Promise<{
  chainId: number;
  registryAddress: string;
  executionIdHash: string;
  evidenceBundleHash: string;
  credentialId: string;
  policyVersionHash: string;
  verificationOutcome: number;
  verificationOutcomeName: string;
  attestedAt: number;
  attestor: string;
  exists: boolean;
  txHash: string | null;
  blockNumber: number | null;
}> {
  const att = await contract.getEvidenceAttestation(executionIdHash);
  let txHash: string | null = null;
  let blockNumber: number | null = null;
  if (Boolean(att.exists)) {
    try {
      const logs = await contract.queryFilter(
        contract.filters.EvidenceAttested(executionIdHash),
        Math.max(0, fromBlock),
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
  const outcome = Number(att.verificationOutcome);
  return {
    chainId,
    registryAddress,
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
  };
}

export function buildAttestationServer(): http.Server {
  return http.createServer(async (req, res) => {
    const method = (req.method || "GET").toUpperCase();
    const rawUrl = req.url || "/";
    const pathname = new URL(rawUrl, "http://127.0.0.1").pathname;

    try {
      validateLoopbackHost(req);

      if (method === "GET" && pathname === "/health") {
        // Check secrets availability cleanly without exposing secret values.
        let configured = true;
        try {
          loadAttestorSecrets();
        } catch {
          configured = false;
        }
        sendJson(res, 200, {
          status: "ok",
          service: "mantle-attestation-writer",
          bindHost: BIND_HOST,
          scope: "POST /attestations ONLY",
          configured,
        });
        return;
      }

      if (method !== "POST" || pathname !== "/attestations") {
        sendJson(res, 404, { error: "Endpoint not found. Attestation writer exposes POST /attestations only." });
        return;
      }

      if (!checkRateLimit()) {
        sendJson(res, 429, { error: "Attestation rate limit exceeded." });
        return;
      }

      const { authToken, privateKey } = loadAttestorSecrets();
      verifyAuthToken(req, authToken);

      const body = await readJsonBody(req);
      assertAllowedKeys(body, [
        "executionIdHash",
        "evidenceBundleHash",
        "credentialId",
        "policyVersionHash",
        "verificationOutcome",
      ]);

      const executionIdHash = assertNonZeroBytes32(body.executionIdHash, "executionIdHash");
      const evidenceBundleHash = assertNonZeroBytes32(body.evidenceBundleHash, "evidenceBundleHash");
      const credentialId = assertNonZeroBytes32(body.credentialId, "credentialId");
      const policyVersionHash = assertNonZeroBytes32(body.policyVersionHash, "policyVersionHash");

      const outcome = Number(body.verificationOutcome);
      if (!Number.isInteger(outcome) || outcome < 1 || outcome > 5) {
        throw Object.assign(
          new Error("verificationOutcome must be an integer in [1..5] (UNSPECIFIED=0 is rejected)"),
          { statusCode: 400 }
        );
      }

      const { manifest, abi } = loadManifestAndAbi();
      if (!ethers.isAddress(manifest.contractAddress)) {
        throw Object.assign(new Error("Invalid contractAddress in deployment manifest"), {
          statusCode: 503,
        });
      }

      const provider = new ethers.JsonRpcProvider(RPC_URL);
      let network: ethers.Network;
      let code: string;
      try {
        network = await provider.getNetwork();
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

      const wallet = new ethers.Wallet(privateKey, provider);
      const contract = new ethers.Contract(manifest.contractAddress, abi, wallet);

      const attestorRole: string = await contract.ATTESTOR_ROLE();
      const issuerRole: string = await contract.ISSUER_ROLE();
      const adminRole: string = await contract.DEFAULT_ADMIN_ROLE();

      const hasAttestor: boolean = await contract.hasRole(attestorRole, wallet.address);
      if (!hasAttestor) {
        throw Object.assign(new Error("Configured signer does not hold ATTESTOR_ROLE."), {
          statusCode: 403,
        });
      }
      const isAlsoAdmin: boolean = await contract.hasRole(adminRole, wallet.address);
      const isAlsoIssuer: boolean = await contract.hasRole(issuerRole, wallet.address);
      if (isAlsoAdmin || isAlsoIssuer) {
        throw Object.assign(
          new Error("Attestor account violates role separation (also holds ADMIN or ISSUER role)."),
          { statusCode: 403 }
        );
      }

      const credRecord = await contract.getCredential(credentialId);
      if (!Boolean(credRecord.exists)) {
        throw Object.assign(new Error("Referenced credential does not exist on MantleTrustRegistry."), {
          statusCode: 404,
        });
      }

      // Idempotency check BEFORE submitting any transaction.
      const existing = await formatAttestation(
        contract,
        executionIdHash,
        chainId,
        manifest.contractAddress,
        manifest.deploymentBlock
      );
      if (existing.exists) {
        const matches =
          existing.evidenceBundleHash.toLowerCase() === evidenceBundleHash.toLowerCase() &&
          existing.credentialId.toLowerCase() === credentialId.toLowerCase() &&
          existing.policyVersionHash.toLowerCase() === policyVersionHash.toLowerCase() &&
          existing.verificationOutcome === outcome;
        if (!matches) {
          throw Object.assign(
            new Error(
              "Attestation already exists for executionIdHash with conflicting commitment values."
            ),
            { statusCode: 409 }
          );
        }
        sendJson(res, 200, {
          status: "ALREADY_EXISTS",
          idempotent: true,
          txHash: existing.txHash,
          blockNumber: existing.blockNumber,
          attestation: existing,
        });
        return;
      }

      let tx: ethers.TransactionResponse;
      try {
        tx = await contract.attestEvidence(
          executionIdHash,
          evidenceBundleHash,
          credentialId,
          policyVersionHash,
          outcome
        );
      } catch (err: unknown) {
        // Ambiguous RPC error check: verify whether transaction actually landed cleanly on-chain.
        const recovered = await formatAttestation(
          contract,
          executionIdHash,
          chainId,
          manifest.contractAddress,
          manifest.deploymentBlock
        );
        if (recovered.exists) {
          const matches =
            recovered.evidenceBundleHash.toLowerCase() === evidenceBundleHash.toLowerCase() &&
            recovered.credentialId.toLowerCase() === credentialId.toLowerCase() &&
            recovered.policyVersionHash.toLowerCase() === policyVersionHash.toLowerCase() &&
            recovered.verificationOutcome === outcome;
          if (matches) {
            sendJson(res, 200, {
              status: "RECOVERED_FROM_CHAIN",
              idempotent: true,
              txHash: recovered.txHash,
              blockNumber: recovered.blockNumber,
              attestation: recovered,
            });
            return;
          }
          throw Object.assign(new Error("Conflicting attestation exists after RPC retry."), {
            statusCode: 409,
          });
        }
        const msg = err instanceof Error ? err.message : "Contract transaction rejected";
        throw Object.assign(new Error(`Attestation transaction failed: ${msg.slice(0, 180)}`), {
          statusCode: 502,
        });
      }

      let receipt: ethers.TransactionReceipt | null = null;
      try {
        receipt = await tx.wait(1, TX_WAIT_TIMEOUT_MS);
      } catch {
        // Timeout waiting for receipt: query chain state directly before failing!
        const recovered = await formatAttestation(
          contract,
          executionIdHash,
          chainId,
          manifest.contractAddress,
          manifest.deploymentBlock
        );
        if (recovered.exists) {
          const matches =
            recovered.evidenceBundleHash.toLowerCase() === evidenceBundleHash.toLowerCase() &&
            recovered.credentialId.toLowerCase() === credentialId.toLowerCase() &&
            recovered.policyVersionHash.toLowerCase() === policyVersionHash.toLowerCase() &&
            recovered.verificationOutcome === outcome;
          if (matches) {
            sendJson(res, 200, {
              status: "RECOVERED_AFTER_TIMEOUT",
              idempotent: true,
              txHash: recovered.txHash || tx.hash,
              blockNumber: recovered.blockNumber,
              attestation: recovered,
            });
            return;
          }
        }
        throw Object.assign(
          new Error("Timed out waiting for blockchain attestation receipt confirmation."),
          { statusCode: 504 }
        );
      }

      if (!receipt || receipt.status !== 1) {
        throw Object.assign(new Error("Attestation transaction reverted on-chain."), {
          statusCode: 502,
        });
      }

      // Independent read-back verification from contract state after receipt confirmation.
      const confirmed = await formatAttestation(
        contract,
        executionIdHash,
        chainId,
        manifest.contractAddress,
        receipt.blockNumber
      );
      if (
        !confirmed.exists ||
        confirmed.evidenceBundleHash.toLowerCase() !== evidenceBundleHash.toLowerCase() ||
        confirmed.credentialId.toLowerCase() !== credentialId.toLowerCase() ||
        confirmed.policyVersionHash.toLowerCase() !== policyVersionHash.toLowerCase() ||
        confirmed.verificationOutcome !== outcome
      ) {
        throw Object.assign(
          new Error("Post-receipt contract state verification mismatch."),
          { statusCode: 500 }
        );
      }

      sendJson(res, 201, {
        status: "ATTESTED",
        idempotent: false,
        txHash: receipt.hash,
        blockNumber: receipt.blockNumber,
        attestation: {
          ...confirmed,
          txHash: receipt.hash,
          blockNumber: receipt.blockNumber,
        },
      });
    } catch (err: unknown) {
      const status =
        typeof err === "object" && err !== null && "statusCode" in err
          ? Number((err as { statusCode: number }).statusCode)
          : 500;
      const safeMsg =
        err instanceof Error && status < 500
          ? err.message
          : status >= 502 && err instanceof Error
          ? err.message
          : "Attestation writer error.";
      sendJson(res, status, { error: safeMsg });
    }
  });
}

if (require.main === module) {
  const server = buildAttestationServer();
  server.listen(BIND_PORT, BIND_HOST, () => {
    console.log(
      JSON.stringify({
        service: "mantle-attestation-writer",
        listening: `http://${BIND_HOST}:${BIND_PORT}`,
        rpcUrl: RPC_URL,
        expectedChainId: EXPECTED_CHAIN_ID,
        scope: "POST /attestations only",
      })
    );
  });
}
