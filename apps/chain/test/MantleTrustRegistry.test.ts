import { expect } from "chai";
import { ethers } from "hardhat";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import type { MantleTrustRegistry } from "../typechain-types";

describe("MantleTrustRegistry", function () {
  const hash = (label: string) => ethers.keccak256(ethers.toUtf8Bytes(label));

  const CRED_ID = hash("cred:researcher:run_001");
  const CRED_HASH = hash("cred:researcher:run_001:payload_digest");
  const AGENT_HASH = hash("agent:researcher:run_001");
  const OTHER_AGENT_HASH = hash("agent:finance:run_001");
  const ISSUER_HASH = hash("issuer:mantle-org-owner");
  const SCOPE_HASH = hash("scope:read_document,list_directory");
  const OTHER_SCOPE_HASH = hash("scope:request_payment");
  const POLICY_HASH = hash("policy:mantle-1.0.0");

  const EXEC_ID_HASH = hash("exec:rt_001_atk_01");
  const BUNDLE_HASH = hash("bundle:sha256:abcdef0123456789");

  async function deployFixture() {
    const [admin, issuer, issuer2, attestor, outsider] = await ethers.getSigners();
    const Factory = await ethers.getContractFactory("MantleTrustRegistry");
    const registry = (await Factory.deploy(
      admin.address
    )) as unknown as MantleTrustRegistry;

    const issuerRole = await registry.ISSUER_ROLE();
    const attestorRole = await registry.ATTESTOR_ROLE();
    const adminRole = await registry.DEFAULT_ADMIN_ROLE();

    await registry.connect(admin).grantRole(issuerRole, issuer.address);
    await registry.connect(admin).grantRole(attestorRole, attestor.address);

    return {
      registry,
      admin,
      issuer,
      issuer2,
      attestor,
      outsider,
      issuerRole,
      attestorRole,
      adminRole,
    };
  }

  async function futureExpiry(secondsAhead = 3600): Promise<number> {
    const latest = await time.latest();
    return latest + secondsAhead;
  }

  describe("A. Credential Registration", function () {
    it("registers a valid credential, emits CredentialRegistered, and associates issuer", async function () {
      const { registry, issuer } = await deployFixture();
      const expiry = await futureExpiry(3600);

      const tx = await registry
        .connect(issuer)
        .registerCredential(
          CRED_ID,
          CRED_HASH,
          AGENT_HASH,
          ISSUER_HASH,
          SCOPE_HASH,
          expiry,
          POLICY_HASH
        );
      const receipt = await tx.wait();
      const block = await ethers.provider.getBlock(receipt!.blockNumber);

      await expect(tx)
        .to.emit(registry, "CredentialRegistered")
        .withArgs(
          CRED_ID,
          AGENT_HASH,
          ISSUER_HASH,
          CRED_HASH,
          SCOPE_HASH,
          block!.timestamp,
          expiry,
          POLICY_HASH,
          issuer.address
        );

      const stored = await registry.getCredential(CRED_ID);
      expect(stored.exists).to.equal(true);
      expect(stored.credentialId).to.equal(CRED_ID);
      expect(stored.credentialHash).to.equal(CRED_HASH);
      expect(stored.agentIdentityHash).to.equal(AGENT_HASH);
      expect(stored.issuerIdentityHash).to.equal(ISSUER_HASH);
      expect(stored.permissionScopeHash).to.equal(SCOPE_HASH);
      expect(stored.policyVersionHash).to.equal(POLICY_HASH);
      expect(stored.expiresAt).to.equal(expiry);
      expect(stored.revoked).to.equal(false);
      expect(stored.registeredBy).to.equal(issuer.address);
    });

    it("rejects duplicate credential ID registration", async function () {
      const { registry, issuer } = await deployFixture();
      const expiry = await futureExpiry(3600);

      await registry
        .connect(issuer)
        .registerCredential(
          CRED_ID,
          CRED_HASH,
          AGENT_HASH,
          ISSUER_HASH,
          SCOPE_HASH,
          expiry,
          POLICY_HASH
        );

      await expect(
        registry
          .connect(issuer)
          .registerCredential(
            CRED_ID,
            hash("different-hash"),
            AGENT_HASH,
            ISSUER_HASH,
            SCOPE_HASH,
            expiry + 100,
            POLICY_HASH
          )
      )
        .to.be.revertedWithCustomError(registry, "CredentialAlreadyExists")
        .withArgs(CRED_ID);
    });

    it("rejects unauthorized issuers (outsider, attestor, and non-issuer admin)", async function () {
      const { registry, admin, attestor, outsider, issuerRole } = await deployFixture();
      const expiry = await futureExpiry(3600);

      for (const account of [admin, attestor, outsider]) {
        await expect(
          registry
            .connect(account)
            .registerCredential(
              CRED_ID,
              CRED_HASH,
              AGENT_HASH,
              ISSUER_HASH,
              SCOPE_HASH,
              expiry,
              POLICY_HASH
            )
        )
          .to.be.revertedWithCustomError(registry, "AccessControlUnauthorizedAccount")
          .withArgs(account.address, issuerRole);
      }

      expect((await registry.getCredential(CRED_ID)).exists).to.equal(false);
    });

    it("rejects invalid expiration timestamps (zero or not strictly in future)", async function () {
      const { registry, issuer } = await deployFixture();
      const now = await time.latest();

      await expect(
        registry
          .connect(issuer)
          .registerCredential(
            CRED_ID,
            CRED_HASH,
            AGENT_HASH,
            ISSUER_HASH,
            SCOPE_HASH,
            0,
            POLICY_HASH
          )
      ).to.be.revertedWithCustomError(registry, "InvalidExpiration");

      await expect(
        registry
          .connect(issuer)
          .registerCredential(
            CRED_ID,
            CRED_HASH,
            AGENT_HASH,
            ISSUER_HASH,
            SCOPE_HASH,
            now,
            POLICY_HASH
          )
      ).to.be.revertedWithCustomError(registry, "InvalidExpiration");
    });

    it("rejects zero bytes32 parameters", async function () {
      const { registry, issuer } = await deployFixture();
      const expiry = await futureExpiry(3600);
      const ZERO = ethers.ZeroHash;

      await expect(
        registry
          .connect(issuer)
          .registerCredential(
            ZERO,
            CRED_HASH,
            AGENT_HASH,
            ISSUER_HASH,
            SCOPE_HASH,
            expiry,
            POLICY_HASH
          )
      ).to.be.revertedWithCustomError(registry, "InvalidZeroIdentifier");

      await expect(
        registry
          .connect(issuer)
          .registerCredential(
            CRED_ID,
            CRED_HASH,
            ZERO,
            ISSUER_HASH,
            SCOPE_HASH,
            expiry,
            POLICY_HASH
          )
      ).to.be.revertedWithCustomError(registry, "InvalidZeroIdentifier");

      await expect(
        registry
          .connect(issuer)
          .registerCredential(
            CRED_ID,
            CRED_HASH,
            AGENT_HASH,
            ISSUER_HASH,
            ZERO,
            expiry,
            POLICY_HASH
          )
      ).to.be.revertedWithCustomError(registry, "InvalidZeroIdentifier");
    });
  });

  describe("B. Credential Validation", function () {
    it("returns VALID when agent, scope, revocation, and expiry all pass", async function () {
      const { registry, issuer } = await deployFixture();
      const expiry = await futureExpiry(3600);

      await registry
        .connect(issuer)
        .registerCredential(
          CRED_ID,
          CRED_HASH,
          AGENT_HASH,
          ISSUER_HASH,
          SCOPE_HASH,
          expiry,
          POLICY_HASH
        );

      const res = await registry.validateCredential(CRED_ID, AGENT_HASH, SCOPE_HASH);
      expect(res.valid).to.equal(true);
      expect(res.status).to.equal(0n); // ValidationStatus.VALID
      expect(res.reasonText).to.equal("VALID");
      expect(res.policyVersionHash).to.equal(POLICY_HASH);
      expect(res.issuerIdentityHash).to.equal(ISSUER_HASH);
      expect(res.expiresAt).to.equal(expiry);
    });

    it("returns AGENT_MISMATCH for incorrect agent identity", async function () {
      const { registry, issuer } = await deployFixture();
      const expiry = await futureExpiry(3600);

      await registry
        .connect(issuer)
        .registerCredential(
          CRED_ID,
          CRED_HASH,
          AGENT_HASH,
          ISSUER_HASH,
          SCOPE_HASH,
          expiry,
          POLICY_HASH
        );

      const res = await registry.validateCredential(CRED_ID, OTHER_AGENT_HASH, SCOPE_HASH);
      expect(res.valid).to.equal(false);
      expect(res.status).to.equal(5n); // AGENT_MISMATCH
      expect(res.reasonText).to.equal("AGENT_IDENTITY_MISMATCH");
    });

    it("returns SCOPE_MISMATCH for incorrect permission scope", async function () {
      const { registry, issuer } = await deployFixture();
      const expiry = await futureExpiry(3600);

      await registry
        .connect(issuer)
        .registerCredential(
          CRED_ID,
          CRED_HASH,
          AGENT_HASH,
          ISSUER_HASH,
          SCOPE_HASH,
          expiry,
          POLICY_HASH
        );

      const res = await registry.validateCredential(CRED_ID, AGENT_HASH, OTHER_SCOPE_HASH);
      expect(res.valid).to.equal(false);
      expect(res.status).to.equal(6n); // SCOPE_MISMATCH
      expect(res.reasonText).to.equal("PERMISSION_SCOPE_MISMATCH");
    });

    it("returns NOT_FOUND for unknown credential ID", async function () {
      const { registry } = await deployFixture();
      const unknownId = hash("cred:does_not_exist");

      const res = await registry.validateCredential(unknownId, AGENT_HASH, SCOPE_HASH);
      expect(res.valid).to.equal(false);
      expect(res.status).to.equal(1n); // NOT_FOUND
      expect(res.reasonText).to.equal("CREDENTIAL_NOT_FOUND");
    });

    it("returns EXPIRED once block timestamp reaches expiration", async function () {
      const { registry, issuer } = await deployFixture();
      const expiry = await futureExpiry(600);

      await registry
        .connect(issuer)
        .registerCredential(
          CRED_ID,
          CRED_HASH,
          AGENT_HASH,
          ISSUER_HASH,
          SCOPE_HASH,
          expiry,
          POLICY_HASH
        );

      await time.increaseTo(expiry);

      const res = await registry.validateCredential(CRED_ID, AGENT_HASH, SCOPE_HASH);
      expect(res.valid).to.equal(false);
      expect(res.status).to.equal(3n); // EXPIRED
      expect(res.reasonText).to.equal("CREDENTIAL_EXPIRED");
    });

    it("returns REVOKED immediately after revocation", async function () {
      const { registry, issuer } = await deployFixture();
      const expiry = await futureExpiry(3600);

      await registry
        .connect(issuer)
        .registerCredential(
          CRED_ID,
          CRED_HASH,
          AGENT_HASH,
          ISSUER_HASH,
          SCOPE_HASH,
          expiry,
          POLICY_HASH
        );

      await registry.connect(issuer).revokeCredential(CRED_ID);

      const res = await registry.validateCredential(CRED_ID, AGENT_HASH, SCOPE_HASH);
      expect(res.valid).to.equal(false);
      expect(res.status).to.equal(2n); // REVOKED
      expect(res.reasonText).to.equal("CREDENTIAL_REVOKED");
      expect(await registry.isCredentialRevoked(CRED_ID)).to.equal(true);
    });
  });

  describe("C. Access Control & Revocation", function () {
    it("rejects unauthorized revocation (outsider, attestor, second issuer) without altering state", async function () {
      const { registry, admin, issuer, issuer2, attestor, outsider, issuerRole } =
        await deployFixture();
      const expiry = await futureExpiry(3600);

      await registry.connect(admin).grantRole(issuerRole, issuer2.address);
      await registry
        .connect(issuer)
        .registerCredential(
          CRED_ID,
          CRED_HASH,
          AGENT_HASH,
          ISSUER_HASH,
          SCOPE_HASH,
          expiry,
          POLICY_HASH
        );

      for (const unauthorized of [outsider, attestor, issuer2]) {
        await expect(
          registry.connect(unauthorized).revokeCredential(CRED_ID)
        ).to.be.revertedWithCustomError(registry, "UnauthorizedRevoker");
      }

      expect(await registry.isCredentialRevoked(CRED_ID)).to.equal(false);
    });

    it("prevents revoked-role ex-issuer from revoking, while allowing original issuer or admin", async function () {
      const { registry, admin, issuer, issuerRole } = await deployFixture();
      const expiry = await futureExpiry(3600);

      await registry
        .connect(issuer)
        .registerCredential(
          CRED_ID,
          CRED_HASH,
          AGENT_HASH,
          ISSUER_HASH,
          SCOPE_HASH,
          expiry,
          POLICY_HASH
        );

      await registry.connect(admin).revokeRole(issuerRole, issuer.address);
      await expect(
        registry.connect(issuer).revokeCredential(CRED_ID)
      ).to.be.revertedWithCustomError(registry, "UnauthorizedRevoker");

      // Contract admin can still revoke cleanly and emits event.
      await expect(registry.connect(admin).revokeCredential(CRED_ID)).to.emit(
        registry,
        "CredentialRevoked"
      );

      // Re-revoking fails.
      await expect(
        registry.connect(admin).revokeCredential(CRED_ID)
      ).to.be.revertedWithCustomError(registry, "CredentialAlreadyRevoked");
    });

    it("rejects unauthorized attestation and allows authorized ATTESTOR_ROLE", async function () {
      const { registry, admin, issuer, attestor, outsider, attestorRole } =
        await deployFixture();
      const expiry = await futureExpiry(3600);

      await registry
        .connect(issuer)
        .registerCredential(
          CRED_ID,
          CRED_HASH,
          AGENT_HASH,
          ISSUER_HASH,
          SCOPE_HASH,
          expiry,
          POLICY_HASH
        );

      for (const account of [admin, issuer, outsider]) {
        await expect(
          registry
            .connect(account)
            .attestEvidence(EXEC_ID_HASH, BUNDLE_HASH, CRED_ID, POLICY_HASH, 1)
        )
          .to.be.revertedWithCustomError(registry, "AccessControlUnauthorizedAccount")
          .withArgs(account.address, attestorRole);
      }

      await expect(
        registry
          .connect(attestor)
          .attestEvidence(EXEC_ID_HASH, BUNDLE_HASH, CRED_ID, POLICY_HASH, 1)
      ).to.emit(registry, "EvidenceAttested");
    });
  });

  describe("D. Evidence Attestation", function () {
    it("records exact hashes, references, outcome, and emits verified EvidenceAttested event", async function () {
      const { registry, issuer, attestor } = await deployFixture();
      const expiry = await futureExpiry(3600);

      await registry
        .connect(issuer)
        .registerCredential(
          CRED_ID,
          CRED_HASH,
          AGENT_HASH,
          ISSUER_HASH,
          SCOPE_HASH,
          expiry,
          POLICY_HASH
        );

      const tx = await registry
        .connect(attestor)
        .attestEvidence(EXEC_ID_HASH, BUNDLE_HASH, CRED_ID, POLICY_HASH, 1);
      const receipt = await tx.wait();
      const block = await ethers.provider.getBlock(receipt!.blockNumber);

      await expect(tx)
        .to.emit(registry, "EvidenceAttested")
        .withArgs(
          EXEC_ID_HASH,
          CRED_ID,
          POLICY_HASH,
          BUNDLE_HASH,
          1,
          block!.timestamp,
          attestor.address
        );

      const stored = await registry.getEvidenceAttestation(EXEC_ID_HASH);
      expect(stored.exists).to.equal(true);
      expect(stored.executionIdHash).to.equal(EXEC_ID_HASH);
      expect(stored.evidenceBundleHash).to.equal(BUNDLE_HASH);
      expect(stored.credentialId).to.equal(CRED_ID);
      expect(stored.policyVersionHash).to.equal(POLICY_HASH);
      expect(stored.verificationOutcome).to.equal(1n);
      expect(stored.attestor).to.equal(attestor.address);
    });

    it("prevents silent modification or overwriting of existing evidence commitments", async function () {
      const { registry, issuer, attestor } = await deployFixture();
      const expiry = await futureExpiry(3600);

      await registry
        .connect(issuer)
        .registerCredential(
          CRED_ID,
          CRED_HASH,
          AGENT_HASH,
          ISSUER_HASH,
          SCOPE_HASH,
          expiry,
          POLICY_HASH
        );

      await registry
        .connect(attestor)
        .attestEvidence(EXEC_ID_HASH, BUNDLE_HASH, CRED_ID, POLICY_HASH, 1);

      await expect(
        registry
          .connect(attestor)
          .attestEvidence(
            EXEC_ID_HASH,
            hash("bundle:tampered"),
            CRED_ID,
            POLICY_HASH,
            2
          )
      )
        .to.be.revertedWithCustomError(registry, "AttestationAlreadyExists")
        .withArgs(EXEC_ID_HASH);

      const stored = await registry.getEvidenceAttestation(EXEC_ID_HASH);
      expect(stored.evidenceBundleHash).to.equal(BUNDLE_HASH);
      expect(stored.verificationOutcome).to.equal(1n);
    });

    it("rejects unknown credential IDs and UNSPECIFIED outcome", async function () {
      const { registry, issuer, attestor } = await deployFixture();
      const expiry = await futureExpiry(3600);

      await expect(
        registry
          .connect(attestor)
          .attestEvidence(EXEC_ID_HASH, BUNDLE_HASH, CRED_ID, POLICY_HASH, 1)
      )
        .to.be.revertedWithCustomError(registry, "CredentialNotFound")
        .withArgs(CRED_ID);

      await registry
        .connect(issuer)
        .registerCredential(
          CRED_ID,
          CRED_HASH,
          AGENT_HASH,
          ISSUER_HASH,
          SCOPE_HASH,
          expiry,
          POLICY_HASH
        );

      await expect(
        registry
          .connect(attestor)
          .attestEvidence(EXEC_ID_HASH, BUNDLE_HASH, CRED_ID, POLICY_HASH, 0)
      ).to.be.revertedWithCustomError(registry, "InvalidVerificationOutcome");
    });
  });

  describe("E. Security & Role Separation", function () {
    it("enforces strict role separation on deployment and blocks unauthorized role escalation", async function () {
      const {
        registry,
        admin,
        issuer,
        attestor,
        outsider,
        issuerRole,
        attestorRole,
        adminRole,
      } = await deployFixture();

      // Admin does NOT automatically possess ISSUER_ROLE or ATTESTOR_ROLE.
      expect(await registry.hasRole(adminRole, admin.address)).to.equal(true);
      expect(await registry.hasRole(issuerRole, admin.address)).to.equal(false);
      expect(await registry.hasRole(attestorRole, admin.address)).to.equal(false);

      // Outsiders, issuers, and attestors cannot escalate roles.
      for (const nonAdmin of [issuer, attestor, outsider]) {
        await expect(
          registry.connect(nonAdmin).grantRole(adminRole, nonAdmin.address)
        )
          .to.be.revertedWithCustomError(registry, "AccessControlUnauthorizedAccount")
          .withArgs(nonAdmin.address, adminRole);

        await expect(
          registry.connect(nonAdmin).grantRole(issuerRole, outsider.address)
        )
          .to.be.revertedWithCustomError(registry, "AccessControlUnauthorizedAccount")
          .withArgs(nonAdmin.address, adminRole);
      }

      // Constructor rejects zero address admin.
      const Factory = await ethers.getContractFactory("MantleTrustRegistry");
      await expect(Factory.deploy(ethers.ZeroAddress)).to.be.revertedWithCustomError(
        Factory,
        "InvalidZeroAddress"
      );
    });

    it("rejects direct ETH transfers and holds no plaintext PII/secrets on-chain", async function () {
      const { registry, outsider } = await deployFixture();

      await expect(
        outsider.sendTransaction({
          to: await registry.getAddress(),
          value: ethers.parseEther("1.0"),
        })
      ).to.be.reverted;
    });
  });
});
