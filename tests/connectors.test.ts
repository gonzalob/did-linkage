import { readFileSync } from "node:fs";
import path from "node:path";
import * as openpgp from "openpgp";
import { describe, expect, it } from "vitest";
import type { Ed25519DidDocument } from "../src/connectors/ed25519Multikey.js";
import { createJoseEd25519JwsVerifier } from "../src/connectors/jose.js";
import { createNodeCryptoEd25519JwsVerifier } from "../src/connectors/nodeCrypto.js";
import { createOpenPgpClearsignedVerifier } from "../src/connectors/openpgp.js";
import {
  assembleDidConfiguration,
  buildDomainLinkageEntry,
  buildLinkageClaims,
  type ClearsignedVerifier,
  type LinkageJwsVerifier,
  verifyDomainLinkage,
  verifySocialProof,
} from "../src/index.js";
import { createEd25519Fixture } from "./ed25519Fixture.js";

interface JwsConnectorEntry {
  name: string;
  createVerifier: (didDocument: Ed25519DidDocument) => LinkageJwsVerifier;
}

const JWS_CONNECTORS: readonly JwsConnectorEntry[] = [
  {
    name: "node-crypto",
    createVerifier: createNodeCryptoEd25519JwsVerifier,
  },
  {
    name: "jose",
    createVerifier: createJoseEd25519JwsVerifier,
  },
];

interface ClearsignedConnectorEntry {
  name: string;
  createVerifier: () => ClearsignedVerifier;
}

const CLEARSIGNED_CONNECTORS: readonly ClearsignedConnectorEntry[] = [
  {
    name: "openpgp",
    createVerifier: createOpenPgpClearsignedVerifier,
  },
];

describe.each(JWS_CONNECTORS)(
  "Ed25519 JWS connector: $name",
  ({ createVerifier }) => {
    it("verifies a signed GitHub proof end-to-end", async () => {
      const { did, kid, didDocument, signJws } = createEd25519Fixture();
      const request = buildLinkageClaims({
        did,
        platform: "github",
        handle: "acme-org",
        alg: "EdDSA",
        kid,
        issuedAt: 1_700_000_000,
      });
      const jws = signJws(request.signingInput);

      const result = await verifySocialProof(
        {
          platform: "github",
          did,
          handle: "acme-org",
          evidenceUrl: "https://github.com/acme-org/.github/blob/main/did.txt",
        },
        {
          read: async () => ({ kind: "ok", text: jws }),
          verifyJws: createVerifier(didDocument),
        },
      );

      expect(result).toEqual({
        kind: "verified",
        claims: request.claims,
        jws,
      });
    });

    it("verifies a signed Domain Linkage configuration end-to-end", async () => {
      const { did, kid, didDocument, signJws } = createEd25519Fixture();
      const issuedAt = new Date("2026-01-01T00:00:00.000Z");
      const expiresAt = new Date("2027-01-01T00:00:00.000Z");
      const request = buildDomainLinkageEntry({
        did,
        origin: "https://example.com",
        alg: "EdDSA",
        kid,
        issuedAt,
        expiresAt,
      });
      const resource = assembleDidConfiguration([
        signJws(request.signingInput),
      ]);

      const result = await verifyDomainLinkage(
        { did, origin: "https://example.com" },
        {
          read: async () => ({ kind: "ok", text: JSON.stringify(resource) }),
          verifyJws: createVerifier(didDocument),
          now: new Date("2026-06-01T00:00:00.000Z"),
        },
      );

      expect(result).toEqual({
        kind: "linked",
        expiresAt: expiresAt.toISOString(),
      });
    });

    it("rejects tampered signatures", async () => {
      const { did, kid, didDocument, signJws } = createEd25519Fixture();
      const request = buildLinkageClaims({
        did,
        platform: "github",
        handle: "acme-org",
        alg: "EdDSA",
        kid,
        issuedAt: 1_700_000_000,
      });
      const jws = signJws(request.signingInput);
      const tampered = `${jws.slice(0, -4)}AAAA`;

      const result = await createVerifier(didDocument)(tampered);
      expect(result.kind).toBe("invalid");
    });

    it("rejects keys not authorized in assertionMethod", async () => {
      const { did, kid, didDocument, signJws } = createEd25519Fixture();
      const unauthorizedDoc = { ...didDocument, assertionMethod: [] };
      const request = buildLinkageClaims({
        did,
        platform: "github",
        handle: "acme-org",
        alg: "EdDSA",
        kid,
        issuedAt: 1_700_000_000,
      });
      const jws = signJws(request.signingInput);

      expect(await createVerifier(unauthorizedDoc)(jws)).toEqual({
        kind: "invalid",
        cause: { kind: "unauthorized_key", kid },
      });
    });

    it("rejects malformed JWS strings", async () => {
      const { didDocument } = createEd25519Fixture();
      const result = await createVerifier(didDocument)("not-a-jws");
      expect(result.kind).toBe("invalid");
    });
  },
);

describe.each(
  CLEARSIGNED_CONNECTORS.flatMap((pgp) =>
    JWS_CONNECTORS.map((jws) => ({
      label: `${pgp.name} + ${jws.name}`,
      createClearsignedVerifier: pgp.createVerifier,
      createJwsVerifier: jws.createVerifier,
    })),
  ),
)(
  "PGP clearsigned connector matrix: $label",
  ({ createClearsignedVerifier, createJwsVerifier }) => {
    it("verifies a real clearsigned PGP proof end-to-end", async () => {
      const { did, kid, didDocument, signJws } = createEd25519Fixture();
      const pgpKey = await openpgp.generateKey({
        type: "ecc",
        curve: "ed25519Legacy",
        userIDs: [{ name: "Test Maintainer", email: "test@example.com" }],
      });

      const parsedPubKey = await openpgp.readKey({
        armoredKey: pgpKey.publicKey,
      });
      const fingerprint = parsedPubKey.getFingerprint().toUpperCase();

      const request = buildLinkageClaims({
        did,
        platform: "pgp",
        handle: fingerprint,
        alg: "EdDSA",
        kid,
        issuedAt: 1_700_000_000,
      });
      const jws = signJws(request.signingInput);

      const parsedPrivKey = await openpgp.readPrivateKey({
        armoredKey: pgpKey.privateKey,
      });
      const clearsigned = await openpgp.sign({
        message: await openpgp.createCleartextMessage({ text: jws }),
        signingKeys: parsedPrivKey,
      });

      const evidenceUrl = "https://example.com/signatures/did.asc";
      const profileUrl = "https://example.com/.well-known/pgp-key.txt";
      const read = async (url: string) => ({
        kind: "ok" as const,
        text: url === evidenceUrl ? clearsigned : pgpKey.publicKey,
      });

      const result = await verifySocialProof(
        {
          platform: "pgp",
          did,
          handle: fingerprint.toLowerCase(),
          evidenceUrl,
          profileUrl,
        },
        {
          read,
          verifyJws: createJwsVerifier(didDocument),
          verifyClearsigned: createClearsignedVerifier(),
        },
      );

      expect(result).toEqual({
        kind: "verified",
        claims: request.claims,
        jws,
      });
    });
  },
);

describe("static JSON-LD context", () => {
  it("ships a valid contexts/social-v1.json", () => {
    const staticJson = JSON.parse(
      readFileSync(
        path.join(import.meta.dirname, "..", "contexts", "social-v1.json"),
        "utf8",
      ),
    ) as { "@context": Record<string, unknown> };
    expect(staticJson["@context"].social).toBe(
      "https://w3id.org/people/gonzalob/social#",
    );
    expect(staticJson["@context"].SocialProfileCredential).toBe(
      "social:SocialProfileCredential",
    );
  });
});
