import { describe, expect, it } from "vitest";
import {
  buildLinkageClaims,
  type LinkageJwsVerifier,
  verifySocialProof,
} from "../src/index.js";

const DID = "did:webvh:QmTestScid:example.com";
const KID = `${DID}#key-1`;

const signedJwsFor = (platform: "github" | "pgp", handle: string) => {
  const req = buildLinkageClaims({
    did: DID,
    platform,
    handle,
    alg: "EdDSA",
    kid: KID,
    issuedAt: 1_700_000_000,
  });
  return {
    claims: req.claims,
    jws: `${req.signingInput}.c2lnbmF0dXJl`,
  };
};

describe("verifySocialProof (GitHub)", () => {
  it("verifies a GitHub repo file proof with case-insensitive owner matching", async () => {
    const { claims, jws } = signedJwsFor("github", "acme-org");
    const verifyJws: LinkageJwsVerifier<string> = async () => ({
      kind: "verified",
      claims,
    });

    const result = await verifySocialProof(
      {
        platform: "github",
        did: DID,
        handle: "Acme-Org",
        evidenceUrl: "https://github.com/acme-org/.github/blob/main/did.txt",
      },
      {
        read: async () => ({ kind: "ok", text: jws }),
        verifyJws,
      },
    );

    expect(result).toEqual({ kind: "verified", claims, jws });
  });

  it("rejects owner mismatch before JWS verification", async () => {
    const { claims, jws } = signedJwsFor("github", "alice");
    const result = await verifySocialProof(
      {
        platform: "github",
        did: DID,
        handle: "alice",
        evidenceUrl: "https://github.com/mallory/repo/blob/main/did.txt",
      },
      {
        read: async () => ({ kind: "ok", text: jws }),
        verifyJws: async () => ({ kind: "verified", claims }),
      },
    );

    expect(result).toEqual({
      kind: "owner_mismatch",
      expected: "alice",
      found: "mallory",
    });
  });

  it("rejects plain DID without signed JWS (no unsigned fallback)", async () => {
    const result = await verifySocialProof(
      {
        platform: "github",
        did: DID,
        handle: "alice",
        evidenceUrl: "https://github.com/alice/repo/blob/main/did.txt",
      },
      {
        read: async () => ({ kind: "ok", text: `My DID is ${DID}` }),
        verifyJws: async () => ({ kind: "invalid", cause: "unused" }),
      },
    );

    expect(result).toEqual({ kind: "no_signed_proof" });
  });
});

describe("verifySocialProof (PGP)", () => {
  const FPR = "AABBCCDDEEFF00112233445566778899AABBCCDD";
  const EVIDENCE_URL = "https://example.com/signatures/did.asc";
  const KEY_URL = "https://example.com/.well-known/pgp-key.txt";

  it("verifies a PGP clearsigned proof with case-insensitive fingerprint", async () => {
    const { claims, jws } = signedJwsFor("pgp", FPR);

    const result = await verifySocialProof(
      {
        platform: "pgp",
        did: DID,
        handle: FPR.toLowerCase(),
        evidenceUrl: EVIDENCE_URL,
        profileUrl: KEY_URL,
      },
      {
        read: async (url) => ({
          kind: "ok",
          text: url === EVIDENCE_URL ? "CLEARSIGNED" : "ARMORED_KEY",
        }),
        verifyClearsigned: async () => ({
          kind: "verified",
          text: jws,
          signerFingerprint: FPR,
        }),
        verifyJws: async () => ({ kind: "verified", claims }),
      },
    );

    expect(result).toEqual({ kind: "verified", claims, jws });
  });

  it("returns pgp_verifier_missing when verifyClearsigned is omitted", async () => {
    const result = await verifySocialProof(
      {
        platform: "pgp",
        did: DID,
        handle: FPR,
        evidenceUrl: EVIDENCE_URL,
        profileUrl: KEY_URL,
      },
      {
        read: async () => ({ kind: "ok", text: "" }),
        verifyJws: async () => ({ kind: "invalid", cause: "unused" }),
      },
    );

    expect(result).toEqual({ kind: "pgp_verifier_missing" });
  });

  it("distinguishes evidence fetch failure from pgp_key fetch failure", async () => {
    const result = await verifySocialProof(
      {
        platform: "pgp",
        did: DID,
        handle: FPR,
        evidenceUrl: EVIDENCE_URL,
        profileUrl: KEY_URL,
      },
      {
        read: async (url) =>
          url === EVIDENCE_URL
            ? { kind: "ok", text: "CLEARSIGNED" }
            : { kind: "failed", cause: 404 },
        verifyClearsigned: async () => ({
          kind: "invalid",
          cause: "unused",
        }),
        verifyJws: async () => ({ kind: "invalid", cause: "unused" }),
      },
    );

    expect(result).toEqual({
      kind: "fetch_failed",
      url: KEY_URL,
      role: "pgp_key",
      cause: 404,
    });
  });

  it("returns pgp_key_mismatch when signer fingerprint differs", async () => {
    const result = await verifySocialProof(
      {
        platform: "pgp",
        did: DID,
        handle: FPR,
        evidenceUrl: EVIDENCE_URL,
        profileUrl: KEY_URL,
      },
      {
        read: async () => ({ kind: "ok", text: "data" }),
        verifyClearsigned: async () => ({
          kind: "verified",
          text: "payload",
          signerFingerprint: "0000000000000000000000000000000000000000",
        }),
        verifyJws: async () => ({ kind: "invalid", cause: "unused" }),
      },
    );

    expect(result).toEqual({
      kind: "pgp_key_mismatch",
      expected: FPR,
      found: "0000000000000000000000000000000000000000",
    });
  });
});
