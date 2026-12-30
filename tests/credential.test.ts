import { describe, expect, it } from "vitest";
import {
  buildLinkageClaims,
  isSocialProfileCredential,
  socialAccountOf,
  verifySocialCredentialEvidence,
} from "../src/index.js";

const DID = "did:webvh:QmTestScid:example.com";
const KID = `${DID}#key-1`;

const makeJws = (platform: "github" | "pgp", handle: string) => {
  const req = buildLinkageClaims({
    did: DID,
    platform,
    handle,
    alg: "EdDSA",
    kid: KID,
    issuedAt: 1_700_000_000,
  });
  return { claims: req.claims, jws: `${req.signingInput}.c2lnbmF0dXJl` };
};

describe("socialAccountOf & isSocialProfileCredential", () => {
  it("extracts account fields safely from untrusted objects", () => {
    expect(socialAccountOf(null)).toEqual({
      network: undefined,
      service: undefined,
      username: undefined,
      url: undefined,
    });

    expect(
      socialAccountOf({
        account: {
          network: "github",
          service: "https://github.com",
          username: "acme-org",
          url: "https://github.com/acme-org",
        },
      }),
    ).toEqual({
      network: "github",
      service: "https://github.com",
      username: "acme-org",
      url: "https://github.com/acme-org",
    });
  });

  it("detects SocialProfileCredential type", () => {
    expect(
      isSocialProfileCredential({
        type: ["VerifiableCredential", "SocialProfileCredential"],
      }),
    ).toBe(true);
    expect(
      isSocialProfileCredential({
        type: ["VerifiableCredential", "DomainLinkageCredential"],
      }),
    ).toBe(false);
  });
});

describe("verifySocialCredentialEvidence", () => {
  it("returns not_applicable for other credential types", async () => {
    const result = await verifySocialCredentialEvidence(
      { type: ["VerifiableCredential", "DomainLinkageCredential"] },
      DID,
      {
        read: async () => ({ kind: "ok", text: "" }),
        verifyJws: async () => ({ kind: "invalid", cause: "unused" }),
      },
    );
    expect(result).toEqual({ kind: "not_applicable" });
  });

  it("returns unsupported_platform for unknown networks such as twitter", async () => {
    const result = await verifySocialCredentialEvidence(
      {
        type: ["VerifiableCredential", "SocialProfileCredential"],
        credentialSubject: {
          account: { network: "twitter", username: "alice" },
        },
        evidence: [{ id: "https://twitter.com/alice/status/1" }],
      },
      DID,
      {
        read: async () => ({ kind: "ok", text: "" }),
        verifyJws: async () => ({ kind: "invalid", cause: "unused" }),
      },
    );
    expect(result).toEqual({
      kind: "unsupported_platform",
      platform: "twitter",
      handle: "alice",
    });
  });

  it("returns invalid_credential with subject_mismatch when credentialSubject.id differs from verifiedIssuerDid", async () => {
    const result = await verifySocialCredentialEvidence(
      {
        type: ["VerifiableCredential", "SocialProfileCredential"],
        credentialSubject: {
          id: "did:webvh:QmOther:other.example",
          account: { network: "github", username: "acme-org" },
        },
        evidence: [
          { id: "https://github.com/acme-org/.github/blob/main/did.txt" },
        ],
      },
      DID,
      {
        read: async () => ({ kind: "ok", text: "" }),
        verifyJws: async () => ({ kind: "invalid", cause: "unused" }),
      },
    );
    expect(result).toEqual({
      kind: "invalid_credential",
      reason: "subject_mismatch",
      platform: "github",
      handle: "acme-org",
    });
  });

  it("returns invalid_credential when pgp key url is missing", async () => {
    const result = await verifySocialCredentialEvidence(
      {
        type: ["VerifiableCredential", "SocialProfileCredential"],
        credentialSubject: {
          id: DID,
          account: { network: "pgp", username: "AABBCCDD" },
        },
        evidence: [{ id: "https://example.com/signatures/did.asc" }],
      },
      DID,
      {
        read: async () => ({ kind: "ok", text: "" }),
        verifyJws: async () => ({ kind: "invalid", cause: "unused" }),
      },
    );
    expect(result).toEqual({
      kind: "invalid_credential",
      reason: "missing_pgp_key_url",
      platform: "pgp",
      handle: "AABBCCDD",
    });
  });

  it("verifies multiple evidence entries on a single credential", async () => {
    const { claims, jws } = makeJws("github", "acme-org");
    const vc = {
      type: ["VerifiableCredential", "SocialProfileCredential"],
      credentialSubject: {
        id: DID,
        account: { network: "github", username: "acme-org" },
      },
      evidence: [
        { id: "https://github.com/acme-org/.github/blob/main/did.txt" },
        { id: "https://gist.github.com/acme-org/abc123" },
      ],
    };

    const result = await verifySocialCredentialEvidence(vc, DID, {
      read: async (url) =>
        url.startsWith("https://api.github.com/gists/")
          ? {
              kind: "ok",
              text: JSON.stringify({
                owner: { login: "acme-org" },
                files: { "did.txt": { content: jws } },
              }),
            }
          : { kind: "ok", text: jws },
      verifyJws: async () => ({ kind: "verified", claims }),
    });

    expect(result).toEqual({
      kind: "verified",
      platform: "github",
      handle: "acme-org",
      evidences: [
        {
          evidenceUrl: "https://github.com/acme-org/.github/blob/main/did.txt",
          claims,
          jws,
        },
        {
          evidenceUrl: "https://gist.github.com/acme-org/abc123",
          claims,
          jws,
        },
      ],
    });
  });
});
