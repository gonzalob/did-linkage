import { describe, expect, it } from "vitest";
import {
  buildLinkageClaims,
  extractLinkageJws,
  handlesMatch,
  type LinkageJwsVerifier,
  verifyLinkageJws,
} from "../src/index.js";

const DID = "did:webvh:QmTestScid:example.com";
const KID = `${DID}#key-1`;

const fakeSignedJws = (signingInput: string): string =>
  `${signingInput}.c2lnbmF0dXJl`;

describe("handlesMatch", () => {
  it("matches case-insensitively with whitespace trimmed", () => {
    expect(handlesMatch("  Acme-Org ", "acme-org")).toBe(true);
    expect(handlesMatch("alice", "bob")).toBe(false);
  });
});

describe("buildLinkageClaims", () => {
  it("builds header, claims, and base64url signingInput", () => {
    const req = buildLinkageClaims({
      did: DID,
      platform: "github",
      handle: "acme-org",
      alg: "EdDSA",
      kid: KID,
      issuedAt: 1_700_000_000,
    });

    expect(req.header).toEqual({ alg: "EdDSA", kid: KID });
    expect(req.claims).toEqual({
      iss: DID,
      sub: DID,
      platform: "github",
      handle: "acme-org",
      iat: 1_700_000_000,
    });

    const [encodedHeader, encodedPayload] = req.signingInput.split(".");
    expect(encodedHeader).toBeDefined();
    expect(encodedPayload).toBeDefined();
    expect(
      JSON.parse(
        Buffer.from(encodedHeader ?? "", "base64url").toString("utf8"),
      ),
    ).toEqual(req.header);
    expect(
      JSON.parse(
        Buffer.from(encodedPayload ?? "", "base64url").toString("utf8"),
      ),
    ).toEqual(req.claims);
  });
});

describe("extractLinkageJws", () => {
  it("extracts an embedded compact JWS from surrounding prose", () => {
    const req = buildLinkageClaims({
      did: DID,
      platform: "github",
      handle: "alice",
      alg: "EdDSA",
      kid: KID,
      issuedAt: 1_700_000_000,
    });
    const jws = fakeSignedJws(req.signingInput);
    expect(extractLinkageJws(`Proof:\n${jws}\n-- end`)).toBe(jws);
  });

  it("returns undefined when no JWS is present", () => {
    expect(extractLinkageJws(`I am ${DID} on github`)).toBeUndefined();
  });
});

describe("verifyLinkageJws", () => {
  const expected = { did: DID, platform: "github" as const, handle: "Alice" };

  it("verifies valid claims with case-insensitive platform and handle", async () => {
    const req = buildLinkageClaims({
      did: DID,
      platform: "github",
      handle: "alice",
      alg: "EdDSA",
      kid: KID,
      issuedAt: 1_700_000_000,
    });
    const jws = fakeSignedJws(req.signingInput);
    const verify: LinkageJwsVerifier<string> = async () => ({
      kind: "verified",
      claims: req.claims,
    });

    expect(await verifyLinkageJws(jws, expected, verify)).toEqual({
      kind: "verified",
      claims: req.claims,
      jws,
    });
  });

  it("returns no_signed_proof when text has only plain DID", async () => {
    const verify: LinkageJwsVerifier<string> = async () => ({
      kind: "invalid",
      cause: "should not be called",
    });

    expect(
      await verifyLinkageJws(`Plain DID ${DID}`, expected, verify),
    ).toEqual({ kind: "no_signed_proof" });
  });

  it("propagates typed cause on invalid and unconfirmed signatures", async () => {
    const req = buildLinkageClaims({
      did: DID,
      platform: "github",
      handle: "alice",
      alg: "EdDSA",
      kid: KID,
      issuedAt: 1_700_000_000,
    });
    const jws = fakeSignedJws(req.signingInput);

    const invalidVerifier: LinkageJwsVerifier<"bad_sig"> = async () => ({
      kind: "invalid",
      cause: "bad_sig",
    });
    expect(await verifyLinkageJws(jws, expected, invalidVerifier)).toEqual({
      kind: "jws_signature_invalid",
      cause: "bad_sig",
    });

    const unconfirmedVerifier: LinkageJwsVerifier<
      "dns_timeout"
    > = async () => ({
      kind: "unconfirmed",
      cause: "dns_timeout",
    });
    expect(await verifyLinkageJws(jws, expected, unconfirmedVerifier)).toEqual({
      kind: "jws_signature_unconfirmed",
      cause: "dns_timeout",
    });
  });

  it("returns jws_malformed_claims when claims are incomplete", async () => {
    const req = buildLinkageClaims({
      did: DID,
      platform: "github",
      handle: "alice",
      alg: "EdDSA",
      kid: KID,
      issuedAt: 1_700_000_000,
    });
    const jws = fakeSignedJws(req.signingInput);
    const verify: LinkageJwsVerifier<string> = async () => ({
      kind: "verified",
      claims: { iss: DID, sub: DID },
    });

    expect(await verifyLinkageJws(jws, expected, verify)).toEqual({
      kind: "jws_malformed_claims",
    });
  });

  it.each([
    ["iss", { iss: "did:web:other.example" }],
    ["sub", { sub: "did:web:other.example" }],
    ["platform", { platform: "pgp" }],
    ["handle", { handle: "mallory" }],
  ] as const)("detects claim mismatch on %s", async (field, override) => {
    const req = buildLinkageClaims({
      did: DID,
      platform: "github",
      handle: "alice",
      alg: "EdDSA",
      kid: KID,
      issuedAt: 1_700_000_000,
    });
    const jws = fakeSignedJws(req.signingInput);
    const claims = { ...req.claims, ...override };
    const verify: LinkageJwsVerifier<string> = async () => ({
      kind: "verified",
      claims,
    });

    const result = await verifyLinkageJws(jws, expected, verify);
    expect(result.kind).toBe("jws_claim_mismatch");
    if (result.kind === "jws_claim_mismatch") {
      expect(result.field).toBe(field);
    }
  });
});
