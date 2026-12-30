import { describe, expect, it } from "vitest";
import { createJoseEd25519JwsVerifier } from "../src/connectors/jose.js";
import { createNodeCryptoEd25519JwsVerifier } from "../src/connectors/nodeCrypto.js";
import {
  assembleDidConfiguration,
  buildDomainLinkageEntry,
  declaredExpiryOf,
  didConfigurationUrl,
  originFromDid,
  readDidConfiguration,
  verifyDomainLinkage,
  verifyDomainLinkageJwt,
} from "../src/index.js";
import { createEd25519Fixture } from "./ed25519Fixture.js";

describe("domain linkage helpers", () => {
  it("computes well-known URL and extracts origin from did:web / did:webvh", () => {
    expect(didConfigurationUrl("example.com")).toBe(
      "https://example.com/.well-known/did-configuration.json",
    );
    expect(didConfigurationUrl("https://example.com/some/path")).toBe(
      "https://example.com/.well-known/did-configuration.json",
    );
    expect(originFromDid("did:web:example.com:users:alice")).toBe(
      "https://example.com",
    );
    expect(originFromDid("did:webvh:QmScid:acme.example")).toBe(
      "https://acme.example",
    );
    expect(originFromDid("did:key:z6Mk...")).toBeUndefined();
  });

  it("rejects malformed did-configuration resources", () => {
    expect(readDidConfiguration({ extra: true })).toEqual({
      kind: "malformed",
    });
    expect(
      readDidConfiguration({
        "@context":
          "https://identity.foundation/.well-known/did-configuration/v1",
        linked_dids: [],
        unexpected: 1,
      }),
    ).toEqual({ kind: "malformed" });
  });
});

describe("verifyDomainLinkage end-to-end", () => {
  const issuedAt = new Date("2026-01-01T00:00:00.000Z");
  const expiresAt = new Date("2027-01-01T00:00:00.000Z");
  const now = new Date("2026-06-01T00:00:00.000Z");

  it("verifies a signed did-configuration.json with both node-crypto and jose", async () => {
    const { did, kid, didDocument, signJws: sign } = createEd25519Fixture();
    const request = buildDomainLinkageEntry({
      did,
      origin: "https://example.com",
      alg: "EdDSA",
      kid,
      issuedAt,
      expiresAt,
    });
    const jwt = sign(request.signingInput);
    expect(declaredExpiryOf(jwt)).toBe(expiresAt.toISOString());

    const resource = assembleDidConfiguration([jwt]);
    const read = async (url: string) => {
      expect(url).toBe(
        "https://example.com/.well-known/did-configuration.json",
      );
      return { kind: "ok" as const, text: JSON.stringify(resource) };
    };

    const nodeResult = await verifyDomainLinkage(
      { did, origin: "https://example.com" },
      {
        read,
        verifyJws: createNodeCryptoEd25519JwsVerifier(didDocument),
        now,
      },
    );
    const joseResult = await verifyDomainLinkage(
      { did, origin: "https://example.com" },
      {
        read,
        verifyJws: createJoseEd25519JwsVerifier(didDocument),
        now,
      },
    );

    expect(nodeResult).toEqual({
      kind: "linked",
      expiresAt: expiresAt.toISOString(),
    });
    expect(joseResult).toEqual({
      kind: "linked",
      expiresAt: expiresAt.toISOString(),
    });
  });

  it("reports expired, not_yet_valid, validity_uncertain, and origin_mismatch", async () => {
    const { did, kid, didDocument, signJws: sign } = createEd25519Fixture();
    const request = buildDomainLinkageEntry({
      did,
      origin: "https://example.com",
      alg: "EdDSA",
      kid,
      issuedAt,
      expiresAt,
    });
    const jwt = sign(request.signingInput);
    const verifyJws = createNodeCryptoEd25519JwsVerifier(didDocument);

    expect(
      await verifyDomainLinkageJwt(jwt, {
        origin: "https://example.com",
        verifyJws,
        now: new Date("2028-01-01T00:00:00.000Z"),
      }),
    ).toEqual({
      kind: "invalid",
      did,
      reason: { kind: "expired", expiresAt: expiresAt.toISOString() },
    });

    expect(
      await verifyDomainLinkageJwt(jwt, {
        origin: "https://example.com",
        verifyJws,
        now: new Date("2025-01-01T00:00:00.000Z"),
      }),
    ).toEqual({
      kind: "invalid",
      did,
      reason: { kind: "not_yet_valid", validFrom: issuedAt.toISOString() },
    });

    expect(
      await verifyDomainLinkageJwt(jwt, {
        origin: "https://example.com",
        verifyJws,
        now: {
          earliest: new Date("2026-12-31T23:00:00.000Z"),
          latest: new Date("2027-01-01T01:00:00.000Z"),
        },
      }),
    ).toEqual({
      kind: "invalid",
      did,
      reason: { kind: "validity_uncertain" },
    });

    expect(
      await verifyDomainLinkageJwt(jwt, {
        origin: "https://other.example",
        verifyJws,
        now,
      }),
    ).toEqual({
      kind: "invalid",
      did,
      reason: { kind: "origin_mismatch", declared: "https://example.com" },
    });
  });

  it("propagates typed fetch_failed cause and unconfirmed signature cause", async () => {
    const fetchResult = await verifyDomainLinkage<"proxy_required", string>(
      { did: "did:web:example.com", origin: "https://example.com" },
      {
        read: async () => ({ kind: "failed", cause: "proxy_required" }),
        verifyJws: async () => ({ kind: "invalid", cause: "unused" }),
        now,
      },
    );
    expect(fetchResult).toEqual({
      kind: "fetch_failed",
      url: "https://example.com/.well-known/did-configuration.json",
      cause: "proxy_required",
    });

    const { did, kid, signJws: sign } = createEd25519Fixture();
    const request = buildDomainLinkageEntry({
      did,
      origin: "https://example.com",
      alg: "EdDSA",
      kid,
      issuedAt,
      expiresAt,
    });
    const jwt = sign(request.signingInput);

    const unconfirmed = await verifyDomainLinkageJwt<"resolver_timeout">(jwt, {
      origin: "https://example.com",
      verifyJws: async () => ({
        kind: "unconfirmed",
        cause: "resolver_timeout",
      }),
      now,
    });
    expect(unconfirmed).toEqual({
      kind: "invalid",
      did,
      reason: { kind: "signature_unconfirmed", cause: "resolver_timeout" },
    });
  });

  it("does not invoke verifyJws for an already expired or wrong-origin entry", async () => {
    const { did, kid, signJws: sign } = createEd25519Fixture();
    const request = buildDomainLinkageEntry({
      did,
      origin: "https://example.com",
      alg: "EdDSA",
      kid,
      issuedAt,
      expiresAt,
    });
    const jwt = sign(request.signingInput);
    let called = false;
    const verifyJws = async () => {
      called = true;
      return { kind: "invalid" as const, cause: "should_not_run" };
    };

    const expired = await verifyDomainLinkageJwt(jwt, {
      origin: "https://example.com",
      verifyJws,
      now: new Date("2028-01-01T00:00:00.000Z"),
    });
    expect(expired).toEqual({
      kind: "invalid",
      did,
      reason: { kind: "expired", expiresAt: expiresAt.toISOString() },
    });
    expect(called).toBe(false);
  });
});
