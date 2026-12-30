import { isFiniteNumber, isRecord, isString } from "./guards.js";
import type {
  BuildLinkageClaimsInput,
  ExpectedLinkage,
  LinkageClaimField,
  LinkageClaims,
  LinkageJwsHeader,
  LinkageJwsResult,
  LinkageJwsVerifier,
  LinkageProofRequest,
} from "./types.js";

const LINKAGE_JWS_PATTERN = /ey[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/;

export const handlesMatch = (a: string, b: string): boolean =>
  a.trim().toLowerCase() === b.trim().toLowerCase();

const exactMatch = (a: string, b: string): boolean => a.trim() === b.trim();

const base64UrlEncodeUtf8 = (input: string): string => {
  const bytes = new TextEncoder().encode(input);
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
};

export const buildLinkageClaims = ({
  did,
  platform,
  handle,
  alg,
  kid,
  issuedAt,
}: BuildLinkageClaimsInput): LinkageProofRequest => {
  const claims: LinkageClaims = {
    iss: did,
    sub: did,
    platform,
    handle,
    iat: issuedAt,
  };
  const header: LinkageJwsHeader = { alg, kid };
  const signingInput = `${base64UrlEncodeUtf8(JSON.stringify(header))}.${base64UrlEncodeUtf8(JSON.stringify(claims))}`;
  return { claims, header, signingInput };
};

export const extractLinkageJws = (text: string): string | undefined =>
  LINKAGE_JWS_PATTERN.exec(text)?.[0];

export const isLinkageClaims = (value: unknown): value is LinkageClaims =>
  isRecord(value) &&
  isString(value.iss) &&
  isString(value.sub) &&
  isString(value.platform) &&
  isString(value.handle) &&
  isFiniteNumber(value.iat);

interface ClaimComparison {
  field: LinkageClaimField;
  expected: string;
  found: string;
  matches: (expected: string, found: string) => boolean;
}

export const verifyLinkageJws = async <JwsCause = unknown>(
  text: string,
  expected: ExpectedLinkage,
  verifyJws: LinkageJwsVerifier<JwsCause>,
): Promise<LinkageJwsResult<JwsCause>> => {
  const jws = extractLinkageJws(text);
  if (jws === undefined) return { kind: "no_signed_proof" };

  const verification = await verifyJws(jws);
  if (verification.kind === "invalid") {
    return { kind: "jws_signature_invalid", cause: verification.cause };
  }
  if (verification.kind === "unconfirmed") {
    return { kind: "jws_signature_unconfirmed", cause: verification.cause };
  }

  if (!isLinkageClaims(verification.claims)) {
    return { kind: "jws_malformed_claims" };
  }

  const claims = verification.claims;
  const comparisons: ClaimComparison[] = [
    {
      field: "iss",
      expected: expected.did,
      found: claims.iss,
      matches: exactMatch,
    },
    {
      field: "sub",
      expected: expected.did,
      found: claims.sub,
      matches: exactMatch,
    },
    {
      field: "platform",
      expected: expected.platform,
      found: claims.platform,
      matches: handlesMatch,
    },
    {
      field: "handle",
      expected: expected.handle,
      found: claims.handle,
      matches: handlesMatch,
    },
  ];

  const mismatch = comparisons.find(
    (comparison) => !comparison.matches(comparison.expected, comparison.found),
  );

  if (mismatch !== undefined) {
    return {
      kind: "jws_claim_mismatch",
      field: mismatch.field,
      expected: mismatch.expected,
      found: mismatch.found,
    };
  }

  return { kind: "verified", claims, jws };
};
