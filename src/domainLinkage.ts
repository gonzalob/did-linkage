import {
  isFiniteNumber,
  isRecord,
  isString,
  tryParseJson,
  tryParseUrl,
} from "./guards.js";
import type {
  EvidenceReader,
  LinkageCauses,
  LinkageJwsVerifier,
} from "./types.js";

const DID_CONFIGURATION_PATH = "/.well-known/did-configuration.json";
const CREDENTIALS_V1_CONTEXT = "https://www.w3.org/2018/credentials/v1";

export const DID_CONFIGURATION_CONTEXT =
  "https://identity.foundation/.well-known/did-configuration/v1";

const DOMAIN_LINKAGE_CREDENTIAL_TYPE = "DomainLinkageCredential";

export interface DomainLinkageCredential {
  "@context": readonly [string, string] | readonly string[];
  type: readonly string[];
  issuer: string;
  issuanceDate: string;
  expirationDate: string;
  credentialSubject: {
    id: string;
    origin: string;
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

export interface DidConfigurationResource {
  "@context": string;
  linked_dids: string[];
}

export interface ClockWindow {
  earliest: Date;
  latest: Date;
}

export type DomainLinkageEntryFailure<JwsCause = unknown> =
  | { kind: "unsupported_proof_format" }
  | { kind: "signature_invalid"; cause: JwsCause }
  | { kind: "signature_unconfirmed"; cause: JwsCause }
  | { kind: "malformed_credential" }
  | { kind: "wrong_credential_type" }
  | { kind: "subject_mismatch"; issuer: string; subject: string }
  | { kind: "origin_mismatch"; declared: string }
  | { kind: "identifier_present" }
  | { kind: "dates_missing" }
  | { kind: "expired"; expiresAt: string }
  | { kind: "not_yet_valid"; validFrom: string }
  | { kind: "validity_uncertain" }
  | { kind: "dates_inconsistent" };

export type DomainLinkageEntry<JwsCause = unknown> =
  | { kind: "valid"; did: string; expiresAt: string }
  | {
      kind: "invalid";
      did: string | undefined;
      reason: DomainLinkageEntryFailure<JwsCause>;
    };

export type DomainLinkageResourceOutcome<JwsCause = unknown> =
  | { kind: "linked"; expiresAt: string }
  | { kind: "issuer_not_listed" }
  | { kind: "entry_invalid"; reason: DomainLinkageEntryFailure<JwsCause> }
  | { kind: "malformed_resource" };

export type DomainLinkageResult<
  C extends Pick<LinkageCauses, "read" | "jws"> = LinkageCauses,
> =
  | DomainLinkageResourceOutcome<C["jws"]>
  | { kind: "invalid_origin"; origin: string }
  | { kind: "fetch_failed"; url: string; cause: C["read"] };

export type PublishedLinkageEntry =
  | { kind: "supported"; jwt: string; did: string | undefined }
  | { kind: "unsupported"; did: string | undefined };

export type DidConfigurationReading =
  | { kind: "published"; entries: PublishedLinkageEntry[] }
  | { kind: "malformed" };

export interface DomainLinkageVerifyDeps<JwsCause = unknown> {
  origin: string;
  verifyJws: LinkageJwsVerifier<JwsCause>;
  now: Date | ClockWindow;
}

export interface DomainLinkageRequestInput {
  did: string;
  origin: string;
  alg: string;
  kid: string;
  issuedAt: Date;
  expiresAt: Date;
}

export interface DomainLinkageRequest {
  credential: DomainLinkageCredential;
  signingInput: string;
}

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

const base64UrlDecodeUtf8 = (encoded: string): string | undefined => {
  const normalized = encoded.replace(/-/g, "+").replace(/_/g, "/");
  const padding =
    normalized.length % 4 === 0 ? "" : "=".repeat(4 - (normalized.length % 4));
  try {
    const binary = atob(`${normalized}${padding}`);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder().decode(bytes);
  } catch {
    return undefined;
  }
};

const jwtPayloadOf = (jwt: string): unknown => {
  const parts = jwt.split(".");
  if (parts.length !== 3 || parts[1] === undefined) return undefined;
  const decoded = base64UrlDecodeUtf8(parts[1]);
  if (decoded === undefined) return undefined;
  try {
    return JSON.parse(decoded);
  } catch {
    return undefined;
  }
};

const canonicalOrigin = (value: string): string | undefined => {
  const withScheme = /^https?:\/\//.test(value) ? value : `https://${value}`;
  return tryParseUrl(withScheme)?.origin;
};

const sameOrigin = (declared: string, expected: string): boolean => {
  const left = canonicalOrigin(declared);
  return left !== undefined && left === canonicalOrigin(expected);
};

export const didConfigurationUrl = (origin: string): string | undefined => {
  const canonical = canonicalOrigin(origin);
  return canonical !== undefined
    ? `${canonical}${DID_CONFIGURATION_PATH}`
    : undefined;
};

const WEB_METHOD_DOMAIN_INDEX: Record<string, number> = {
  web: 2,
  webvh: 3,
};

export const originFromDid = (did: string): string | undefined => {
  const parts = did.trim().split(":");
  const domainIndex = WEB_METHOD_DOMAIN_INDEX[parts[1] ?? ""];
  if (domainIndex === undefined) return undefined;
  const domain = parts[domainIndex];
  if (domain === undefined) return undefined;
  try {
    return canonicalOrigin(decodeURIComponent(domain));
  } catch {
    return undefined;
  }
};

const unixSeconds = (date: Date): number => Math.floor(date.getTime() / 1000);

const unixSecondsOfIso = (iso: string): number =>
  Math.floor(Date.parse(iso) / 1000);

const toClockWindow = (now: Date | ClockWindow): ClockWindow =>
  now instanceof Date ? { earliest: now, latest: now } : now;

interface ParsedJwtPayload {
  iss: string;
  sub: string;
  exp: number | undefined;
  nbf: number | undefined;
  vc: {
    type: string[];
    issuer: string;
    issuanceDate: string | undefined;
    expirationDate: string | undefined;
    hasId: boolean;
    credentialSubject: {
      id: string;
      origin: string;
    };
  };
}

const parseJwtPayload = (raw: unknown): ParsedJwtPayload | undefined => {
  if (!isRecord(raw)) return undefined;
  if (!isString(raw.iss) || !isString(raw.sub)) return undefined;
  if (raw.exp !== undefined && !isFiniteNumber(raw.exp)) return undefined;
  if (raw.nbf !== undefined && !isFiniteNumber(raw.nbf)) return undefined;

  const vc = raw.vc;
  if (!isRecord(vc)) return undefined;
  if (!Array.isArray(vc.type) || !vc.type.every(isString)) return undefined;
  if (!isString(vc.issuer)) return undefined;
  if (vc.issuanceDate !== undefined && !isString(vc.issuanceDate)) {
    return undefined;
  }
  if (vc.expirationDate !== undefined && !isString(vc.expirationDate)) {
    return undefined;
  }

  const subject = vc.credentialSubject;
  if (!isRecord(subject)) return undefined;
  if (!isString(subject.id) || !isString(subject.origin)) return undefined;

  return {
    iss: raw.iss,
    sub: raw.sub,
    exp: raw.exp,
    nbf: raw.nbf,
    vc: {
      type: vc.type,
      issuer: vc.issuer,
      issuanceDate: vc.issuanceDate,
      expirationDate: vc.expirationDate,
      hasId: "id" in vc,
      credentialSubject: {
        id: subject.id,
        origin: subject.origin,
      },
    },
  };
};

const invalid = <JwsCause>(
  did: string | undefined,
  reason: DomainLinkageEntryFailure<JwsCause>,
): DomainLinkageEntry<JwsCause> => ({ kind: "invalid", did, reason });

const datesDisagree = (
  payload: ParsedJwtPayload,
  issuanceDate: string,
  expirationDate: string,
): boolean => {
  if (
    payload.exp !== undefined &&
    payload.exp !== unixSecondsOfIso(expirationDate)
  ) {
    return true;
  }
  return (
    payload.nbf !== undefined && payload.nbf !== unixSecondsOfIso(issuanceDate)
  );
};

const checkCredentialClaims = <JwsCause>(
  payload: ParsedJwtPayload,
  origin: string,
  window: ClockWindow,
): DomainLinkageEntry<JwsCause> => {
  const { iss, sub, vc } = payload;

  if (!vc.type.includes(DOMAIN_LINKAGE_CREDENTIAL_TYPE)) {
    return invalid(iss, { kind: "wrong_credential_type" });
  }
  if (iss !== sub || iss !== vc.issuer || iss !== vc.credentialSubject.id) {
    return invalid(iss, {
      kind: "subject_mismatch",
      issuer: iss,
      subject: sub,
    });
  }
  if (vc.hasId) {
    return invalid(iss, { kind: "identifier_present" });
  }

  const { issuanceDate, expirationDate } = vc;
  if (issuanceDate === undefined || expirationDate === undefined) {
    return invalid(iss, { kind: "dates_missing" });
  }
  const validFromMs = Date.parse(issuanceDate);
  const validUntilMs = Date.parse(expirationDate);
  if (Number.isNaN(validFromMs) || Number.isNaN(validUntilMs)) {
    return invalid(iss, { kind: "dates_missing" });
  }

  if (!sameOrigin(vc.credentialSubject.origin, origin)) {
    return invalid(iss, {
      kind: "origin_mismatch",
      declared: vc.credentialSubject.origin,
    });
  }
  if (datesDisagree(payload, issuanceDate, expirationDate)) {
    return invalid(iss, { kind: "dates_inconsistent" });
  }

  const earliestMs = window.earliest.getTime();
  const latestMs = window.latest.getTime();

  if (validUntilMs <= earliestMs) {
    return invalid(iss, { kind: "expired", expiresAt: expirationDate });
  }
  if (validFromMs > latestMs) {
    return invalid(iss, { kind: "not_yet_valid", validFrom: issuanceDate });
  }
  if (validUntilMs <= latestMs || validFromMs > earliestMs) {
    return invalid(iss, { kind: "validity_uncertain" });
  }

  return { kind: "valid", did: iss, expiresAt: expirationDate };
};

export const linkedDidOf = (entry: unknown): string | undefined => {
  if (isRecord(entry)) {
    return isString(entry.issuer) ? entry.issuer : undefined;
  }
  if (!isString(entry)) return undefined;
  const payload = jwtPayloadOf(entry);
  return isRecord(payload) && isString(payload.iss) ? payload.iss : undefined;
};

export const declaredExpiryOf = (jwt: string): string | undefined =>
  parseJwtPayload(jwtPayloadOf(jwt))?.vc.expirationDate;

export const readDidConfiguration = (
  resource: unknown,
): DidConfigurationReading => {
  if (!isRecord(resource)) return { kind: "malformed" };
  const keys = Object.keys(resource);
  if (keys.some((key) => key !== "@context" && key !== "linked_dids")) {
    return { kind: "malformed" };
  }
  const context = resource["@context"];
  if (!isString(context) && !Array.isArray(context)) {
    return { kind: "malformed" };
  }
  if (!Array.isArray(resource.linked_dids)) {
    return { kind: "malformed" };
  }

  const entries: PublishedLinkageEntry[] = resource.linked_dids.map((entry) =>
    isString(entry)
      ? { kind: "supported", jwt: entry, did: linkedDidOf(entry) }
      : { kind: "unsupported", did: linkedDidOf(entry) },
  );

  return { kind: "published", entries };
};

export const verifyDomainLinkageJwt = async <JwsCause = unknown>(
  jwt: string,
  { origin, verifyJws, now }: DomainLinkageVerifyDeps<JwsCause>,
): Promise<DomainLinkageEntry<JwsCause>> => {
  const window = toClockWindow(now);
  const declared = parseJwtPayload(jwtPayloadOf(jwt));
  if (declared === undefined) {
    return invalid(linkedDidOf(jwt), { kind: "malformed_credential" });
  }

  const precheck = checkCredentialClaims<JwsCause>(declared, origin, window);
  if (precheck.kind === "invalid") return precheck;

  const verification = await verifyJws(jwt);
  if (verification.kind === "invalid") {
    return invalid(declared.iss, {
      kind: "signature_invalid",
      cause: verification.cause,
    });
  }
  if (verification.kind === "unconfirmed") {
    return invalid(declared.iss, {
      kind: "signature_unconfirmed",
      cause: verification.cause,
    });
  }

  const verifiedPayload = parseJwtPayload(verification.claims);
  if (verifiedPayload === undefined) {
    return invalid(declared.iss, { kind: "malformed_credential" });
  }

  return checkCredentialClaims(verifiedPayload, origin, window);
};

export const verifyDomainLinkageResource = async <JwsCause = unknown>(
  resource: unknown,
  issuer: string,
  deps: DomainLinkageVerifyDeps<JwsCause>,
): Promise<DomainLinkageResourceOutcome<JwsCause>> => {
  const reading = readDidConfiguration(resource);
  if (reading.kind === "malformed") return { kind: "malformed_resource" };

  const claiming = reading.entries.filter((entry) => entry.did === issuer);
  if (claiming.length === 0) return { kind: "issuer_not_listed" };

  const results = await Promise.all(
    claiming.map((entry) =>
      entry.kind === "supported"
        ? verifyDomainLinkageJwt(entry.jwt, deps)
        : Promise.resolve(
            invalid<JwsCause>(entry.did, { kind: "unsupported_proof_format" }),
          ),
    ),
  );

  const valid = results.find((result) => result.kind === "valid");
  if (valid !== undefined) {
    return { kind: "linked", expiresAt: valid.expiresAt };
  }

  const firstFailure = results.find((result) => result.kind === "invalid");
  return firstFailure !== undefined
    ? { kind: "entry_invalid", reason: firstFailure.reason }
    : { kind: "issuer_not_listed" };
};

export const verifyDomainLinkage = async <
  ReadCause = unknown,
  JwsCause = unknown,
>(
  input: { did: string; origin: string },
  ports: {
    read: EvidenceReader<ReadCause>;
    verifyJws: LinkageJwsVerifier<JwsCause>;
    now: Date | ClockWindow;
  },
): Promise<DomainLinkageResult<LinkageCauses<ReadCause, JwsCause>>> => {
  const url = didConfigurationUrl(input.origin);
  if (url === undefined) {
    return { kind: "invalid_origin", origin: input.origin };
  }

  const readOutcome = await ports.read(url);
  if (readOutcome.kind === "failed") {
    return { kind: "fetch_failed", url, cause: readOutcome.cause };
  }

  const parsed = tryParseJson(readOutcome.text, isRecord);
  if (parsed === undefined) {
    return { kind: "malformed_resource" };
  }

  return verifyDomainLinkageResource(parsed, input.did, {
    origin: input.origin,
    verifyJws: ports.verifyJws,
    now: ports.now,
  });
};

export const buildDomainLinkageEntry = ({
  did,
  origin,
  alg,
  kid,
  issuedAt,
  expiresAt,
}: DomainLinkageRequestInput): DomainLinkageRequest => {
  const credential: DomainLinkageCredential = {
    "@context": [CREDENTIALS_V1_CONTEXT, DID_CONFIGURATION_CONTEXT],
    type: ["VerifiableCredential", DOMAIN_LINKAGE_CREDENTIAL_TYPE],
    issuer: did,
    issuanceDate: issuedAt.toISOString(),
    expirationDate: expiresAt.toISOString(),
    credentialSubject: { id: did, origin },
  };

  const header = { alg, kid };
  const payload = {
    exp: unixSeconds(expiresAt),
    iss: did,
    nbf: unixSeconds(issuedAt),
    sub: did,
    vc: credential,
  };

  return {
    credential,
    signingInput: `${base64UrlEncodeUtf8(JSON.stringify(header))}.${base64UrlEncodeUtf8(JSON.stringify(payload))}`,
  };
};

export const assembleDidConfiguration = (
  entries: string[],
): DidConfigurationResource => ({
  "@context": DID_CONFIGURATION_CONTEXT,
  linked_dids: entries,
});
