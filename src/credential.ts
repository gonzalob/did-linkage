import { isRecord, isString } from "./guards.js";
import {
  isSocialPlatform,
  type LinkageCauses,
  type SocialAccount,
  type SocialCredentialEvidenceResult,
  type SocialProofInput,
  type SocialProofPorts,
  type VerifiedCredentialEvidence,
} from "./types.js";
import { verifySocialProof } from "./verifySocialProof.js";

const SOCIAL_PROFILE_CREDENTIAL_TYPE = "SocialProfileCredential";

const stringed = (value: unknown): string | undefined =>
  isString(value) ? value : undefined;

export const socialAccountOf = (subject: unknown): SocialAccount => {
  const held = isRecord(subject) ? subject.account : undefined;
  if (!isRecord(held)) {
    return {
      network: undefined,
      service: undefined,
      username: undefined,
      url: undefined,
    };
  }

  return {
    network: stringed(held.network),
    service: stringed(held.service),
    username: stringed(held.username),
    url: stringed(held.url),
  };
};

export const isSocialProfileCredential = (vc: unknown): boolean => {
  if (!isRecord(vc)) return false;
  const { type } = vc;
  if (isString(type)) return type === SOCIAL_PROFILE_CREDENTIAL_TYPE;
  return Array.isArray(type) && type.includes(SOCIAL_PROFILE_CREDENTIAL_TYPE);
};

const extractEvidenceUrls = (
  vc: Record<string, unknown>,
): string[] | undefined => {
  const raw = vc.evidence;
  const entries = Array.isArray(raw) ? raw : raw !== undefined ? [raw] : [];
  if (entries.length === 0) return undefined;

  const urls: string[] = [];
  for (const entry of entries) {
    if (
      !isRecord(entry) ||
      !isString(entry.id) ||
      entry.id.trim().length === 0
    ) {
      return undefined;
    }
    urls.push(entry.id);
  }
  return urls;
};

export const verifySocialCredentialEvidence = async <
  ReadCause = unknown,
  JwsCause = unknown,
  PgpCause = unknown,
>(
  vc: unknown,
  verifiedIssuerDid: string,
  ports: SocialProofPorts<LinkageCauses<ReadCause, JwsCause, PgpCause>>,
): Promise<
  SocialCredentialEvidenceResult<LinkageCauses<ReadCause, JwsCause, PgpCause>>
> => {
  if (!isRecord(vc) || !isSocialProfileCredential(vc)) {
    return { kind: "not_applicable" };
  }

  const account = socialAccountOf(vc.credentialSubject);
  const { network, username, url } = account;
  if (
    network === undefined ||
    network.trim().length === 0 ||
    username === undefined ||
    username.trim().length === 0
  ) {
    return { kind: "invalid_credential", reason: "missing_account_fields" };
  }

  if (!isSocialPlatform(network)) {
    return {
      kind: "unsupported_platform",
      platform: network,
      handle: username,
    };
  }

  const subjectId = isRecord(vc.credentialSubject)
    ? vc.credentialSubject.id
    : undefined;
  if (!isString(subjectId) || subjectId.trim() !== verifiedIssuerDid.trim()) {
    return {
      kind: "invalid_credential",
      reason: "subject_mismatch",
      platform: network,
      handle: username,
    };
  }

  const evidenceUrls = extractEvidenceUrls(vc);
  if (evidenceUrls === undefined) {
    return {
      kind: "invalid_credential",
      reason: "missing_evidence",
      platform: network,
      handle: username,
    };
  }

  const buildInput = (evidenceUrl: string): SocialProofInput | undefined => {
    if (network === "pgp") {
      if (url === undefined || url.trim().length === 0) return undefined;
      return {
        platform: "pgp",
        did: verifiedIssuerDid,
        handle: username,
        evidenceUrl,
        profileUrl: url,
      };
    }
    return {
      platform: "github",
      did: verifiedIssuerDid,
      handle: username,
      evidenceUrl,
    };
  };

  if (network === "pgp" && (url === undefined || url.trim().length === 0)) {
    return {
      kind: "invalid_credential",
      reason: "missing_pgp_key_url",
      platform: network,
      handle: username,
    };
  }

  const evidences: VerifiedCredentialEvidence[] = [];
  for (const evidenceUrl of evidenceUrls) {
    const input = buildInput(evidenceUrl);
    if (input === undefined) {
      return {
        kind: "invalid_credential",
        reason: "missing_pgp_key_url",
        platform: network,
        handle: username,
      };
    }

    const result = await verifySocialProof(input, ports);
    if (result.kind !== "verified") {
      return {
        kind: "evidence_failed",
        platform: network,
        handle: username,
        evidenceUrl,
        failure: result,
      };
    }

    evidences.push({
      evidenceUrl,
      claims: result.claims,
      jws: result.jws,
    });
  }

  return {
    kind: "verified",
    platform: network,
    handle: username,
    evidences,
  };
};
