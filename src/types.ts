export const SOCIAL_PLATFORMS = ["github", "pgp"] as const;

export type SocialPlatform = (typeof SOCIAL_PLATFORMS)[number];

export const isSocialPlatform = (value: unknown): value is SocialPlatform =>
  typeof value === "string" &&
  (SOCIAL_PLATFORMS as readonly string[]).includes(value);

export interface LinkageCauses<Read = unknown, Jws = unknown, Pgp = unknown> {
  read: Read;
  jws: Jws;
  pgp: Pgp;
}

export type ReadResult<ReadCause = unknown> =
  { kind: "ok"; text: string } | { kind: "failed"; cause: ReadCause };

export type EvidenceReader<ReadCause = unknown> = (
  url: string,
) => Promise<ReadResult<ReadCause>>;

export type JwsVerification<JwsCause = unknown> =
  | { kind: "verified"; claims: unknown }
  | { kind: "invalid"; cause: JwsCause }
  | { kind: "unconfirmed"; cause: JwsCause };

export type LinkageJwsVerifier<JwsCause = unknown> = (
  jws: string,
) => Promise<JwsVerification<JwsCause>>;

export type ClearsignedVerification<PgpCause = unknown> =
  | { kind: "verified"; text: string; signerFingerprint: string }
  | { kind: "invalid"; cause: PgpCause };

export type ClearsignedVerifier<PgpCause = unknown> = (input: {
  clearsignedText: string;
  armoredKey: string;
}) => Promise<ClearsignedVerification<PgpCause>>;

export interface LinkageClaims {
  iss: string;
  sub: string;
  platform: string;
  handle: string;
  iat: number;
}

export interface LinkageJwsHeader {
  alg: string;
  kid: string;
}

export interface LinkageProofRequest {
  claims: LinkageClaims;
  header: LinkageJwsHeader;
  signingInput: string;
}

export interface BuildLinkageClaimsInput {
  did: string;
  platform: SocialPlatform;
  handle: string;
  alg: string;
  kid: string;
  issuedAt: number;
}

export interface ExpectedLinkage {
  did: string;
  platform: SocialPlatform;
  handle: string;
}

export type LinkageClaimField = "iss" | "sub" | "platform" | "handle";

export type LinkageJwsResult<JwsCause = unknown> =
  | { kind: "verified"; claims: LinkageClaims; jws: string }
  | { kind: "no_signed_proof" }
  | { kind: "jws_signature_invalid"; cause: JwsCause }
  | { kind: "jws_signature_unconfirmed"; cause: JwsCause }
  | { kind: "jws_malformed_claims" }
  | {
      kind: "jws_claim_mismatch";
      field: LinkageClaimField;
      expected: string;
      found: string;
    };

export type SocialProofInput =
  | {
      platform: "github";
      did: string;
      handle: string;
      evidenceUrl: string;
    }
  | {
      platform: "pgp";
      did: string;
      handle: string;
      evidenceUrl: string;
      profileUrl: string;
    };

export interface SocialProofPorts<C extends LinkageCauses = LinkageCauses> {
  read: EvidenceReader<C["read"]>;
  verifyJws: LinkageJwsVerifier<C["jws"]>;
  verifyClearsigned?: ClearsignedVerifier<C["pgp"]>;
}

export type EvidenceFetchRole = "evidence" | "pgp_key";

export type SocialProofFailure<C extends LinkageCauses = LinkageCauses> =
  | { kind: "unsupported_evidence_url"; url: string }
  | {
      kind: "fetch_failed";
      url: string;
      role: EvidenceFetchRole;
      cause: C["read"];
    }
  | { kind: "invalid_gist_response"; url: string }
  | { kind: "owner_mismatch"; expected: string; found: string }
  | { kind: "owner_unverifiable"; url: string }
  | { kind: "pgp_verifier_missing" }
  | { kind: "pgp_invalid_key_url"; url: string }
  | { kind: "pgp_signature_invalid"; cause: C["pgp"] }
  | { kind: "pgp_key_mismatch"; expected: string; found: string }
  | { kind: "no_signed_proof" }
  | { kind: "jws_signature_invalid"; cause: C["jws"] }
  | { kind: "jws_signature_unconfirmed"; cause: C["jws"] }
  | { kind: "jws_malformed_claims" }
  | {
      kind: "jws_claim_mismatch";
      field: LinkageClaimField;
      expected: string;
      found: string;
    };

export type SocialProofResult<C extends LinkageCauses = LinkageCauses> =
  | { kind: "verified"; claims: LinkageClaims; jws: string }
  | SocialProofFailure<C>;

export interface SocialAccount {
  network: string | undefined;
  service: string | undefined;
  username: string | undefined;
  url: string | undefined;
}

export interface VerifiedCredentialEvidence {
  evidenceUrl: string;
  claims: LinkageClaims;
  jws: string;
}

export type InvalidSocialCredentialReason =
  | "missing_account_fields"
  | "subject_mismatch"
  | "missing_evidence"
  | "missing_pgp_key_url";

export type SocialCredentialEvidenceResult<
  C extends LinkageCauses = LinkageCauses,
> =
  | { kind: "not_applicable" }
  | { kind: "invalid_credential"; reason: "missing_account_fields" }
  | {
      kind: "invalid_credential";
      reason: "subject_mismatch" | "missing_evidence" | "missing_pgp_key_url";
      platform: SocialPlatform;
      handle: string;
    }
  | { kind: "unsupported_platform"; platform: string; handle: string }
  | {
      kind: "evidence_failed";
      platform: SocialPlatform;
      handle: string;
      evidenceUrl: string;
      failure: SocialProofFailure<C>;
    }
  | {
      kind: "verified";
      platform: SocialPlatform;
      handle: string;
      evidences: VerifiedCredentialEvidence[];
    };
