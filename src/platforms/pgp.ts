import { tryParseUrl } from "../guards.js";
import { handlesMatch } from "../linkageJws.js";
import type { ClearsignedVerifier, EvidenceReader } from "../types.js";

export type PgpEvidenceLoad<ReadCause = unknown, PgpCause = unknown> =
  | { kind: "resolved"; text: string }
  | { kind: "unsupported_evidence_url"; url: string }
  | { kind: "pgp_invalid_key_url"; url: string }
  | { kind: "pgp_verifier_missing" }
  | {
      kind: "fetch_failed";
      url: string;
      role: "evidence" | "pgp_key";
      cause: ReadCause;
    }
  | { kind: "pgp_signature_invalid"; cause: PgpCause }
  | { kind: "pgp_key_mismatch"; expected: string; found: string };

const isHttpUrl = (raw: string): boolean => {
  const url = tryParseUrl(raw);
  return (
    url !== undefined && (url.protocol === "https:" || url.protocol === "http:")
  );
};

export const loadPgpEvidence = async <
  ReadCause = unknown,
  PgpCause = unknown,
>(input: {
  evidenceUrl: string;
  profileUrl: string;
  expectedFingerprint: string;
  read: EvidenceReader<ReadCause>;
  verifyClearsigned: ClearsignedVerifier<PgpCause> | undefined;
}): Promise<PgpEvidenceLoad<ReadCause, PgpCause>> => {
  if (!isHttpUrl(input.evidenceUrl)) {
    return { kind: "unsupported_evidence_url", url: input.evidenceUrl };
  }
  if (!isHttpUrl(input.profileUrl)) {
    return { kind: "pgp_invalid_key_url", url: input.profileUrl };
  }
  if (input.verifyClearsigned === undefined) {
    return { kind: "pgp_verifier_missing" };
  }

  const message = await input.read(input.evidenceUrl);
  if (message.kind === "failed") {
    return {
      kind: "fetch_failed",
      url: input.evidenceUrl,
      role: "evidence",
      cause: message.cause,
    };
  }

  const key = await input.read(input.profileUrl);
  if (key.kind === "failed") {
    return {
      kind: "fetch_failed",
      url: input.profileUrl,
      role: "pgp_key",
      cause: key.cause,
    };
  }

  const verified = await input.verifyClearsigned({
    clearsignedText: message.text,
    armoredKey: key.text,
  });
  if (verified.kind === "invalid") {
    return { kind: "pgp_signature_invalid", cause: verified.cause };
  }

  if (!handlesMatch(verified.signerFingerprint, input.expectedFingerprint)) {
    return {
      kind: "pgp_key_mismatch",
      expected: input.expectedFingerprint,
      found: verified.signerFingerprint,
    };
  }

  return { kind: "resolved", text: verified.text };
};
