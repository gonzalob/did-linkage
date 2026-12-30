import crypto from "node:crypto";
import { isRecord, isString } from "../guards.js";
import type { LinkageJwsVerifier } from "../types.js";
import {
  type Ed25519DidDocument,
  type KeyResolutionError,
  resolveEd25519AssertionKeyBytes,
} from "./ed25519Multikey.js";

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const JWS_COMPACT_PATTERN = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

export type NodeCryptoJwsError =
  | { kind: "malformed_jws"; detail: string }
  | { kind: "unsupported_alg"; alg: unknown }
  | { kind: "missing_kid" }
  | KeyResolutionError
  | { kind: "invalid_signature" };

export type { Ed25519DidDocument };

export const createNodeCryptoEd25519JwsVerifier = (
  didDocument: Ed25519DidDocument,
): LinkageJwsVerifier<NodeCryptoJwsError> => {
  return async (jws) => {
    if (!JWS_COMPACT_PATTERN.test(jws)) {
      return {
        kind: "invalid",
        cause: { kind: "malformed_jws", detail: "Not a compact JWS" },
      };
    }

    const parts = jws.split(".");
    const encodedHeader = parts[0] ?? "";
    const encodedPayload = parts[1] ?? "";
    const encodedSignature = parts[2] ?? "";

    let header: Record<string, unknown>;
    let payload: unknown;
    try {
      const parsedHeader: unknown = JSON.parse(
        Buffer.from(encodedHeader, "base64url").toString("utf8"),
      );
      if (!isRecord(parsedHeader)) {
        return {
          kind: "invalid",
          cause: {
            kind: "malformed_jws",
            detail: "Header must be a JSON object",
          },
        };
      }
      header = parsedHeader;
      payload = JSON.parse(
        Buffer.from(encodedPayload, "base64url").toString("utf8"),
      );
    } catch (error) {
      return {
        kind: "invalid",
        cause: {
          kind: "malformed_jws",
          detail: error instanceof Error ? error.message : String(error),
        },
      };
    }

    if (header.alg !== "EdDSA") {
      return {
        kind: "invalid",
        cause: { kind: "unsupported_alg", alg: header.alg },
      };
    }

    if (!isString(header.kid) || header.kid.length === 0) {
      return { kind: "invalid", cause: { kind: "missing_kid" } };
    }

    const resolved = resolveEd25519AssertionKeyBytes(didDocument, header.kid);
    if (resolved.kind === "failed") {
      return { kind: "invalid", cause: resolved.error };
    }

    const signatureBytes = Buffer.from(encodedSignature, "base64url");
    if (signatureBytes.length !== 64) {
      return { kind: "invalid", cause: { kind: "invalid_signature" } };
    }

    const publicKey = crypto.createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, resolved.publicKeyBytes]),
      format: "der",
      type: "spki",
    });

    const signingInput = Buffer.from(
      `${encodedHeader}.${encodedPayload}`,
      "utf8",
    );
    const verified = crypto.verify(
      null,
      signingInput,
      publicKey,
      signatureBytes,
    );

    if (!verified) {
      return { kind: "invalid", cause: { kind: "invalid_signature" } };
    }

    return { kind: "verified", claims: payload };
  };
};
