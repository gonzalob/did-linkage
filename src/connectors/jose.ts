import { compactVerify, decodeProtectedHeader, importJWK } from "jose";
import { isString } from "../guards.js";
import type { LinkageJwsVerifier } from "../types.js";
import {
  base64UrlEncodeBytes,
  type Ed25519DidDocument,
  type KeyResolutionError,
  resolveEd25519AssertionKeyBytes,
} from "./ed25519Multikey.js";

export type JoseJwsError =
  | { kind: "malformed_jws"; error: unknown }
  | { kind: "unsupported_alg"; alg: unknown }
  | { kind: "missing_kid" }
  | KeyResolutionError
  | { kind: "verification_failed"; error: unknown };

export type { Ed25519DidDocument };

export const createJoseEd25519JwsVerifier = (
  didDocument: Ed25519DidDocument,
): LinkageJwsVerifier<JoseJwsError> => {
  return async (jws) => {
    let header: { alg?: unknown; kid?: unknown };
    try {
      header = decodeProtectedHeader(jws);
    } catch (error) {
      return { kind: "invalid", cause: { kind: "malformed_jws", error } };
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

    try {
      const key = await importJWK(
        {
          kty: "OKP",
          crv: "Ed25519",
          x: base64UrlEncodeBytes(resolved.publicKeyBytes),
        },
        "EdDSA",
      );
      const { payload } = await compactVerify(jws, key, {
        algorithms: ["EdDSA"],
      });
      const claims: unknown = JSON.parse(new TextDecoder().decode(payload));
      return { kind: "verified", claims };
    } catch (error) {
      return {
        kind: "invalid",
        cause: { kind: "verification_failed", error },
      };
    }
  };
};
