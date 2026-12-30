import * as openpgp from "openpgp";
import type { ClearsignedVerifier } from "../types.js";

export type OpenPgpError =
  | { kind: "parse_failed"; error: unknown }
  | { kind: "no_signatures" }
  | { kind: "verification_failed"; error: unknown };

export interface OpenPgpVerifierOptions {
  date?: Date;
}

export const createOpenPgpClearsignedVerifier = (
  options: OpenPgpVerifierOptions = {},
): ClearsignedVerifier<OpenPgpError> => {
  return async ({ clearsignedText, armoredKey }) => {
    let publicKey: openpgp.Key;
    let message: openpgp.CleartextMessage;
    try {
      publicKey = await openpgp.readKey({ armoredKey });
      message = await openpgp.readCleartextMessage({
        cleartextMessage: clearsignedText,
      });
    } catch (error) {
      return { kind: "invalid", cause: { kind: "parse_failed", error } };
    }

    try {
      const verification = await openpgp.verify({
        message,
        verificationKeys: publicKey,
        ...(options.date !== undefined ? { date: options.date } : {}),
      });

      if (verification.signatures.length === 0) {
        return { kind: "invalid", cause: { kind: "no_signatures" } };
      }

      for (const signature of verification.signatures) {
        await signature.verified;
      }

      return {
        kind: "verified",
        text: message.getText(),
        signerFingerprint: publicKey.getFingerprint().trim().toUpperCase(),
      };
    } catch (error) {
      return {
        kind: "invalid",
        cause: { kind: "verification_failed", error },
      };
    }
  };
};
