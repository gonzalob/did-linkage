const BASE58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_MAP = new Map<string, bigint>(
  [...BASE58_ALPHABET].map((char, index) => [char, BigInt(index)]),
);
const ED25519_MULTICODEC_PREFIX_0 = 0xed;
const ED25519_MULTICODEC_PREFIX_1 = 0x01;

interface DidVerificationMethod {
  id: string;
  type: string;
  publicKeyMultibase?: string;
}

export interface Ed25519DidDocument {
  id: string;
  assertionMethod?: ReadonlyArray<string | { id: string }>;
  verificationMethod?: ReadonlyArray<DidVerificationMethod>;
}

export type KeyResolutionError =
  | { kind: "unauthorized_key"; kid: string }
  | { kind: "key_not_found"; kid: string }
  | { kind: "invalid_key_material"; kid: string; detail: string };

export type KeyResolution =
  | { kind: "ok"; publicKeyBytes: Uint8Array }
  | { kind: "failed"; error: KeyResolutionError };

const decodeBase58btc = (encoded: string): Uint8Array | undefined => {
  if (encoded.length === 0) return undefined;
  let value = 0n;
  for (const char of encoded) {
    const digit = BASE58_MAP.get(char);
    if (digit === undefined) return undefined;
    value = value * 58n + digit;
  }

  const bytes: number[] = [];
  while (value > 0n) {
    bytes.push(Number(value & 0xffn));
    value >>= 8n;
  }
  bytes.reverse();

  let leadingZeros = 0;
  for (const char of encoded) {
    if (char === "1") {
      leadingZeros += 1;
    } else {
      break;
    }
  }

  const result = new Uint8Array(leadingZeros + bytes.length);
  result.set(bytes, leadingZeros);
  return result;
};

const decodeEd25519Multibase = (
  publicKeyMultibase: string,
): Uint8Array | undefined => {
  if (!publicKeyMultibase.startsWith("z")) return undefined;
  const decoded = decodeBase58btc(publicKeyMultibase.slice(1));
  if (
    decoded === undefined ||
    decoded.length !== 34 ||
    decoded[0] !== ED25519_MULTICODEC_PREFIX_0 ||
    decoded[1] !== ED25519_MULTICODEC_PREFIX_1
  ) {
    return undefined;
  }
  return decoded.subarray(2);
};

export const resolveEd25519AssertionKeyBytes = (
  didDocument: Ed25519DidDocument,
  kid: string,
): KeyResolution => {
  const assertionMethods = didDocument.assertionMethod ?? [];
  const authorized = assertionMethods.some((entry) =>
    typeof entry === "string" ? entry === kid : entry.id === kid,
  );
  if (!authorized) {
    return { kind: "failed", error: { kind: "unauthorized_key", kid } };
  }

  const method = (didDocument.verificationMethod ?? []).find(
    (entry) => entry.id === kid,
  );
  if (method === undefined) {
    return { kind: "failed", error: { kind: "key_not_found", kid } };
  }
  if (method.type !== "Multikey" || method.publicKeyMultibase === undefined) {
    return {
      kind: "failed",
      error: {
        kind: "invalid_key_material",
        kid,
        detail:
          "Verification method must be a Multikey with publicKeyMultibase",
      },
    };
  }

  const publicKeyBytes = decodeEd25519Multibase(method.publicKeyMultibase);
  if (publicKeyBytes === undefined) {
    return {
      kind: "failed",
      error: {
        kind: "invalid_key_material",
        kid,
        detail:
          "publicKeyMultibase must encode a 32-byte Ed25519 multicodec key",
      },
    };
  }

  return { kind: "ok", publicKeyBytes };
};

export const base64UrlEncodeBytes = (bytes: Uint8Array): string => {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
};
