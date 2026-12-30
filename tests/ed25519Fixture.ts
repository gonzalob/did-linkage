import crypto from "node:crypto";
import type { Ed25519DidDocument } from "../src/connectors/ed25519Multikey.js";

const BASE58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const encodeBase58btc = (bytes: Uint8Array): string => {
  let value = 0n;
  for (const byte of bytes) {
    value = (value << 8n) + BigInt(byte);
  }
  const chars: string[] = [];
  while (value > 0n) {
    chars.push(BASE58_ALPHABET[Number(value % 58n)] ?? "");
    value /= 58n;
  }
  for (const byte of bytes) {
    if (byte === 0) chars.push("1");
    else break;
  }
  return chars.reverse().join("");
};

export const createEd25519Fixture = () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spki = publicKey.export({ format: "der", type: "spki" });
  const rawPublicKey = spki.subarray(spki.length - 32);
  const multicodec = Buffer.concat([Buffer.from([0xed, 0x01]), rawPublicKey]);
  const publicKeyMultibase = `z${encodeBase58btc(multicodec)}`;

  const did = "did:webvh:QmTestScid:example.com";
  const kid = `${did}#key-1`;
  const didDocument: Ed25519DidDocument = {
    id: did,
    assertionMethod: [kid],
    verificationMethod: [
      {
        id: kid,
        type: "Multikey",
        publicKeyMultibase,
      },
    ],
  };

  const signJws = (signingInput: string): string => {
    const signature = crypto
      .sign(null, Buffer.from(signingInput, "utf8"), privateKey)
      .toString("base64url");
    return `${signingInput}.${signature}`;
  };

  return { did, kid, didDocument, signJws };
};
