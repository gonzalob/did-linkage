# `@gonz0/did-linkage`

Bidirectional DID linkage proof builder and verifier with optional crypto connectors.

## Supported linkages

- **Domain Linkage** (DIF Well-Known DID Configuration v1): `/.well-known/did-configuration.json` and `DomainLinkageCredential` JWT verification and building.
- **GitHub** (`github`): public gists (`gist.github.com/...`) and repository files (`github.com/<owner>/<repo>/(blob|raw)/...`, `raw.githubusercontent.com/...`) with owner verification.
- **PGP** (`pgp`): clearsigned messages containing the linkage JWS, verified against the public key URL and expected primary key fingerprint.

## Installation

```bash
npm install @gonz0/did-linkage
```

Install optional peer dependencies only for the connectors you use:

- `@gonz0/did-linkage/node-crypto` — uses built-in `node:crypto` (no extra packages).
- `@gonz0/did-linkage/jose` — requires `jose`.
- `@gonz0/did-linkage/openpgp` — requires `openpgp`.

## Exports

| Subpath | Contents |
| --- | --- |
| `@gonz0/did-linkage` | Social linkage (`buildLinkageClaims`, `verifyLinkageJws`, `verifySocialProof`, `verifySocialCredentialEvidence`, `socialAccountOf`, `isSocialProfileCredential`, `parseGitHubEvidenceUrl`), Domain Linkage (`buildDomainLinkageEntry`, `assembleDidConfiguration`, `didConfigurationUrl`, `originFromDid`, `readDidConfiguration`, `verifyDomainLinkage`, `verifyDomainLinkageResource`, `verifyDomainLinkageJwt`), shared helpers (`createFetchReader`, `handlesMatch`) |
| `@gonz0/did-linkage/contexts/social-v1.json` | JSON-LD context (`https://w3id.org/people/gonzalob/social#`) |
| `@gonz0/did-linkage/node-crypto` | `createNodeCryptoEd25519JwsVerifier` |
| `@gonz0/did-linkage/jose` | `createJoseEd25519JwsVerifier` |
| `@gonz0/did-linkage/openpgp` | `createOpenPgpClearsignedVerifier` |

## Examples

### Social linkage (GitHub)

```ts
import {
  createFetchReader,
  verifySocialProof,
} from "@gonz0/did-linkage";
import { createNodeCryptoEd25519JwsVerifier } from "@gonz0/did-linkage/node-crypto";

const result = await verifySocialProof(
  {
    platform: "github",
    did: didDocument.id,
    handle: "acme-org",
    evidenceUrl: "https://github.com/acme-org/.github/blob/main/did.txt",
  },
  {
    read: createFetchReader(fetch, { timeoutMs: 10_000 }),
    verifyJws: createNodeCryptoEd25519JwsVerifier(didDocument),
  },
);

if (result.kind === "verified") {
  console.log("Verified claims:", result.claims);
}
```

### Domain linkage (`/.well-known/did-configuration.json`)

```ts
import {
  createFetchReader,
  verifyDomainLinkage,
} from "@gonz0/did-linkage";
import { createNodeCryptoEd25519JwsVerifier } from "@gonz0/did-linkage/node-crypto";

const result = await verifyDomainLinkage(
  { did: didDocument.id, origin: "https://example.com" },
  {
    read: createFetchReader(fetch, { timeoutMs: 10_000 }),
    verifyJws: createNodeCryptoEd25519JwsVerifier(didDocument),
    now: new Date(),
  },
);

if (result.kind === "linked") {
  console.log("Domain linked until:", result.expiresAt);
}
```
