import { handlesMatch, verifyLinkageJws } from "./linkageJws.js";
import { loadGitHubEvidence } from "./platforms/github.js";
import { loadPgpEvidence } from "./platforms/pgp.js";
import type {
  LinkageCauses,
  SocialProofInput,
  SocialProofPorts,
  SocialProofResult,
} from "./types.js";

export const verifySocialProof = async <
  ReadCause = unknown,
  JwsCause = unknown,
  PgpCause = unknown,
>(
  input: SocialProofInput,
  ports: SocialProofPorts<LinkageCauses<ReadCause, JwsCause, PgpCause>>,
): Promise<SocialProofResult<LinkageCauses<ReadCause, JwsCause, PgpCause>>> => {
  let evidenceText: string;

  switch (input.platform) {
    case "github": {
      const loaded = await loadGitHubEvidence(input.evidenceUrl, ports.read);
      if (loaded.kind !== "resolved") return loaded;
      if (!handlesMatch(loaded.owner, input.handle)) {
        return {
          kind: "owner_mismatch",
          expected: input.handle,
          found: loaded.owner,
        };
      }
      evidenceText = loaded.text;
      break;
    }
    case "pgp": {
      const loaded = await loadPgpEvidence({
        evidenceUrl: input.evidenceUrl,
        profileUrl: input.profileUrl,
        expectedFingerprint: input.handle,
        read: ports.read,
        verifyClearsigned: ports.verifyClearsigned,
      });
      if (loaded.kind !== "resolved") return loaded;
      evidenceText = loaded.text;
      break;
    }
  }

  return verifyLinkageJws(
    evidenceText,
    {
      did: input.did,
      platform: input.platform,
      handle: input.handle,
    },
    ports.verifyJws,
  );
};
