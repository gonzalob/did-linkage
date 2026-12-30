import { isRecord, isString, tryParseJson, tryParseUrl } from "../guards.js";
import type { EvidenceReader } from "../types.js";

const GITHUB_API = "https://api.github.com";

export type GitHubEvidenceTarget =
  | { kind: "gist"; gistId: string; fetchUrl: string }
  | { kind: "repo_file"; owner: string; repo: string; rawUrl: string };

const pathSegments = (url: URL): string[] =>
  url.pathname.split("/").filter((segment) => segment.length > 0);

const upToRaw = (segments: string[]): string[] => {
  const rawIndex = segments.indexOf("raw");
  return rawIndex === -1 ? segments : segments.slice(0, rawIndex);
};

const parseGistUrl = (url: URL): GitHubEvidenceTarget | undefined => {
  const segments = upToRaw(pathSegments(url));
  const gistId = segments.at(-1);
  if (gistId === undefined) return undefined;
  return {
    kind: "gist",
    gistId,
    fetchUrl: `${GITHUB_API}/gists/${gistId}`,
  };
};

const parseRawUrl = (url: URL): GitHubEvidenceTarget | undefined => {
  const [owner, repo, ...rest] = pathSegments(url);
  if (owner === undefined || repo === undefined || rest.length < 2) {
    return undefined;
  }
  return {
    kind: "repo_file",
    owner,
    repo,
    rawUrl: url.toString(),
  };
};

const parseGitHubComUrl = (url: URL): GitHubEvidenceTarget | undefined => {
  const [owner, repo, section, ...rest] = pathSegments(url);
  if (owner === undefined || repo === undefined) return undefined;
  if ((section === "blob" || section === "raw") && rest.length >= 2) {
    return {
      kind: "repo_file",
      owner,
      repo,
      rawUrl: `https://raw.githubusercontent.com/${owner}/${repo}/${rest.join("/")}`,
    };
  }
  return undefined;
};

const GITHUB_HOSTS: Record<
  string,
  (url: URL) => GitHubEvidenceTarget | undefined
> = {
  "gist.github.com": parseGistUrl,
  "raw.githubusercontent.com": parseRawUrl,
  "github.com": parseGitHubComUrl,
  "www.github.com": parseGitHubComUrl,
};

export const parseGitHubEvidenceUrl = (
  evidenceUrl: string,
): GitHubEvidenceTarget | undefined => {
  const url = tryParseUrl(evidenceUrl);
  if (url === undefined || url.protocol !== "https:") return undefined;
  const parse = GITHUB_HOSTS[url.hostname.toLowerCase()];
  return parse !== undefined ? parse(url) : undefined;
};

export type GitHubEvidenceLoad<ReadCause = unknown> =
  | { kind: "resolved"; text: string; owner: string }
  | { kind: "unsupported_evidence_url"; url: string }
  | { kind: "fetch_failed"; url: string; role: "evidence"; cause: ReadCause }
  | { kind: "invalid_gist_response"; url: string }
  | { kind: "owner_unverifiable"; url: string };

export const loadGitHubEvidence = async <ReadCause = unknown>(
  evidenceUrl: string,
  read: EvidenceReader<ReadCause>,
): Promise<GitHubEvidenceLoad<ReadCause>> => {
  const target = parseGitHubEvidenceUrl(evidenceUrl);
  if (target === undefined) {
    return { kind: "unsupported_evidence_url", url: evidenceUrl };
  }

  if (target.kind === "repo_file") {
    const outcome = await read(target.rawUrl);
    if (outcome.kind === "failed") {
      return {
        kind: "fetch_failed",
        url: target.rawUrl,
        role: "evidence",
        cause: outcome.cause,
      };
    }
    return {
      kind: "resolved",
      text: outcome.text,
      owner: target.owner,
    };
  }

  const outcome = await read(target.fetchUrl);
  if (outcome.kind === "failed") {
    return {
      kind: "fetch_failed",
      url: target.fetchUrl,
      role: "evidence",
      cause: outcome.cause,
    };
  }

  const gist = tryParseJson(outcome.text, isRecord);
  if (gist === undefined) {
    return { kind: "invalid_gist_response", url: target.fetchUrl };
  }

  const owner =
    isRecord(gist.owner) &&
    isString(gist.owner.login) &&
    gist.owner.login.length > 0
      ? gist.owner.login
      : undefined;

  if (owner === undefined) {
    return { kind: "owner_unverifiable", url: target.fetchUrl };
  }

  const files = isRecord(gist.files) ? Object.values(gist.files) : [];
  const text = files
    .filter(isRecord)
    .map((file) => (isString(file.content) ? file.content : ""))
    .join("\n");

  return { kind: "resolved", text, owner };
};
