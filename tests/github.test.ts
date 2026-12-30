import { describe, expect, it } from "vitest";
import { parseGitHubEvidenceUrl } from "../src/index.js";
import { loadGitHubEvidence } from "../src/platforms/github.js";

describe("parseGitHubEvidenceUrl", () => {
  it("parses gist URLs with or without username and /raw", () => {
    expect(
      parseGitHubEvidenceUrl("https://gist.github.com/alice/abc123def"),
    ).toEqual({
      kind: "gist",
      gistId: "abc123def",
      fetchUrl: "https://api.github.com/gists/abc123def",
    });

    expect(
      parseGitHubEvidenceUrl(
        "https://gist.github.com/alice/abc123def/raw/rev1/did.txt",
      ),
    ).toEqual({
      kind: "gist",
      gistId: "abc123def",
      fetchUrl: "https://api.github.com/gists/abc123def",
    });
  });

  it("parses github.com blob/raw and raw.githubusercontent.com on any branch", () => {
    expect(
      parseGitHubEvidenceUrl(
        "https://github.com/acme-org/.github/blob/main/did.txt",
      ),
    ).toEqual({
      kind: "repo_file",
      owner: "acme-org",
      repo: ".github",
      rawUrl: "https://raw.githubusercontent.com/acme-org/.github/main/did.txt",
    });

    expect(
      parseGitHubEvidenceUrl(
        "https://www.github.com/acme-org/trust/raw/release-v2/proofs/did.jws",
      ),
    ).toEqual({
      kind: "repo_file",
      owner: "acme-org",
      repo: "trust",
      rawUrl:
        "https://raw.githubusercontent.com/acme-org/trust/release-v2/proofs/did.jws",
    });

    expect(
      parseGitHubEvidenceUrl(
        "https://raw.githubusercontent.com/acme-org/.github/main/did.txt",
      ),
    ).toEqual({
      kind: "repo_file",
      owner: "acme-org",
      repo: ".github",
      rawUrl: "https://raw.githubusercontent.com/acme-org/.github/main/did.txt",
    });
  });

  it("rejects profile bio URLs, non-HTTPS URLs, and other hosts", () => {
    expect(parseGitHubEvidenceUrl("https://github.com/alice")).toBeUndefined();
    expect(
      parseGitHubEvidenceUrl("http://github.com/alice/repo/blob/main/did.txt"),
    ).toBeUndefined();
    expect(
      parseGitHubEvidenceUrl("https://gitlab.com/alice/repo/blob/main/did.txt"),
    ).toBeUndefined();
    expect(parseGitHubEvidenceUrl("not-a-url")).toBeUndefined();
  });
});

describe("loadGitHubEvidence", () => {
  it("loads gist files and owner login from GitHub API JSON", async () => {
    const result = await loadGitHubEvidence(
      "https://gist.github.com/alice/abc123",
      async (url) => {
        expect(url).toBe("https://api.github.com/gists/abc123");
        return {
          kind: "ok",
          text: JSON.stringify({
            owner: { login: "alice" },
            files: {
              "did.txt": { content: "line-1" },
              "extra.txt": { content: "line-2" },
            },
          }),
        };
      },
    );

    expect(result).toEqual({
      kind: "resolved",
      text: "line-1\nline-2",
      owner: "alice",
    });
  });

  it("returns invalid_gist_response on non-JSON gist payload", async () => {
    const result = await loadGitHubEvidence(
      "https://gist.github.com/alice/abc123",
      async () => ({ kind: "ok", text: "not-json" }),
    );

    expect(result).toEqual({
      kind: "invalid_gist_response",
      url: "https://api.github.com/gists/abc123",
    });
  });

  it("returns owner_unverifiable when gist has no owner login", async () => {
    const result = await loadGitHubEvidence(
      "https://gist.github.com/alice/abc123",
      async () => ({
        kind: "ok",
        text: JSON.stringify({ files: { "a.txt": { content: "hi" } } }),
      }),
    );

    expect(result).toEqual({
      kind: "owner_unverifiable",
      url: "https://api.github.com/gists/abc123",
    });
  });

  it("propagates typed read cause on fetch failure", async () => {
    const result = await loadGitHubEvidence<"proxy_required">(
      "https://github.com/alice/repo/blob/main/did.txt",
      async () => ({ kind: "failed", cause: "proxy_required" }),
    );

    expect(result).toEqual({
      kind: "fetch_failed",
      url: "https://raw.githubusercontent.com/alice/repo/main/did.txt",
      role: "evidence",
      cause: "proxy_required",
    });
  });
});
