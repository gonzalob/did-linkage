import { describe, expect, it } from "vitest";
import { createFetchReader } from "../src/index.js";

describe("createFetchReader", () => {
  it("returns ok with response text on 2xx", async () => {
    const reader = createFetchReader(
      async () => new Response("hello proof", { status: 200 }),
    );
    expect(await reader("https://example.com/proof")).toEqual({
      kind: "ok",
      text: "hello proof",
    });
  });

  it("returns http_error on non-2xx responses", async () => {
    const reader = createFetchReader(
      async () =>
        new Response("nope", { status: 404, statusText: "Not Found" }),
    );
    expect(await reader("https://example.com/missing")).toEqual({
      kind: "failed",
      cause: { kind: "http_error", status: 404, statusText: "Not Found" },
    });
  });

  it("returns network_error when fetch throws", async () => {
    const boom = new TypeError("fetch failed");
    const reader = createFetchReader(async () => {
      throw boom;
    });
    expect(await reader("https://example.com/down")).toEqual({
      kind: "failed",
      cause: { kind: "network_error", error: boom },
    });
  });
});
