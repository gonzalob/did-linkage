import type { EvidenceReader } from "./types.js";

export type FetchReadError =
  | { kind: "http_error"; status: number; statusText: string }
  | { kind: "network_error"; error: unknown };

export interface FetchReaderOptions {
  timeoutMs?: number;
  headers?: Record<string, string>;
}

export const createFetchReader = (
  fetchFn: typeof fetch,
  options: FetchReaderOptions = {},
): EvidenceReader<FetchReadError> => {
  const { timeoutMs, headers } = options;

  return async (url) => {
    const signal =
      timeoutMs !== undefined ? AbortSignal.timeout(timeoutMs) : undefined;
    try {
      const response = await fetchFn(url, {
        ...(headers !== undefined ? { headers } : {}),
        ...(signal !== undefined ? { signal } : {}),
      });
      if (!response.ok) {
        return {
          kind: "failed",
          cause: {
            kind: "http_error",
            status: response.status,
            statusText: response.statusText,
          },
        };
      }
      return { kind: "ok", text: await response.text() };
    } catch (error) {
      return {
        kind: "failed",
        cause: { kind: "network_error", error },
      };
    }
  };
};
