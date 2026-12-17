// Outbound calls to the identity provider: timeout, response size limit, strict JSON,
// and a clear split between "the provider said no" and "the provider is not working".
import { AuthError } from "./errors.ts";

export type FetchFn = (url: string, init?: RequestInit) => Promise<Response>;

export interface ProviderResponse {
  status: number;
  /** Parsed JSON body, or undefined if the body was not JSON. */
  body: unknown;
}

const MAX_BODY_BYTES = 256 * 1024;

export async function callProvider(
  fetchFn: FetchFn,
  url: string,
  init: RequestInit,
  timeoutMs: number,
): Promise<ProviderResponse> {
  let res: Response;
  try {
    res = await fetchFn(url, { ...init, redirect: "error", signal: AbortSignal.timeout(timeoutMs) });
  } catch (err) {
    throw new AuthError("provider_unavailable", `request failed: ${err instanceof Error ? err.name : "unknown"}`);
  }
  const text = await readLimited(res, MAX_BODY_BYTES);
  let body: unknown;
  try {
    body = text === "" ? undefined : JSON.parse(text);
  } catch {
    body = undefined;
  }
  return { status: res.status, body };
}

async function readLimited(res: Response, limit: number): Promise<string> {
  const declared = Number(res.headers.get("content-length"));
  if (declared > limit) throw new AuthError("provider_unavailable", "response too large");
  if (!res.body) return "";
  const reader = (res.body as ReadableStream<Uint8Array>).getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > limit) {
        await reader.cancel();
        throw new AuthError("provider_unavailable", "response too large");
      }
      chunks.push(value);
    }
  } catch (err) {
    if (err instanceof AuthError) throw err;
    throw new AuthError("provider_unavailable", "response read failed");
  }
  return Buffer.concat(chunks).toString("utf8");
}

/**
 * Maps a provider HTTP status to our error model. 400/401/403 mean the credential is bad;
 * anything else (429, 5xx, unexpected codes) means we could not get an answer, which must not
 * be reported to the user as "wrong token" nor be cached.
 */
export function providerError(status: number, what: string): AuthError {
  if (status === 400 || status === 401 || status === 403) return new AuthError("invalid_grant", `${what} rejected (${status})`);
  return new AuthError("provider_unavailable", `${what} failed (${status})`);
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** RFC 6749 §2.3.1: client id and secret are form-encoded before being joined and base64-encoded. */
export function basicAuth(clientId: string, clientSecret: string): string {
  const enc = (s: string) => encodeURIComponent(s).replace(/%20/g, "+");
  return `Basic ${Buffer.from(`${enc(clientId)}:${enc(clientSecret)}`).toString("base64")}`;
}
