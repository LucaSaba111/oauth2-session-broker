// Generic OpenID Connect provider: the same broker, with an IdP that issues signed id_tokens
// (Entra ID, Keycloak, Okta, Google...). Unlike Discord, identity is proven by a JWT signed by the
// issuer, so it is verified locally against the issuer's JWKS instead of calling an API.
//
// Checks performed (OIDC Core 3.1.3.7 and RFC 9700):
//   discovery `issuer` equals the configured issuer (mix-up protection)
//   PKCE code_verifier always sent; redirect_uri fixed in configuration, never taken from the client
//   signature with an asymmetric algorithm from an allow-list (no "none", no HS*)
//   iss, aud, exp, iat (freshness), nonce, azp when several audiences, at_hash when present
import { createHash } from "node:crypto";
import { type JWTPayload, createRemoteJWKSet, errors, jwtVerify } from "jose";
import { AuthError } from "../errors.ts";
import { type FetchFn, basicAuth, callProvider, isRecord, providerError } from "../http.ts";
import { sanitizeName } from "../identity.ts";
import type { CodeExchangeInput, IdentityProvider, ProviderLogin } from "./types.ts";

const DEFAULT_ALGORITHMS = ["RS256", "PS256", "ES256", "EdDSA"] as const;
const AT_HASH: Record<string, string> = {
  RS256: "sha256", PS256: "sha256", ES256: "sha256",
  RS384: "sha384", PS384: "sha384", ES384: "sha384",
  RS512: "sha512", PS512: "sha512", ES512: "sha512",
  EdDSA: "sha512",
};
const MAX_GROUPS = 256;

export interface OidcConfig {
  /** Short name used in user ids, e.g. "corp". */
  id: string;
  issuer: string;
  clientId: string;
  /** Confidential client: authenticates to the token endpoint with HTTP Basic. */
  clientSecret?: string;
  redirectUri: string;
  algorithms?: readonly string[];
  /** Claim that carries group membership (e.g. "groups", "roles"). */
  groupsClaim?: string;
  /** Max age of the id_token's iat, in seconds. */
  maxIdTokenAgeSeconds?: number;
  clockToleranceSeconds?: number;
  fetchFn?: FetchFn;
  timeoutMs?: number;
}

interface Discovery {
  tokenEndpoint: string;
  jwks: ReturnType<typeof createRemoteJWKSet>;
}

export class OidcProvider implements IdentityProvider {
  readonly id: string;
  readonly exposesAccessToken = false;
  readonly #config: OidcConfig;
  readonly #algorithms: string[];
  readonly #fetch: FetchFn;
  readonly #timeoutMs: number;
  #discovery: Promise<Discovery> | undefined;

  constructor(config: OidcConfig) {
    if (!/^[a-z][a-z0-9-]{0,31}$/.test(config.id) || config.id === "dev" || config.id === "discord") {
      throw new Error("invalid provider id");
    }
    assertSecureUrl(config.issuer, "issuer");
    assertSecureUrl(config.redirectUri, "redirectUri");
    const algorithms = [...(config.algorithms ?? DEFAULT_ALGORITHMS)];
    if (algorithms.length === 0 || algorithms.some((a) => !(a in AT_HASH))) {
      throw new Error("only asymmetric JWS algorithms are allowed for id_tokens");
    }
    this.id = config.id;
    this.#config = config;
    this.#algorithms = algorithms;
    this.#fetch = config.fetchFn ?? fetch;
    this.#timeoutMs = config.timeoutMs ?? 5000;
  }

  async exchangeCode({ code, codeVerifier, nonce }: CodeExchangeInput): Promise<ProviderLogin> {
    if (!codeVerifier) throw new AuthError("invalid_request", "PKCE code_verifier required");
    if (!nonce) throw new AuthError("invalid_request", "nonce required");
    const { tokenEndpoint, jwks } = await this.#discover();

    const form = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: this.#config.redirectUri,
      code_verifier: codeVerifier,
    });
    const headers: Record<string, string> = {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    };
    if (this.#config.clientSecret) headers.Authorization = basicAuth(this.#config.clientId, this.#config.clientSecret);
    else form.set("client_id", this.#config.clientId);

    const { status, body } = await callProvider(this.#fetch, tokenEndpoint, { method: "POST", headers, body: form }, this.#timeoutMs);
    if (status !== 200) throw providerError(status, "code exchange");
    if (!isRecord(body) || typeof body.id_token !== "string" || body.id_token.length > 16_384) {
      throw new AuthError("provider_unavailable", "token response without id_token");
    }
    const accessToken = typeof body.access_token === "string" ? body.access_token : "";

    let payload: JWTPayload;
    let alg: string;
    try {
      const result = await jwtVerify(body.id_token, jwks, {
        issuer: this.#config.issuer,
        audience: this.#config.clientId,
        algorithms: this.#algorithms,
        clockTolerance: this.#config.clockToleranceSeconds ?? 30,
        maxTokenAge: this.#config.maxIdTokenAgeSeconds ?? 300,
        requiredClaims: ["sub", "iat", "exp", "nonce"],
      });
      payload = result.payload;
      alg = result.protectedHeader.alg;
    } catch (err) {
      if (err instanceof errors.JWKSTimeout) throw new AuthError("provider_unavailable", "jwks timeout");
      const reason = err instanceof errors.JOSEError ? err.code : "verify failed";
      throw new AuthError("invalid_grant", `id_token rejected: ${reason}`);
    }

    if (payload.nonce !== nonce) throw new AuthError("invalid_grant", "nonce mismatch");
    const aud = payload.aud;
    const multiAudience = Array.isArray(aud) && aud.length > 1;
    if ((multiAudience || payload.azp !== undefined) && payload.azp !== this.#config.clientId) {
      throw new AuthError("invalid_grant", "azp mismatch");
    }
    if (payload.at_hash !== undefined && payload.at_hash !== atHash(accessToken, alg)) {
      throw new AuthError("invalid_grant", "at_hash mismatch");
    }
    const sub = payload.sub;
    if (typeof sub !== "string" || sub.length === 0 || sub.length > 255) throw new AuthError("invalid_grant", "bad sub");

    const name = sanitizeName(payload.name ?? payload.preferred_username, "User");
    const groups = parseGroups(payload[this.#config.groupsClaim ?? "groups"]);
    return { identity: { provider: this.id, subject: sub, name, groups }, accessToken, scopes: new Set(["openid"]) };
  }

  /** Group membership comes from the signed id_token, so no extra call is needed. */
  isMember(login: Pick<ProviderLogin, "identity">, groupId: string): Promise<boolean> {
    return Promise.resolve(login.identity.groups?.includes(groupId) ?? false);
  }

  #discover(): Promise<Discovery> {
    this.#discovery ??= this.#loadDiscovery().catch((err: unknown) => {
      this.#discovery = undefined; // a failure is not cached
      throw err;
    });
    return this.#discovery;
  }

  async #loadDiscovery(): Promise<Discovery> {
    const url = `${this.#config.issuer.replace(/\/$/, "")}/.well-known/openid-configuration`;
    const { status, body } = await callProvider(this.#fetch, url, { headers: { Accept: "application/json" } }, this.#timeoutMs);
    // A broken discovery document is never the user's fault: always "unavailable".
    if (status !== 200) throw new AuthError("provider_unavailable", `discovery failed (${status})`);
    if (!isRecord(body) || body.issuer !== this.#config.issuer) {
      throw new AuthError("provider_unavailable", "discovery issuer mismatch");
    }
    const { token_endpoint: tokenEndpoint, jwks_uri: jwksUri } = body;
    if (typeof tokenEndpoint !== "string" || typeof jwksUri !== "string") {
      throw new AuthError("provider_unavailable", "discovery document incomplete");
    }
    try {
      assertSecureUrl(tokenEndpoint, "token_endpoint");
      assertSecureUrl(jwksUri, "jwks_uri");
    } catch {
      throw new AuthError("provider_unavailable", "insecure endpoint in discovery");
    }
    const jwks = createRemoteJWKSet(new URL(jwksUri), { timeoutDuration: this.#timeoutMs, cooldownDuration: 30_000 });
    return { tokenEndpoint, jwks };
  }
}

/** OIDC Core 3.1.3.6: left half of the hash of the access token, base64url. */
export function atHash(accessToken: string, alg: string): string {
  const hash = AT_HASH[alg];
  if (!hash) throw new AuthError("invalid_grant", "unsupported alg");
  const digest = createHash(hash).update(accessToken, "ascii").digest();
  return digest.subarray(0, digest.length / 2).toString("base64url");
}

function parseGroups(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((g): g is string => typeof g === "string" && g.length > 0 && g.length <= 128).slice(0, MAX_GROUPS);
}

/** HTTPS only, except plain HTTP on loopback (local development and tests). */
function assertSecureUrl(raw: string, what: string): void {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error(`${what} is not a valid URL`);
  }
  const loopback = url.hostname === "localhost" || url.hostname === "127.0.0.1" || url.hostname === "[::1]";
  if (url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) throw new Error(`${what} must use https`);
  if (url.username || url.password || url.hash) throw new Error(`${what} must not contain credentials or a fragment`);
}
