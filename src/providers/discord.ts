// Discord as an OAuth 2.0 provider for an Activity (Embedded App SDK).
//
// Flow: the SDK's `authorize` returns a code in the client; the server exchanges it here with the
// client secret, then asks Discord who owns the resulting access token and for which application
// it was issued (/oauth2/@me) and, for guild contexts, which guilds the user is in
// (/users/@me/guilds). Discord access tokens are opaque: asking Discord is the only way to validate them.
import { TtlLruCache, tokenKey } from "../cache.ts";
import { AuthError } from "../errors.ts";
import { type FetchFn, basicAuth, callProvider, isRecord, providerError } from "../http.ts";
import { type ProviderIdentity, sanitizeName } from "../identity.ts";
import type { CodeExchangeInput, IdentityProvider, ProviderLogin } from "./types.ts";

const SNOWFLAKE_RE = /^\d{1,25}$/;
const MAX_ACCESS_TOKEN_LENGTH = 2048;
const MAX_GUILDS = 1000;

export interface DiscordConfig {
  clientId: string;
  clientSecret: string;
  /** Only needed if a redirect_uri was used in the authorize request. */
  redirectUri?: string;
  apiBase?: string;
  fetchFn?: FetchFn;
  timeoutMs?: number;
  cacheTtlMs?: number;
  cacheMaxEntries?: number;
  now?: () => number;
}

interface TokenInfo {
  identity: ProviderIdentity;
  scopes: ReadonlySet<string>;
}

export class DiscordProvider implements IdentityProvider {
  readonly id = "discord";
  readonly exposesAccessToken = true;
  readonly #config: DiscordConfig;
  readonly #api: string;
  readonly #fetch: FetchFn;
  readonly #timeoutMs: number;
  readonly #now: () => number;
  readonly #tokens: TtlLruCache<TokenInfo>;
  readonly #guilds: TtlLruCache<ReadonlySet<string>>;

  constructor(config: DiscordConfig) {
    if (!SNOWFLAKE_RE.test(config.clientId)) throw new Error("discord client id must be a snowflake");
    if (config.clientSecret.length < 16) throw new Error("discord client secret is missing or too short");
    this.#config = config;
    this.#api = config.apiBase ?? "https://discord.com/api/v10";
    this.#fetch = config.fetchFn ?? fetch;
    this.#timeoutMs = config.timeoutMs ?? 5000;
    const cache = {
      ttlMs: config.cacheTtlMs ?? 5 * 60_000,
      maxEntries: config.cacheMaxEntries ?? 10_000,
      ...(config.now ? { now: config.now } : {}),
    };
    this.#now = config.now ?? Date.now;
    this.#tokens = new TtlLruCache(cache);
    this.#guilds = new TtlLruCache(cache);
  }

  async exchangeCode({ code }: CodeExchangeInput): Promise<ProviderLogin> {
    const form = new URLSearchParams({ grant_type: "authorization_code", code });
    if (this.#config.redirectUri) form.set("redirect_uri", this.#config.redirectUri);
    const { status, body } = await callProvider(
      this.#fetch,
      `${this.#api}/oauth2/token`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Accept: "application/json",
          // RFC 6749 §2.3.1: HTTP Basic, with id and secret form-encoded first.
          Authorization: basicAuth(this.#config.clientId, this.#config.clientSecret),
        },
        body: form,
      },
      this.#timeoutMs,
    );
    if (status !== 200) throw providerError(status, "code exchange");
    if (!isRecord(body)) throw new AuthError("provider_unavailable", "token response is not JSON");

    const { access_token: accessToken, token_type: tokenType, expires_in: expiresIn } = body;
    if (typeof accessToken !== "string" || accessToken.length === 0 || accessToken.length > MAX_ACCESS_TOKEN_LENGTH) {
      throw new AuthError("provider_unavailable", "token response without a usable access_token");
    }
    if (typeof tokenType !== "string" || tokenType.toLowerCase() !== "bearer") {
      throw new AuthError("provider_unavailable", "unexpected token_type");
    }
    // The refresh_token in the response is deliberately dropped: it never leaves this function.
    const { identity, scopes } = await this.#authorization(accessToken);
    const expires = typeof expiresIn === "number" && expiresIn > 0 ? expiresIn : undefined;
    return { identity, accessToken, scopes, ...(expires === undefined ? {} : { expiresIn: expires }) };
  }

  async identityFromAccessToken(accessToken: string): Promise<TokenInfo> {
    if (accessToken.length === 0 || accessToken.length > MAX_ACCESS_TOKEN_LENGTH) {
      throw new AuthError("invalid_grant", "access token length");
    }
    return this.#authorization(accessToken);
  }

  async isMember(login: Pick<ProviderLogin, "accessToken" | "scopes">, guildId: string): Promise<boolean> {
    if (!SNOWFLAKE_RE.test(guildId)) return false;
    if (!login.scopes.has("guilds")) throw new AuthError("insufficient_scope", "guilds scope not granted");
    const guilds = await this.#guilds.getOrLoad(tokenKey("discord:guilds", login.accessToken), async () => {
      const { status, body } = await this.#get("/users/@me/guilds", login.accessToken);
      if (status !== 200) throw providerError(status, "guild list");
      if (!Array.isArray(body) || body.length > MAX_GUILDS) throw new AuthError("provider_unavailable", "bad guild list");
      const ids = new Set<string>();
      for (const g of body) {
        if (isRecord(g) && typeof g.id === "string" && SNOWFLAKE_RE.test(g.id)) ids.add(g.id);
      }
      return ids;
    });
    return guilds.has(guildId);
  }

  /**
   * GET /oauth2/@me: who the token belongs to, which application it was issued to, its scopes
   * and expiry, in one call. Cached by token digest, never longer than the token lives.
   */
  #authorization(accessToken: string): Promise<TokenInfo> {
    const key = tokenKey("discord:auth", accessToken);
    let ttlMs: number | undefined;
    return this.#tokens.getOrLoad(
      key,
      async () => {
        const { status, body } = await this.#get("/oauth2/@me", accessToken);
        if (status !== 200) throw providerError(status, "token info");
        if (!isRecord(body) || !isRecord(body.application)) {
          throw new AuthError("provider_unavailable", "unexpected authorization info");
        }
        // A valid Discord token issued to a *different* application must not open a session here
        // (token substitution: a malicious app could otherwise replay its users' tokens).
        if (body.application.id !== this.#config.clientId) {
          throw new AuthError("invalid_grant", "token issued to another application");
        }
        const scopes = parseScopes(Array.isArray(body.scopes) ? body.scopes : []);
        if (!scopes.has("identify")) throw new AuthError("insufficient_scope", "identify scope not granted");
        const user = body.user;
        if (!isRecord(user) || typeof user.id !== "string" || !SNOWFLAKE_RE.test(user.id)) {
          throw new AuthError("provider_unavailable", "unexpected user object");
        }
        if (typeof body.expires === "string") {
          ttlMs = Date.parse(body.expires) - this.#now();
          if (!(ttlMs > 0)) throw new AuthError("invalid_grant", "token expired");
        }
        const name = sanitizeName(user.global_name ?? user.username);
        return { identity: { provider: this.id, subject: user.id, name }, scopes };
      },
      // Evaluated after load() has run: the TTL never exceeds the token's own expiry.
      () => ttlMs,
    );
  }

  #get(path: string, accessToken: string) {
    return callProvider(
      this.#fetch,
      `${this.#api}${path}`,
      { headers: { Authorization: `Bearer ${accessToken}`, Accept: "application/json" } },
      this.#timeoutMs,
    );
  }
}

function parseScopes(scopes: readonly unknown[]): ReadonlySet<string> {
  return new Set(scopes.filter((s): s is string => typeof s === "string" && s.length > 0 && s.length <= 64));
}
