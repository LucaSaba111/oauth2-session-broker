// The app's own session token. After the provider has vouched for the user once, the app talks
// only in its own short-lived tokens: the provider access token is not sent to the game/websocket
// server on every connection, and every session is bound to one user and one context.
//
// Format: JWT, HS256, `kid` in the header (key ring for rotation), explicit `typ` so that no
// other JWT the user may hold (e.g. an OIDC id_token) can be replayed as a session.
import { randomUUID } from "node:crypto";
import { SignJWT, decodeProtectedHeader, errors, jwtVerify } from "jose";
import { type Context, formatContext, parseContext } from "./context.ts";
import { AuthError } from "./errors.ts";
import { type ProviderIdentity, sanitizeName, userId } from "./identity.ts";

export const SESSION_TYP = "app-session+jwt";
const MAX_TOKEN_LENGTH = 4096;
const KID_RE = /^[A-Za-z0-9_-]{1,32}$/;

export interface SessionKey {
  kid: string;
  /** At least 32 random bytes. */
  secret: Uint8Array;
}

export interface SessionConfig {
  issuer: string;
  audience: string;
  /** Lifetime in seconds (60..3600). */
  ttlSeconds: number;
  /** keys[0] signs new tokens; the others are only accepted, to allow rotation without logouts. */
  keys: readonly SessionKey[];
  clockToleranceSeconds?: number;
  /** When false, tokens with provider "dev" are refused even if correctly signed. */
  acceptDevSessions: boolean;
  now?: () => number;
}

export interface Session {
  /** `<provider>:<subject>` */
  userId: string;
  name: string;
  provider: string;
  context: Context;
  sessionId: string;
  expiresAt: number;
}

export interface IssuedSession {
  token: string;
  expiresIn: number;
}

export class SessionIssuer {
  readonly #config: Required<Omit<SessionConfig, "now">>;
  readonly #keys: Map<string, Uint8Array>;
  readonly #now: () => number;

  constructor(config: SessionConfig) {
    if (config.keys.length === 0) throw new Error("at least one session key is required");
    if (!Number.isInteger(config.ttlSeconds) || config.ttlSeconds < 60 || config.ttlSeconds > 3600) {
      throw new Error("session ttl must be between 60 and 3600 seconds");
    }
    this.#keys = new Map();
    for (const key of config.keys) {
      if (!KID_RE.test(key.kid)) throw new Error("invalid session key id");
      if (key.secret.byteLength < 32) throw new Error(`session key "${key.kid}" is shorter than 32 bytes`);
      if (this.#keys.has(key.kid)) throw new Error(`duplicate session key id "${key.kid}"`);
      this.#keys.set(key.kid, key.secret);
    }
    this.#config = { clockToleranceSeconds: 5, ...config };
    this.#now = config.now ?? Date.now;
  }

  async issue(identity: ProviderIdentity, context: Context): Promise<IssuedSession> {
    const signing = this.#config.keys[0];
    if (!signing) throw new AuthError("server_misconfigured", "no signing key");
    const iat = Math.floor(this.#now() / 1000);
    const token = await new SignJWT({ name: identity.name, prv: identity.provider, ctx: formatContext(context) })
      .setProtectedHeader({ alg: "HS256", typ: SESSION_TYP, kid: signing.kid })
      .setIssuer(this.#config.issuer)
      .setAudience(this.#config.audience)
      .setSubject(userId(identity))
      .setJti(randomUUID())
      .setIssuedAt(iat)
      .setNotBefore(iat)
      .setExpirationTime(iat + this.#config.ttlSeconds)
      .sign(signing.secret);
    return { token, expiresIn: this.#config.ttlSeconds };
  }

  /** Verifies a session token. Every failure becomes the same public error. */
  async verify(token: unknown): Promise<Session> {
    if (typeof token !== "string" || token.length === 0 || token.length > MAX_TOKEN_LENGTH) {
      throw new AuthError("invalid_session", "token missing or too long");
    }
    let kid: unknown;
    try {
      kid = decodeProtectedHeader(token).kid;
    } catch {
      throw new AuthError("invalid_session", "malformed header");
    }
    const key = typeof kid === "string" ? this.#keys.get(kid) : undefined;
    if (!key) throw new AuthError("invalid_session", "unknown kid");

    let payload: Record<string, unknown>;
    try {
      ({ payload } = await jwtVerify(token, key, {
        algorithms: ["HS256"],
        issuer: this.#config.issuer,
        audience: this.#config.audience,
        typ: SESSION_TYP,
        clockTolerance: this.#config.clockToleranceSeconds,
        maxTokenAge: this.#config.ttlSeconds + this.#config.clockToleranceSeconds,
        requiredClaims: ["sub", "jti", "iat", "nbf", "exp"],
        currentDate: new Date(this.#now()),
      }));
    } catch (err) {
      const reason = err instanceof errors.JOSEError ? err.code : "verify failed";
      throw new AuthError("invalid_session", reason);
    }

    const { sub, name, prv, ctx, jti, exp } = payload;
    if (typeof sub !== "string" || typeof prv !== "string" || typeof jti !== "string" || typeof exp !== "number") {
      throw new AuthError("invalid_session", "bad claims");
    }
    if (!sub.startsWith(`${prv}:`)) throw new AuthError("invalid_session", "subject/provider mismatch");
    let context: Context;
    try {
      context = parseContext(ctx);
    } catch {
      throw new AuthError("invalid_session", "bad context claim");
    }
    // Defense in depth: dev sessions only exist where the dev login is enabled, and only for "dev".
    const isDev = prv === "dev";
    if (isDev !== (context.kind === "dev")) throw new AuthError("invalid_session", "dev/context mismatch");
    if (isDev && !this.#config.acceptDevSessions) throw new AuthError("invalid_session", "dev session refused");

    return { userId: sub, name: sanitizeName(name), provider: prv, context, sessionId: jti, expiresAt: exp };
  }

  /** Verifies the token and checks that it was issued for exactly the context being entered. */
  async verifyFor(token: unknown, requestedContext: unknown): Promise<Session> {
    const session = await this.verify(token);
    const wanted = parseContext(requestedContext);
    if (formatContext(wanted) !== formatContext(session.context)) {
      throw new AuthError("forbidden", "session bound to a different context");
    }
    return session;
  }
}
