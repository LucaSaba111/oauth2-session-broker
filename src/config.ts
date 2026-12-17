// Configuration from environment variables. Fails closed: the server does not start with a
// missing secret, a weak session key, or the dev login enabled in production.
// Error messages name the variable but never echo its value.
import type { SessionKey } from "./session.ts";

export interface AppConfig {
  port: number;
  production: boolean;
  devLogin: boolean;
  allowChannelContexts: boolean;
  /** Value for Express "trust proxy" (number of reverse proxies in front of the app). */
  trustProxy: number;
  session: { issuer: string; audience: string; ttlSeconds: number; keys: SessionKey[] };
  discord: { clientId: string; clientSecret: string; redirectUri?: string };
}

export class ConfigError extends Error {
  override name = "ConfigError";
}

type Env = Readonly<Record<string, string | undefined>>;

export function loadConfig(env: Env): AppConfig {
  const production = env.NODE_ENV === "production";
  const devLogin = flag(env, "ALLOW_DEV_LOGIN");
  if (devLogin && production) {
    throw new ConfigError("ALLOW_DEV_LOGIN cannot be enabled when NODE_ENV=production");
  }
  const redirectUri = env.DISCORD_REDIRECT_URI;
  return {
    port: int(env, "PORT", 3000, 1, 65535),
    production,
    devLogin,
    allowChannelContexts: flag(env, "ALLOW_CHANNEL_CONTEXTS"),
    trustProxy: int(env, "TRUST_PROXY", 0, 0, 10),
    session: {
      issuer: env.SESSION_ISSUER ?? "oauth2-session-broker",
      audience: env.SESSION_AUDIENCE ?? "app",
      ttlSeconds: int(env, "SESSION_TTL_SECONDS", 900, 60, 3600),
      keys: parseKeys(required(env, "SESSION_KEYS")),
    },
    discord: {
      clientId: required(env, "DISCORD_CLIENT_ID"),
      clientSecret: required(env, "DISCORD_CLIENT_SECRET"),
      ...(redirectUri ? { redirectUri } : {}),
    },
  };
}

/** SESSION_KEYS="k2:<base64url>,k1:<base64url>": the first key signs, the others are still accepted. */
export function parseKeys(raw: string): SessionKey[] {
  const keys = raw.split(",").map((entry, i) => {
    const sep = entry.indexOf(":");
    const kid = entry.slice(0, sep).trim();
    const secret = Buffer.from(entry.slice(sep + 1).trim(), "base64url");
    if (sep < 1 || !/^[A-Za-z0-9_-]{1,32}$/.test(kid)) throw new ConfigError(`SESSION_KEYS entry ${i + 1}: invalid key id`);
    if (secret.byteLength < 32) throw new ConfigError(`SESSION_KEYS entry ${i + 1}: secret shorter than 32 bytes`);
    return { kid, secret: new Uint8Array(secret) };
  });
  if (new Set(keys.map((k) => k.kid)).size !== keys.length) throw new ConfigError("SESSION_KEYS: duplicate key id");
  return keys;
}

function required(env: Env, name: string): string {
  const value = env[name]?.trim();
  if (!value) throw new ConfigError(`${name} is required`);
  return value;
}

function flag(env: Env, name: string): boolean {
  const value = env[name];
  if (value === undefined || value === "" || value === "0") return false;
  if (value === "1") return true;
  throw new ConfigError(`${name} must be 0 or 1`);
}

function int(env: Env, name: string, fallback: number, min: number, max: number): number {
  const raw = env[name];
  if (raw === undefined || raw === "") return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min || n > max) throw new ConfigError(`${name} must be an integer in [${min}, ${max}]`);
  return n;
}
