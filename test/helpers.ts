// Test doubles: a fake Discord API behind a mocked fetch, session keys, and a running app.
import { randomBytes } from "node:crypto";
import type { AddressInfo } from "node:net";
import { vi } from "vitest";
import { createApp } from "../src/app.ts";
import { Broker } from "../src/broker.ts";
import type { FetchFn } from "../src/http.ts";
import { jsonLogger } from "../src/log.ts";
import { DiscordProvider } from "../src/providers/discord.ts";
import type { RateLimiter } from "../src/ratelimit.ts";
import { type SessionConfig, SessionIssuer, type SessionKey } from "../src/session.ts";

export const APP_ID = "100000000000000001";
export const OTHER_APP_ID = "100000000000000002";
export const CLIENT_SECRET = "test-client-secret-0123456789";
export const API = "https://discord.test/api/v10";

export function key(kid = "k1"): SessionKey {
  return { kid, secret: new Uint8Array(randomBytes(32)) };
}

export function sessionIssuer(overrides: Partial<SessionConfig> = {}): SessionIssuer {
  return new SessionIssuer({
    issuer: "test-issuer",
    audience: "test-app",
    ttlSeconds: 900,
    keys: [key()],
    acceptDevSessions: false,
    ...overrides,
  });
}

export interface FakeUser {
  id: string;
  username: string;
  global_name?: string | null;
  guilds?: string[];
  scopes?: string[];
  /** Application the token was issued to (default: ours). */
  appId?: string;
  /** Token lifetime in ms from now (default one week). */
  expiresInMs?: number;
}

/** In-memory Discord: codes map to users, issued access tokens are remembered. */
export class FakeDiscord {
  readonly codes = new Map<string, FakeUser>();
  readonly tokens = new Map<string, FakeUser>();
  /** Force a status on every request whose path ends with this suffix. */
  readonly failures = new Map<string, number>();
  issued = 0;
  readonly fetch = vi.fn<FetchFn>(async (url, init) => this.#handle(url, init));

  addCode(code: string, user: FakeUser): void {
    this.codes.set(code, user);
  }

  addToken(token: string, user: FakeUser): void {
    this.tokens.set(token, user);
  }

  calls(pathSuffix: string): number {
    return this.fetch.mock.calls.filter(([u]) => u.endsWith(pathSuffix)).length;
  }

  async #handle(url: string, init?: RequestInit): Promise<Response> {
    await Promise.resolve();
    const path = url.slice(API.length);
    const forced = this.failures.get(path);
    if (forced !== undefined) return json({ message: "forced" }, forced);
    const auth = new Headers(init?.headers).get("authorization") ?? "";

    if (path === "/oauth2/token" && init?.method === "POST") {
      const expected = `Basic ${Buffer.from(`${APP_ID}:${CLIENT_SECRET}`).toString("base64")}`;
      if (auth !== expected) return json({ error: "invalid_client" }, 401);
      const form = new URLSearchParams(init.body as URLSearchParams);
      const user = this.codes.get(form.get("code") ?? "");
      if (form.get("grant_type") !== "authorization_code" || !user) return json({ error: "invalid_grant" }, 400);
      this.codes.delete(form.get("code") ?? ""); // codes are single use
      const accessToken = `access-${++this.issued}-${randomBytes(8).toString("hex")}`;
      this.tokens.set(accessToken, user);
      return json({
        access_token: accessToken,
        token_type: "Bearer",
        expires_in: 604800,
        refresh_token: "refresh-must-never-leave-the-server",
        scope: (user.scopes ?? ["identify", "guilds"]).join(" "),
      });
    }

    const user = this.tokens.get(auth.replace(/^Bearer /, ""));
    if (!user) return json({ message: "401: Unauthorized", code: 0 }, 401);
    if (path === "/oauth2/@me") {
      return json({
        application: { id: user.appId ?? APP_ID, name: "app" },
        scopes: user.scopes ?? ["identify", "guilds"],
        expires: new Date(Date.now() + (user.expiresInMs ?? 7 * 86_400_000)).toISOString(),
        user: { id: user.id, username: user.username, global_name: user.global_name ?? null },
      });
    }
    if (path === "/users/@me/guilds") return json((user.guilds ?? []).map((id) => ({ id, name: "g" })));
    return json({ message: "404" }, 404);
  }
}

export function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

export function discordProvider(discord: FakeDiscord, extra: { cacheMaxEntries?: number; now?: () => number } = {}) {
  return new DiscordProvider({ clientId: APP_ID, clientSecret: CLIENT_SECRET, apiBase: API, fetchFn: discord.fetch, ...extra });
}

export interface RunningApp {
  url: string;
  logs: string[];
  sessions: SessionIssuer;
  close(): Promise<void>;
}

export async function startApp(
  discord: FakeDiscord,
  opts: { devLogin?: boolean; allowChannelContexts?: boolean; limiter?: RateLimiter; sessions?: SessionIssuer } = {},
): Promise<RunningApp> {
  const logs: string[] = [];
  const logger = jsonLogger((line) => logs.push(line));
  const devLogin = opts.devLogin ?? false;
  const sessions = opts.sessions ?? sessionIssuer({ acceptDevSessions: devLogin });
  const broker = new Broker({
    provider: discordProvider(discord),
    sessions,
    logger,
    devLogin,
    allowChannelContexts: opts.allowChannelContexts ?? false,
  });
  const app = createApp({ broker, sessions, logger, devLogin, ...(opts.limiter ? { limiter: opts.limiter } : {}) });
  const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => { resolve(s); });
  });
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}`,
    logs,
    sessions,
    close: () => new Promise((resolve) => { server.close(() => { resolve(); }); }),
  };
}
