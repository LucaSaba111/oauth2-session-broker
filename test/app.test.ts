// End to end over HTTP: client -> broker -> (fake) Discord -> session token -> protected route.
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { RateLimiter } from "../src/ratelimit.ts";
import { CLIENT_SECRET, FakeDiscord, OTHER_APP_ID, type RunningApp, sessionIssuer, startApp } from "./helpers.ts";

const ALICE = { id: "123456789012345678", username: "alice", global_name: "Alice", guilds: ["42"] };

let discord: FakeDiscord;
let app: RunningApp;

beforeEach(async () => {
  discord = new FakeDiscord();
  discord.addCode("good-code", ALICE);
  app = await startApp(discord);
});
afterEach(() => app.close());

const post = (path: string, body: unknown, headers: Record<string, string> = {}) =>
  fetch(`${app.url}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
const me = (token: string) => fetch(`${app.url}/api/me`, { headers: { Authorization: `Bearer ${token}` } });

describe("POST /api/token", () => {
  it("logs in, returns an app session and the Discord access token, never the secret or refresh token", async () => {
    const res = await post("/api/token", { code: "good-code", context: "g:42" });
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    const raw = await res.text();
    expect(raw).not.toContain(CLIENT_SECRET);
    expect(raw).not.toContain("refresh");
    const body = JSON.parse(raw) as Record<string, unknown>;
    expect(Object.keys(body).sort()).toEqual(
      ["access_token", "access_token_expires_in", "context", "expires_in", "session_token", "token_type"].sort(),
    );

    const who = await me(body.session_token as string);
    expect(who.status).toBe(200);
    expect(await who.json()).toMatchObject({ user_id: `discord:${ALICE.id}`, name: "Alice", context: "g:42" });
  });

  it("ignores any identity the client tries to supply", async () => {
    const res = await post("/api/token", { code: "good-code", context: "g:42", user_id: "discord:1", name: "admin", sub: "1" });
    const { session_token } = (await res.json()) as { session_token: string };
    expect(await (await me(session_token)).json()).toMatchObject({ user_id: `discord:${ALICE.id}`, name: "Alice" });
  });

  it("returns a generic error for a bad code, without provider details", async () => {
    const res = await post("/api/token", { code: "stolen-or-made-up", context: "g:42" });
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ error: "invalid_grant" });
  });

  it.each([
    ["missing code", { context: "g:42" }],
    ["non-string code", { code: 5, context: "g:42" }],
    ["oversized code", { code: "a".repeat(513), context: "g:42" }],
    ["code with spaces/control chars", { code: "a b\n", context: "g:42" }],
    ["missing context", { code: "good-code" }],
    ["malformed context", { code: "good-code", context: "g:../../admin" }],
    ["malformed code_verifier", { code: "good-code", context: "g:42", code_verifier: "short" }],
    ["array body", ["good-code"]],
  ])("rejects %s with 400 before calling Discord", async (_label, body) => {
    const res = await post("/api/token", body);
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: "invalid_request" });
    expect(discord.fetch).not.toHaveBeenCalled();
  });

  it("rejects malformed JSON, non-JSON bodies and oversized bodies", async () => {
    expect((await post("/api/token", "{not json")).status).toBe(400);
    expect((await post("/api/token", "code=good-code", { "Content-Type": "application/x-www-form-urlencoded" })).status).toBe(400);
    const big = await post("/api/token", { code: "good-code", context: "g:42", pad: "x".repeat(5000) });
    expect(big.status).toBe(413);
    expect(discord.fetch).not.toHaveBeenCalled();
  });

  it("refuses guilds the user is not a member of", async () => {
    const res = await post("/api/token", { code: "good-code", context: "g:43" });
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: "forbidden" });
  });

  it("never lets a provider user into the dev context, and refuses channel contexts by default", async () => {
    expect((await post("/api/token", { code: "good-code", context: "dev" })).status).toBe(403);
    expect((await post("/api/token", { code: "good-code", context: "c:777" })).status).toBe(403);
    expect(discord.fetch).not.toHaveBeenCalled(); // the code is not even spent
  });

  it("accepts channel contexts only when explicitly enabled", async () => {
    await app.close();
    app = await startApp(discord, { allowChannelContexts: true });
    expect((await post("/api/token", { code: "good-code", context: "c:777" })).status).toBe(200);
  });

  it("answers 503 when Discord is down", async () => {
    discord.failures.set("/oauth2/token", 502);
    const res = await post("/api/token", { code: "good-code", context: "g:42" });
    expect(res.status).toBe(503);
    expect(await res.json()).toEqual({ error: "provider_unavailable" });
  });

  it("rate limits per client", async () => {
    await app.close();
    app = await startApp(discord, { limiter: new RateLimiter({ capacity: 2, refillPerSecond: 0.01 }) });
    await post("/api/token", { code: "x", context: "g:42" });
    await post("/api/token", { code: "x", context: "g:42" });
    const res = await post("/api/token", { code: "x", context: "g:42" });
    expect(res.status).toBe(429);
    expect(Number(res.headers.get("retry-after"))).toBeGreaterThan(0);
    expect(discord.calls("/oauth2/token")).toBe(2);
  });
});

describe("POST /api/session (renewal)", () => {
  it("issues a new session from the Discord access token the client already holds", async () => {
    const login = (await (await post("/api/token", { code: "good-code", context: "g:42" })).json()) as { access_token: string };
    const res = await post("/api/session", { context: "g:42" }, { Authorization: `Bearer ${login.access_token}` });
    expect(res.status).toBe(200);
    const { session_token } = (await res.json()) as { session_token: string };
    expect((await me(session_token)).status).toBe(200);
  });

  it("refuses tokens issued to another Discord application", async () => {
    discord.addToken("foreign", { ...ALICE, appId: OTHER_APP_ID });
    const res = await post("/api/session", { context: "g:42" }, { Authorization: "Bearer foreign" });
    expect(res.status).toBe(401);
    expect(res.headers.get("www-authenticate")).toContain("invalid_token");
  });

  it("refuses requests without a bearer token", async () => {
    expect((await post("/api/session", { context: "g:42" })).status).toBe(401);
    expect((await post("/api/session", { context: "g:42" }, { Authorization: "Basic abc" })).status).toBe(401);
  });
});

describe("protected route", () => {
  it("rejects missing, forged and foreign session tokens", async () => {
    expect((await fetch(`${app.url}/api/me`)).status).toBe(401);
    expect((await me("eyJhbGciOiJub25lIn0.eyJzdWIiOiJkaXNjb3JkOjEifQ.")).status).toBe(401);
    const foreign = await sessionIssuer().issue({ provider: "discord", subject: "1", name: "x" }, { kind: "group", id: "42" });
    const res = await me(foreign.token); // valid JWT, but signed by another deployment's key
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ error: "invalid_session" });
  });
});

describe("dev login", () => {
  it("does not exist unless enabled", async () => {
    expect((await post("/api/dev-session", {})).status).toBe(404);
  });

  it("when enabled, only yields dev-context sessions that production refuses", async () => {
    await app.close();
    app = await startApp(discord, { devLogin: true });
    const res = await post("/api/dev-session", {});
    expect(res.status).toBe(200);
    const { session_token } = (await res.json()) as { session_token: string };
    await expect(app.sessions.verifyFor(session_token, "dev")).resolves.toMatchObject({ provider: "dev" });
    await expect(app.sessions.verifyFor(session_token, "g:42")).rejects.toMatchObject({ code: "forbidden" });
  });
});

describe("logging", () => {
  it("never writes codes, tokens or secrets to the log", async () => {
    const login = (await (await post("/api/token", { code: "good-code", context: "g:42" })).json()) as Record<string, string>;
    await post("/api/token", { code: "wrong-code-value", context: "g:42" });
    await post("/api/session", { context: "g:43" }, { Authorization: `Bearer ${login.access_token}` });
    await me("forged.session.token");
    const log = app.logs.join("\n");
    expect(app.logs.length).toBeGreaterThanOrEqual(4);
    for (const secret of ["good-code", "wrong-code-value", login.access_token!, login.session_token!, CLIENT_SECRET, "refresh"]) {
      expect(log).not.toContain(secret);
    }
    expect(log).toContain(`discord:${ALICE.id}`); // audit trail keeps who did what
  });
});
