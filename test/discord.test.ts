import { beforeEach, describe, expect, it } from "vitest";
import type { DiscordProvider } from "../src/providers/discord.ts";
import { API, APP_ID, CLIENT_SECRET, FakeDiscord, OTHER_APP_ID, discordProvider, json } from "./helpers.ts";

const ALICE = { id: "123456789012345678", username: "alice", global_name: "Alice", guilds: ["42"] };
const BOB = { id: "223456789012345678", username: "bob", global_name: "Bob" };

let discord: FakeDiscord;
let provider: DiscordProvider;

beforeEach(() => {
  discord = new FakeDiscord();
  provider = discordProvider(discord);
});

describe("code exchange", () => {
  it("authenticates with the client secret server-side and returns the verified identity", async () => {
    discord.addCode("good-code", ALICE);
    const login = await provider.exchangeCode({ code: "good-code" });
    expect(login.identity).toEqual({ provider: "discord", subject: ALICE.id, name: "Alice" });
    expect(login.scopes.has("guilds")).toBe(true);

    const [url, init] = discord.fetch.mock.calls[0]!;
    expect(url).toBe(`${API}/oauth2/token`);
    expect(url).not.toContain(CLIENT_SECRET); // never in a URL (proxy and access logs)
    const form = new URLSearchParams(init!.body as URLSearchParams);
    expect(form.get("grant_type")).toBe("authorization_code");
    expect(form.get("client_secret")).toBeNull(); // sent as HTTP Basic instead
    expect(new Headers(init!.headers).get("authorization")).toMatch(/^Basic /);
  });

  it("drops the refresh token", async () => {
    discord.addCode("good-code", ALICE);
    const login = await provider.exchangeCode({ code: "good-code" });
    expect(JSON.stringify(login)).not.toContain("refresh");
  });

  it("maps a rejected or replayed code to invalid_grant", async () => {
    discord.addCode("good-code", ALICE);
    await provider.exchangeCode({ code: "good-code" });
    await expect(provider.exchangeCode({ code: "good-code" })).rejects.toMatchObject({ code: "invalid_grant" });
    await expect(provider.exchangeCode({ code: "made-up" })).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it.each([429, 500, 502, 503])("reports provider status %i as unavailable, not as a bad code", async (status) => {
    discord.failures.set("/oauth2/token", status);
    await expect(provider.exchangeCode({ code: "x" })).rejects.toMatchObject({ code: "provider_unavailable", status: 503 });
  });

  it("handles network errors, timeouts and oversized or malformed responses", async () => {
    const cases: (() => Promise<Response>)[] = [
      () => Promise.reject(new TypeError("fetch failed")),
      () => Promise.reject(new DOMException("timeout", "TimeoutError")),
      () => Promise.resolve(new Response("x".repeat(300 * 1024))),
      () => Promise.resolve(new Response("<html>not json</html>")),
      () => Promise.resolve(json({ access_token: "a", token_type: "mac" })),
      () => Promise.resolve(json({ token_type: "Bearer" })),
    ];
    for (const respond of cases) {
      discord.fetch.mockImplementationOnce(respond);
      await expect(provider.exchangeCode({ code: "x" })).rejects.toMatchObject({ code: "provider_unavailable" });
    }
  });

  it("requires the identify scope", async () => {
    discord.addCode("good-code", { ...ALICE, scopes: ["guilds"] });
    await expect(provider.exchangeCode({ code: "good-code" })).rejects.toMatchObject({ code: "insufficient_scope" });
  });

  it("sanitizes display names coming from the provider", async () => {
    discord.addCode("c1", { ...ALICE, global_name: "\u202Eevil\u200B name\u0000 " + "x".repeat(50) });
    const { identity } = await provider.exchangeCode({ code: "c1" });
    for (const ch of ["\u202E", "\u200B", "\u0000"]) expect(identity.name).not.toContain(ch);
    expect([...identity.name].length).toBeLessThanOrEqual(32);
    expect(identity.name.startsWith("evil name")).toBe(true);
  });

  it("rejects a user object without a valid snowflake id", async () => {
    discord.addCode("c1", { ...ALICE, id: "../../admin" });
    await expect(provider.exchangeCode({ code: "c1" })).rejects.toMatchObject({ code: "provider_unavailable" });
  });

  it("refuses to start without credentials", async () => {
    const { DiscordProvider } = await import("../src/providers/discord.ts");
    expect(() => new DiscordProvider({ clientId: "", clientSecret: CLIENT_SECRET })).toThrow();
    expect(() => new DiscordProvider({ clientId: APP_ID, clientSecret: "" })).toThrow();
  });
});

describe("access token validation (renewal)", () => {
  it("rejects a valid Discord token issued to another application (token substitution)", async () => {
    discord.addToken("foreign-token", { ...ALICE, appId: OTHER_APP_ID });
    await expect(provider.identityFromAccessToken("foreign-token")).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("rejects unknown, empty and oversized tokens", async () => {
    await expect(provider.identityFromAccessToken("nope")).rejects.toMatchObject({ code: "invalid_grant" });
    await expect(provider.identityFromAccessToken("")).rejects.toMatchObject({ code: "invalid_grant" });
    await expect(provider.identityFromAccessToken("a".repeat(3000))).rejects.toMatchObject({ code: "invalid_grant" });
    expect(discord.fetch).toHaveBeenCalledTimes(1); // the last two never reach Discord
  });

  it("rejects a token that Discord reports as already expired", async () => {
    discord.addToken("old", { ...ALICE, expiresInMs: -1000 });
    await expect(provider.identityFromAccessToken("old")).rejects.toMatchObject({ code: "invalid_grant" });
  });
});

describe("cache", () => {
  it("serves repeated validations of the same token from cache", async () => {
    discord.addToken("t-alice", ALICE);
    await provider.identityFromAccessToken("t-alice");
    await provider.identityFromAccessToken("t-alice");
    expect(discord.calls("/oauth2/@me")).toBe(1);
  });

  it("collapses concurrent validations into one provider call", async () => {
    discord.addToken("t-alice", ALICE);
    await Promise.all(Array.from({ length: 20 }, () => provider.identityFromAccessToken("t-alice")));
    expect(discord.calls("/oauth2/@me")).toBe(1);
  });

  it("never returns one user's identity for another user's token", async () => {
    discord.addToken("t-alice", ALICE);
    discord.addToken("t-bob", BOB);
    const [a, b] = await Promise.all([provider.identityFromAccessToken("t-alice"), provider.identityFromAccessToken("t-bob")]);
    expect(a.identity.subject).toBe(ALICE.id);
    expect(b.identity.subject).toBe(BOB.id);
  });

  it("does not cache failures (a 401 or an outage cannot be pinned on a token)", async () => {
    await expect(provider.identityFromAccessToken("late")).rejects.toMatchObject({ code: "invalid_grant" });
    discord.failures.set("/oauth2/@me", 503);
    discord.addToken("late", ALICE);
    await expect(provider.identityFromAccessToken("late")).rejects.toMatchObject({ code: "provider_unavailable" });
    discord.failures.clear();
    await expect(provider.identityFromAccessToken("late")).resolves.toMatchObject({ identity: { subject: ALICE.id } });
  });

  it("never keeps an identity longer than the token lives", async () => {
    let now = Date.now();
    provider = discordProvider(discord, { now: () => now });
    discord.addToken("short", { ...ALICE, expiresInMs: 10_000 });
    await provider.identityFromAccessToken("short");
    now += 11_000;
    discord.tokens.delete("short"); // Discord no longer knows it
    await expect(provider.identityFromAccessToken("short")).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("is bounded in size", async () => {
    provider = discordProvider(discord, { cacheMaxEntries: 2 });
    for (const t of ["t1", "t2", "t3"]) discord.addToken(t, ALICE);
    for (const t of ["t1", "t2", "t3", "t1"]) await provider.identityFromAccessToken(t);
    expect(discord.calls("/oauth2/@me")).toBe(4); // t1 was evicted by t3
  });
});

describe("guild membership", () => {
  const login = (scopes = ["identify", "guilds"]) => ({ accessToken: "t-alice", scopes: new Set(scopes) });

  beforeEach(() => {
    discord.addToken("t-alice", ALICE);
  });

  it("allows members and refuses non-members", async () => {
    await expect(provider.isMember(login(), "42")).resolves.toBe(true);
    await expect(provider.isMember(login(), "43")).resolves.toBe(false);
    expect(discord.calls("/users/@me/guilds")).toBe(1); // second check served from cache
  });

  it("requires the guilds scope", async () => {
    await expect(provider.isMember(login(["identify"]), "42")).rejects.toMatchObject({ code: "insufficient_scope" });
  });

  it("does not call Discord for an id that is not a snowflake", async () => {
    await expect(provider.isMember(login(), "42/../x")).resolves.toBe(false);
    expect(discord.calls("/users/@me/guilds")).toBe(0);
  });

  it("reports a guild list outage as unavailable", async () => {
    discord.failures.set("/users/@me/guilds", 500);
    await expect(provider.isMember(login(), "42")).rejects.toMatchObject({ code: "provider_unavailable" });
  });
});
