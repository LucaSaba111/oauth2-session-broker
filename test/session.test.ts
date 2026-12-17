import { randomBytes } from "node:crypto";
import { SignJWT, UnsecuredJWT, decodeProtectedHeader, decodeJwt } from "jose";
import { describe, expect, it } from "vitest";
import { SESSION_TYP, SessionIssuer } from "../src/session.ts";
import { key, sessionIssuer } from "./helpers.ts";

const ALICE = { provider: "discord", subject: "123456789012345678", name: "Alice" };
const GUILD = { kind: "group", id: "42" } as const;

async function forge(secret: Uint8Array, claims: Record<string, unknown>, header: Record<string, unknown> = {}) {
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT({ name: "x", prv: "discord", ctx: "g:42", ...claims })
    .setProtectedHeader({ alg: "HS256", typ: SESSION_TYP, kid: "k1", ...header })
    .setIssuer("test-issuer")
    .setAudience("test-app")
    .setSubject(typeof claims.sub === "string" ? claims.sub : "discord:1")
    .setJti("j")
    .setIssuedAt(now)
    .setNotBefore(now)
    .setExpirationTime(now + 60)
    .sign(secret);
}

describe("session tokens", () => {
  it("issues a short-lived token bound to user, provider and context", async () => {
    const k = key("2026-01");
    const sessions = sessionIssuer({ keys: [k] });
    const { token, expiresIn } = await sessions.issue(ALICE, GUILD);
    expect(expiresIn).toBe(900);
    expect(decodeProtectedHeader(token)).toEqual({ alg: "HS256", typ: SESSION_TYP, kid: "2026-01" });
    const claims = decodeJwt(token);
    expect(claims.exp! - claims.iat!).toBe(900);
    const s = await sessions.verify(token);
    expect(s).toMatchObject({ userId: "discord:123456789012345678", name: "Alice", provider: "discord", context: GUILD });
  });

  it("rejects a tampered payload", async () => {
    const sessions = sessionIssuer();
    const { token } = await sessions.issue(ALICE, GUILD);
    const [h, , sig] = token.split(".");
    const payload = Buffer.from(JSON.stringify({ ...decodeJwt(token), sub: "discord:1" })).toString("base64url");
    await expect(sessions.verify(`${h}.${payload}.${sig}`)).rejects.toMatchObject({ code: "invalid_session" });
  });

  it('rejects alg "none"', async () => {
    const token = new UnsecuredJWT({ sub: "discord:1", prv: "discord", ctx: "g:42" }).setIssuer("test-issuer").setAudience("test-app").encode();
    await expect(sessionIssuer().verify(token)).rejects.toMatchObject({ code: "invalid_session" });
  });

  it("rejects a token signed with another secret under a known kid", async () => {
    const forged = await forge(new Uint8Array(randomBytes(32)), {});
    await expect(sessionIssuer().verify(forged)).rejects.toMatchObject({ code: "invalid_session" });
  });

  it("rejects unknown kids and missing kids", async () => {
    const k = key("k1");
    const sessions = sessionIssuer({ keys: [k] });
    await expect(sessions.verify(await forge(k.secret, {}, { kid: "k9" }))).rejects.toMatchObject({ code: "invalid_session" });
    await expect(sessions.verify(await forge(k.secret, {}, { kid: undefined }))).rejects.toMatchObject({ code: "invalid_session" });
  });

  it("rejects expired tokens", async () => {
    let now = Date.now();
    const sessions = sessionIssuer({ ttlSeconds: 60, now: () => now });
    const { token } = await sessions.issue(ALICE, GUILD);
    now += 66_000; // ttl + default clock tolerance + 1 s
    await expect(sessions.verify(token)).rejects.toMatchObject({ code: "invalid_session" });
  });

  it("rejects tokens from another issuer or for another audience, even with the same key", async () => {
    const k = key();
    const issued = await sessionIssuer({ keys: [k] }).issue(ALICE, GUILD);
    await expect(sessionIssuer({ keys: [k], issuer: "other" }).verify(issued.token)).rejects.toMatchObject({ code: "invalid_session" });
    await expect(sessionIssuer({ keys: [k], audience: "other" }).verify(issued.token)).rejects.toMatchObject({ code: "invalid_session" });
  });

  it("rejects a JWT of another type signed with the same key (token confusion)", async () => {
    const k = key();
    const token = await forge(k.secret, {}, { typ: "JWT" });
    await expect(sessionIssuer({ keys: [k] }).verify(token)).rejects.toMatchObject({ code: "invalid_session" });
  });

  it("accepts tokens of a retired key during rotation, then stops when it is removed", async () => {
    const old = key("k1");
    const next = key("k2");
    const { token } = await sessionIssuer({ keys: [old] }).issue(ALICE, GUILD);
    const rotated = sessionIssuer({ keys: [next, old] });
    await expect(rotated.verify(token)).resolves.toMatchObject({ userId: "discord:123456789012345678" });
    expect(decodeProtectedHeader((await rotated.issue(ALICE, GUILD)).token).kid).toBe("k2");
    await expect(sessionIssuer({ keys: [next] }).verify(token)).rejects.toMatchObject({ code: "invalid_session" });
  });

  it("refuses dev sessions where the dev login is disabled, and dev identities outside the dev context", async () => {
    const k = key();
    const devSessions = sessionIssuer({ keys: [k], acceptDevSessions: true });
    const dev = await devSessions.issue({ provider: "dev", subject: "abc", name: "Dev" }, { kind: "dev" });
    await expect(devSessions.verify(dev.token)).resolves.toMatchObject({ provider: "dev" });
    await expect(sessionIssuer({ keys: [k] }).verify(dev.token)).rejects.toMatchObject({ code: "invalid_session" });
    const devInGuild = await forge(k.secret, { prv: "dev", ctx: "g:42", sub: "dev:abc" });
    await expect(devSessions.verify(devInGuild)).rejects.toMatchObject({ code: "invalid_session" });
    const discordInDev = await forge(k.secret, { prv: "discord", ctx: "dev" });
    await expect(devSessions.verify(discordInDev)).rejects.toMatchObject({ code: "invalid_session" });
  });

  it("rejects a subject that does not belong to the provider claim", async () => {
    const k = key();
    const token = await forge(k.secret, { prv: "corp" }); // sub is "discord:1"
    await expect(sessionIssuer({ keys: [k] }).verify(token)).rejects.toMatchObject({ code: "invalid_session" });
  });

  it("binds the session to its context", async () => {
    const sessions = sessionIssuer();
    const { token } = await sessions.issue(ALICE, GUILD);
    await expect(sessions.verifyFor(token, "g:42")).resolves.toMatchObject({ userId: "discord:123456789012345678" });
    await expect(sessions.verifyFor(token, "g:43")).rejects.toMatchObject({ code: "forbidden" });
    await expect(sessions.verifyFor(token, "c:42")).rejects.toMatchObject({ code: "forbidden" });
  });

  it("refuses oversized or non-string tokens before parsing", async () => {
    const sessions = sessionIssuer();
    for (const bad of [undefined, 42, "", "a".repeat(5000), "not.a.jwt"]) {
      await expect(sessions.verify(bad)).rejects.toMatchObject({ code: "invalid_session" });
    }
  });

  it("refuses weak configuration", () => {
    const base = { issuer: "i", audience: "a", acceptDevSessions: false };
    expect(() => new SessionIssuer({ ...base, ttlSeconds: 900, keys: [] })).toThrow();
    expect(() => new SessionIssuer({ ...base, ttlSeconds: 900, keys: [{ kid: "k", secret: new Uint8Array(16) }] })).toThrow(/32 bytes/);
    expect(() => new SessionIssuer({ ...base, ttlSeconds: 86_400, keys: [key()] })).toThrow();
    expect(() => new SessionIssuer({ ...base, ttlSeconds: 900, keys: [key("a"), key("a")] })).toThrow(/duplicate/);
  });
});
