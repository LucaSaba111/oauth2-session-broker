import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { loadConfig, parseKeys } from "../src/config.ts";
import { redact } from "../src/log.ts";
import { sanitizeName } from "../src/identity.ts";

const keyValue = () => randomBytes(32).toString("base64url");
const BASE = {
  DISCORD_CLIENT_ID: "100000000000000001",
  DISCORD_CLIENT_SECRET: "a-very-secret-value-1234",
  SESSION_KEYS: `k1:${keyValue()}`,
};

describe("configuration", () => {
  it("loads a valid configuration with safe defaults", () => {
    const c = loadConfig(BASE);
    expect(c.devLogin).toBe(false);
    expect(c.allowChannelContexts).toBe(false);
    expect(c.session.ttlSeconds).toBe(900);
    expect(c.session.keys[0]!.secret.byteLength).toBe(32);
  });

  it("refuses to start with the dev login enabled in production", () => {
    expect(() => loadConfig({ ...BASE, NODE_ENV: "production", ALLOW_DEV_LOGIN: "1" })).toThrow(/ALLOW_DEV_LOGIN/);
    expect(loadConfig({ ...BASE, ALLOW_DEV_LOGIN: "1" }).devLogin).toBe(true);
  });

  it("does not treat ambiguous values as enabled", () => {
    expect(() => loadConfig({ ...BASE, ALLOW_DEV_LOGIN: "true" })).toThrow();
    expect(() => loadConfig({ ...BASE, ALLOW_DEV_LOGIN: "yes" })).toThrow();
  });

  it("refuses missing secrets without echoing any value", () => {
    for (const name of Object.keys(BASE)) {
      expect(() => loadConfig({ ...BASE, [name]: "" })).toThrow(name);
    }
    let message = "";
    try {
      loadConfig({ ...BASE, SESSION_KEYS: "k1:dG9vLXNob3J0" });
    } catch (err) {
      message = String(err);
    }
    expect(message).toMatch(/SESSION_KEYS/);
    expect(message).not.toContain("dG9vLXNob3J0");
    expect(message).not.toContain(BASE.DISCORD_CLIENT_SECRET);
  });

  it("parses a rotation key ring and rejects weak or duplicate keys", () => {
    expect(parseKeys(`new:${keyValue()},old:${keyValue()}`).map((k) => k.kid)).toEqual(["new", "old"]);
    expect(() => parseKeys("k1:c2hvcnQ")).toThrow(/32 bytes/);
    expect(() => parseKeys(keyValue())).toThrow(/key id/);
    expect(() => parseKeys(`a:${keyValue()},a:${keyValue()}`)).toThrow(/duplicate/);
  });

  it("validates numeric settings", () => {
    expect(() => loadConfig({ ...BASE, SESSION_TTL_SECONDS: "86400" })).toThrow();
    expect(() => loadConfig({ ...BASE, PORT: "abc" })).toThrow();
  });
});

describe("helpers", () => {
  it("redacts credential-like log fields", () => {
    expect(redact({ access_token: "x", clientSecret: "y", code: "z", Authorization: "w", user: "discord:1" })).toEqual({
      access_token: "[redacted]",
      clientSecret: "[redacted]",
      code: "[redacted]",
      Authorization: "[redacted]",
      user: "discord:1",
    });
  });

  it("sanitizes display names", () => {
    expect(sanitizeName("  Alice  ")).toBe("Alice");
    expect(sanitizeName("a\u202Eb\u0007c")).toBe("abc");
    expect(sanitizeName("\u200B\u200B")).toBe("User");
    expect(sanitizeName(undefined)).toBe("User");
    expect([...sanitizeName("😀".repeat(40))]).toHaveLength(32); // cut on code points, no broken surrogates
  });
});
