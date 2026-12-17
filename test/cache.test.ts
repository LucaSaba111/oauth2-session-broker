import { describe, expect, it, vi } from "vitest";
import { TtlLruCache, tokenKey } from "../src/cache.ts";
import { RateLimiter } from "../src/ratelimit.ts";

function clock(start = 1_000_000) {
  let t = start;
  return { now: () => t, advance: (ms: number) => { t += ms; } };
}

describe("TtlLruCache", () => {
  it("never grows past maxEntries and evicts the least recently used entry", () => {
    const cache = new TtlLruCache<number>({ maxEntries: 3, ttlMs: 60_000 });
    cache.set("a", 1);
    cache.set("b", 2);
    cache.set("c", 3);
    expect(cache.get("a")).toBe(1); // "a" becomes most recently used
    cache.set("d", 4);
    cache.set("e", 5);
    expect(cache.size).toBe(3);
    expect(cache.get("b")).toBeUndefined();
    expect(cache.get("c")).toBeUndefined();
    expect(cache.get("a")).toBe(1);
  });

  it("expires entries and removes them on access", () => {
    const c = clock();
    const cache = new TtlLruCache<string>({ maxEntries: 10, ttlMs: 1000, now: c.now });
    cache.set("k", "v");
    c.advance(999);
    expect(cache.get("k")).toBe("v");
    c.advance(1);
    expect(cache.get("k")).toBeUndefined();
    expect(cache.size).toBe(0);
  });

  it("lets a caller shorten the TTL but never extend it, and skips non-positive TTLs", () => {
    const c = clock();
    const cache = new TtlLruCache<string>({ maxEntries: 10, ttlMs: 1000, now: c.now });
    cache.set("long", "v", 10_000_000);
    cache.set("short", "v", 10);
    cache.set("dead", "v", 0);
    expect(cache.get("dead")).toBeUndefined();
    c.advance(11);
    expect(cache.get("short")).toBeUndefined();
    c.advance(1000);
    expect(cache.get("long")).toBeUndefined();
  });

  it("runs one load for concurrent callers of the same key", async () => {
    const cache = new TtlLruCache<number>({ maxEntries: 10, ttlMs: 1000 });
    const load = vi.fn(async () => { await new Promise((r) => setTimeout(r, 5)); return 42; });
    const results = await Promise.all(Array.from({ length: 10 }, () => cache.getOrLoad("k", load)));
    expect(results).toEqual(Array(10).fill(42));
    expect(load).toHaveBeenCalledTimes(1);
  });

  it("does not cache failures", async () => {
    const cache = new TtlLruCache<number>({ maxEntries: 10, ttlMs: 1000 });
    await expect(cache.getOrLoad("k", () => Promise.reject(new Error("down")))).rejects.toThrow("down");
    await expect(cache.getOrLoad("k", () => Promise.resolve(7))).resolves.toBe(7);
  });

  it("rejects nonsensical limits", () => {
    expect(() => new TtlLruCache({ maxEntries: 0, ttlMs: 1 })).toThrow();
    expect(() => new TtlLruCache({ maxEntries: 1, ttlMs: 0 })).toThrow();
  });
});

describe("tokenKey", () => {
  it("does not contain the token and separates namespaces", () => {
    const token = "secret-access-token-value";
    const a = tokenKey("discord:auth", token);
    expect(a).not.toContain(token);
    expect(a).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(tokenKey("discord:guilds", token)).not.toBe(a);
    expect(tokenKey("discord:auth", `${token}x`)).not.toBe(a);
  });
});

describe("RateLimiter", () => {
  it("allows a burst, then asks to wait, then refills", () => {
    const c = clock();
    const limiter = new RateLimiter({ capacity: 2, refillPerSecond: 1, now: c.now });
    expect(limiter.take("ip")).toBe(0);
    expect(limiter.take("ip")).toBe(0);
    expect(limiter.take("ip")).toBe(1);
    expect(limiter.take("other")).toBe(0); // per client
    c.advance(1000);
    expect(limiter.take("ip")).toBe(0);
  });

  it("keeps memory bounded under a flood of distinct clients", () => {
    const limiter = new RateLimiter({ capacity: 1, refillPerSecond: 1, maxClients: 100 });
    for (let i = 0; i < 10_000; i++) limiter.take(`10.0.${i >> 8}.${i & 255}`);
    expect(limiter.clients).toBe(100);
    expect(limiter.take("10.0.39.15")).toBeGreaterThan(0); // the most recent clients are still limited
  });
});
