// Bounded TTL cache with LRU eviction, plus de-duplication of concurrent lookups.
//
// Used to avoid calling the provider on every reconnect. Rules that the original code broke:
// - keys are SHA-256 digests, so raw bearer tokens are not kept around as map keys;
// - the cache has a hard size limit (expired entries were never removed before);
// - only successful lookups are stored: a failure is never cached.
import { createHash } from "node:crypto";

/** Derives a cache key from a credential. The namespace keeps different lookups apart. */
export function tokenKey(namespace: string, token: string): string {
  return createHash("sha256").update(namespace).update("\0").update(token).digest("base64url");
}

export interface CacheOptions {
  maxEntries: number;
  ttlMs: number;
  now?: () => number;
}

export class TtlLruCache<V> {
  readonly #entries = new Map<string, { value: V; expires: number }>();
  readonly #inflight = new Map<string, Promise<V>>();
  readonly #maxEntries: number;
  readonly #ttlMs: number;
  readonly #now: () => number;

  constructor(options: CacheOptions) {
    if (!Number.isInteger(options.maxEntries) || options.maxEntries < 1) throw new RangeError("maxEntries must be >= 1");
    if (!(options.ttlMs > 0)) throw new RangeError("ttlMs must be > 0");
    this.#maxEntries = options.maxEntries;
    this.#ttlMs = options.ttlMs;
    this.#now = options.now ?? Date.now;
  }

  get size(): number {
    return this.#entries.size;
  }

  get(key: string): V | undefined {
    const entry = this.#entries.get(key);
    if (!entry) return undefined;
    if (entry.expires <= this.#now()) {
      this.#entries.delete(key);
      return undefined;
    }
    // Map keeps insertion order: re-inserting marks the entry as most recently used.
    this.#entries.delete(key);
    this.#entries.set(key, entry);
    return entry.value;
  }

  /** `ttlMs` can only shorten the default TTL (e.g. to the remaining lifetime of a token). */
  set(key: string, value: V, ttlMs: number = this.#ttlMs): void {
    const ttl = Math.min(ttlMs, this.#ttlMs);
    this.#entries.delete(key);
    if (!(ttl > 0)) return;
    this.#entries.set(key, { value, expires: this.#now() + ttl });
    while (this.#entries.size > this.#maxEntries) {
      const oldest = this.#entries.keys().next().value;
      if (oldest === undefined) break;
      this.#entries.delete(oldest);
    }
  }

  delete(key: string): void {
    this.#entries.delete(key);
  }

  clear(): void {
    this.#entries.clear();
  }

  /**
   * Returns the cached value or runs `load` once, even if many callers ask at the same time.
   * Rejections are passed to every waiting caller and are not stored. `ttlMs` is read after `load`
   * has finished, so the loader can shorten the TTL based on what it found (e.g. token expiry).
   */
  async getOrLoad(key: string, load: () => Promise<V>, ttlMs?: () => number | undefined): Promise<V> {
    const hit = this.get(key);
    if (hit !== undefined) return hit;
    const pending = this.#inflight.get(key);
    if (pending) return pending;
    const promise = (async () => {
      try {
        const value = await load();
        this.set(key, value, ttlMs?.());
        return value;
      } finally {
        this.#inflight.delete(key);
      }
    })();
    this.#inflight.set(key, promise);
    return promise;
  }
}
