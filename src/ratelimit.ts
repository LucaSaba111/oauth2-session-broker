// Per-client token bucket. Bounded: the buckets live in an LRU cache, so a flood of distinct
// addresses cannot grow memory without limit (the oldest buckets are dropped, which only ever
// gives those clients a fresh allowance).
import { TtlLruCache } from "./cache.ts";

export interface RateLimitOptions {
  /** Burst size. */
  capacity: number;
  /** Tokens added per second. */
  refillPerSecond: number;
  maxClients?: number;
  now?: () => number;
}

interface Bucket {
  tokens: number;
  updated: number;
}

export class RateLimiter {
  readonly #buckets: TtlLruCache<Bucket>;
  readonly #capacity: number;
  readonly #refill: number;
  readonly #now: () => number;

  constructor(options: RateLimitOptions) {
    this.#capacity = options.capacity;
    this.#refill = options.refillPerSecond;
    this.#now = options.now ?? Date.now;
    // A bucket idle long enough to be full again carries no information and can expire.
    const ttlMs = Math.ceil((options.capacity / options.refillPerSecond) * 1000) + 1000;
    this.#buckets = new TtlLruCache({ maxEntries: options.maxClients ?? 10_000, ttlMs, now: this.#now });
  }

  /** Number of clients currently tracked. */
  get clients(): number {
    return this.#buckets.size;
  }

  /** Returns 0 if the request is allowed, otherwise the seconds to wait. */
  take(client: string): number {
    const now = this.#now();
    const bucket = this.#buckets.get(client) ?? { tokens: this.#capacity, updated: now };
    bucket.tokens = Math.min(this.#capacity, bucket.tokens + ((now - bucket.updated) / 1000) * this.#refill);
    bucket.updated = now;
    let wait = 0;
    if (bucket.tokens >= 1) bucket.tokens -= 1;
    else wait = Math.ceil((1 - bucket.tokens) / this.#refill);
    this.#buckets.set(client, bucket);
    return wait;
  }
}
