/**
 * @fileoverview Two-tier answer cache, after RethinkDNS: a small LRU in the
 * isolate's memory (free to read) in front of the Cloudflare Cache API (shared
 * by all isolates in a data center, but each read costs a few milliseconds).
 */

import {
  LOCAL_CACHE_SIZE,
  MIN_CACHE_TTL,
  REFRESH_EARLY_MS,
  SHARED_WAIT_MS,
  STALE_MAX_S,
  STALE_TTL,
} from './config.js';
import {RCODE_NOERROR, RCODE_NXDOMAIN, TYPE_OPT} from './constants.js';
import {
  HEADER_BYTES,
  isTruncated,
  questionCount,
  rcodeOf,
  readRecords,
} from './wire.js';
import {Flight, LATE} from './wait.js';
import type {Question, Result} from './types.js';

/** A cached response. `storedAt` is in milliseconds, `ttl` in seconds. */
interface Entry {
  body: Uint8Array;
  storedAt: number;
  ttl: number;
  /** Byte offsets of TTL fields, recorded on the first hit. */
  ttlOffsets?: number[];
}

/** Least-recently-used cache backed by a Map (which keeps insert order). */
class LruCache {
  private readonly entries = new Map<string, Entry>();

  constructor(private readonly capacity: number) {}

  get(key: string): Entry | undefined {
    const entry = this.entries.get(key);
    if (entry) {
      this.entries.delete(key);
      this.entries.set(key, entry);
    }
    return entry;
  }

  clear(): void {
    this.entries.clear();
  }

  put(key: string, entry: Entry): void {
    this.entries.delete(key);
    this.entries.set(key, entry);
    if (this.entries.size > this.capacity) {
      const oldest = this.entries.keys().next();
      if (!oldest.done) {
        this.entries.delete(oldest.value);
      }
    }
  }
}

const localCache = new LruCache(LOCAL_CACHE_SIZE);
// A completed miss is still useful to another request joining the same
// upstream lookup. A new owner gets a new read, even for the same DNS key.
const reads = new WeakMap<Flight<Result>, Flight<Entry | null>>();

/** Empties the memory cache (for tests). */
export function resetCache(): void {
  localCache.clear();
}

/** A cached answer for a question; `refresh` asks the caller to renew it. */
export interface Hit {
  result: Result;
  refresh: boolean;
}

type Freshness = 'fresh' | 'early' | 'stale' | 'expired';

/**
 * @param now Milliseconds.
 * @return `early` is a fresh entry about to expire (renewed with a small
 *     chance on each use, so that clients rarely wait); `stale` is expired but
 *     still servable.
 */
function classify(entry: Entry, now: number): Freshness {
  const remaining = entry.storedAt + entry.ttl * 1000 - now;
  if (remaining <= -STALE_MAX_S * 1000) {
    return 'expired';
  }
  if (remaining <= 0) {
    return 'stale';
  }
  return remaining < REFRESH_EARLY_MS && Math.random() < 1 / 6
    ? 'early'
    : 'fresh';
}

/**
 * Turns an entry into a hit for `q`, with every answer TTL set to the time
 * left in the cache (or a short one for a stale answer).
 * @param now Milliseconds.
 */
function serve(
  entry: Entry,
  q: Question,
  now: number,
  freshness = classify(entry, now)
): Hit | null {
  if (
    freshness === 'expired' ||
    entry.body.length < HEADER_BYTES + q.raw.length
  ) {
    return null;
  }
  const body = entry.body.slice();
  const remaining =
    freshness === 'stale'
      ? STALE_TTL
      : Math.max(
          1,
          Math.ceil((entry.storedAt + entry.ttl * 1000 - now) / 1000)
        );
  const view = new DataView(body.buffer);
  view.setUint16(0, q.id);
  body.set(q.raw, HEADER_BYTES); // Same length as stored; restores the client's case.
  try {
    entry.ttlOffsets ??= readRecords(body)
      .filter(r => r.type !== TYPE_OPT)
      .map(r => r.start + 4);
    for (const offset of entry.ttlOffsets) view.setUint32(offset, remaining);
  } catch {
    return null; // An entry that does not parse is treated as a miss.
  }
  return {
    result: {
      body,
      ttl: remaining,
      hit: true,
      stale: freshness === 'stale',
    },
    refresh: freshness !== 'fresh',
  };
}

/**
 * Looks an answer up in the isolate's memory (instant).
 */
export function lookupLocal(key: string, q: Question): Hit | null {
  const entry = localCache.get(key);
  return entry ? serve(entry, q, Date.now()) : null;
}

/** Checks freshness once and defers preparing the answer until it is used. */
export function lookupFreshLocal(
  key: string,
  q: Question
): (() => Result | null) | null {
  const entry = localCache.get(key);
  if (!entry || classify(entry, Date.now()) !== 'fresh') {
    return null;
  }
  const expiresAt = entry.storedAt + entry.ttl * 1000;
  return () => {
    const now = Date.now();
    return now < expiresAt
      ? (serve(entry, q, now, 'fresh')?.result ?? null)
      : null;
  };
}

/** Read the response stream in the owning request only. */
async function readEntry(cache: Cache, key: string): Promise<Entry | null> {
  const hit = await cache.match(new Request(key));
  if (!hit) {
    return null;
  }
  const entry = {
    body: new Uint8Array(await hit.arrayBuffer()),
    storedAt: Number(hit.headers.get('x-t')) * 1000,
    ttl: Number(hit.headers.get('x-ttl')),
  };
  if (!(entry.storedAt > 0 && entry.ttl > 0)) {
    return null;
  }
  return entry;
}

/** Share bytes and timestamps, never a Response or a client-specific packet. */
export async function lookupShared(
  cache: Cache | undefined,
  key: string,
  q: Question,
  owner?: Flight<Result>,
  keepAlive?: (promise: Promise<unknown>) => void
): Promise<Hit | null> {
  if (!cache) return null;
  const active = owner && reads.get(owner);
  let entry: Entry | null;
  if (active) {
    const value = await active.waitFor(SHARED_WAIT_MS);
    if (value === LATE) return null;
    entry = value;
  } else {
    const reading = readEntry(cache, key).catch(() => null);
    if (owner) reads.set(owner, new Flight(reading));
    keepAlive?.(reading);
    entry = await reading;
  }
  if (!entry) return null;
  const result = serve(entry, q, Date.now());
  if (result) {
    // A Cache API read can finish after an upstream refresh. Timestamps
    // in the shared cache have only second precision, so prefer RAM on ties.
    const current = localCache.get(key);
    if (!current || current.storedAt < entry.storedAt)
      localCache.put(key, entry);
  }
  return result;
}

/**
 * Stores a response in both tiers, unless it is an error or truncated.
 */
export function store(
  cache: Cache | undefined,
  key: string,
  {body, ttl}: Result,
  waitUntil?: (promise: Promise<unknown>) => void
): void {
  const rcode = rcodeOf(body);
  if (
    (rcode !== RCODE_NOERROR && rcode !== RCODE_NXDOMAIN) ||
    questionCount(body) !== 1 ||
    isTruncated(body)
  ) {
    return;
  }

  const entry = {
    body,
    storedAt: Date.now(),
    ttl: Math.max(ttl, MIN_CACHE_TTL),
  };
  localCache.put(key, entry);
  if (!cache) {
    return;
  }

  const stored = cache.put(
    new Request(key),
    new Response(body, {
      headers: {
        // Kept past its TTL so that it can be served stale.
        'cache-control': `public, max-age=${entry.ttl + STALE_MAX_S}`,
        'x-t': String(Math.floor(entry.storedAt / 1000)),
        'x-ttl': String(entry.ttl),
      },
    })
  );
  if (waitUntil) {
    waitUntil(stored);
  }
}
