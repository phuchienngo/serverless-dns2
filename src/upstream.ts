/**
 * @fileoverview Talking to the upstream DoH resolver: hedged requests and
 * sharing one request between identical concurrent queries.
 */

import {
  FALLBACK_HEDGE_MS,
  FALLBACK_START_MS,
  HEDGE_MAX_MS,
  HEDGE_MIN_MS,
  SERVFAIL_HEDGE_WAIT_MS,
  SHARED_WAIT_MS,
  SLOW_UPSTREAM_MS,
  UPSTREAM,
  UPSTREAM_BACKUP,
  UPSTREAM_TIMEOUT_MS,
} from './config.js';
import {noSubnet} from './ecs.js';
import {describeError, logEvent} from './log.js';
import {buildQuery} from './query.js';
import {
  OPTION_ECS,
  RCODE_NOERROR,
  RCODE_NXDOMAIN,
  RCODE_REFUSED,
  RCODE_SERVFAIL,
} from './constants.js';
import {
  encodeName,
  FLAG_QR_OR_RA,
  optOptions,
  HEADER_BYTES,
  questionCount,
  rcodeOf,
  readRecords,
  u16,
  type DnsRecord,
} from './wire.js';
import {redirectedResult, redirectTarget} from './redirects.js';
import {minTtl} from './response.js';
import {Flight, waitAtMost} from './wait.js';
import type {Diagnostics, Question, Result} from './types.js';

interface UpstreamReply {
  body: Uint8Array;
  records: DnsRecord[];
  scope?: number;
}

const lower = (c: number) => (c >= 65 && c <= 90 ? c + 32 : c);

/**
 * @return Whether `reply` answers `query`: the same id and the same question
 *     (compared without regard to case, which an upstream may change). A reply
 *     with no question is only an error reply.
 */
function answers(query: Uint8Array, reply: Uint8Array): boolean {
  if (reply[0] !== query[0] || reply[1] !== query[1]) {
    return false;
  }
  if (questionCount(reply) === 0) {
    return ![RCODE_NOERROR, RCODE_NXDOMAIN].includes(rcodeOf(reply));
  }
  let end = HEADER_BYTES; // The end of the query's name.
  while (query[end] !== 0) {
    end += query[end] + 1;
  }
  end += 1 + 4; // Root label, type and class.
  if (questionCount(reply) !== 1 || reply.length < end) {
    return false;
  }
  for (let i = HEADER_BYTES; i < end; i++) {
    if (query[i] === reply[i]) continue;
    // Only letters in the name are case insensitive, never QTYPE or QCLASS.
    if (i >= end - 4 || lower(query[i]) !== lower(reply[i])) return false;
  }
  return true;
}

/**
 * RFC 7871 7.3: a reply that carries a subnet other than the one sent (family,
 * source prefix or address) must be dropped. No subnet in the reply means
 * scope 0, and a query that sent source prefix 0 has nothing to match.
 */
function validateSubnet(ecs: number[] | null, reply: UpstreamReply): void {
  // Never promote a /0 privacy request, fallback or missing echo.
  if (!ecs || !ecs[6]) return;
  const options = optOptions(reply.body, reply.records);
  for (const {code, data} of options) {
    if (code !== OPTION_ECS) continue;
    if (
      reply.scope !== undefined ||
      data.length !== ecs.length - 4 ||
      !data.every((b, i) => i === 3 || b === ecs[i + 4])
    ) {
      throw new Error('bad upstream response');
    }
    reply.scope = data[3];
  }
}

/**
 * Sends a query to one DoH resolver.
 */
async function post(
  url: string,
  wire: Uint8Array,
  ecs: number[] | null,
  controller: AbortController
): Promise<UpstreamReply> {
  const timer = setTimeout(() => controller.abort(), UPSTREAM_TIMEOUT_MS);
  try {
    const response = await fetch(url, {
      method: 'POST',
      headers: {
        'content-type': 'application/dns-message',
        accept: 'application/dns-message',
      },
      body: wire,
      signal: controller.signal,
    });
    if (!response.ok) {
      throw new Error(`upstream ${response.status}`);
    }
    const body = new Uint8Array(await response.arrayBuffer());
    if (
      body.length < HEADER_BYTES ||
      (body[2] & FLAG_QR_OR_RA) === 0 ||
      !answers(wire, body)
    ) {
      throw new Error('bad upstream response');
    }
    const reply = {body, records: readRecords(body)};
    validateSubnet(ecs, reply);
    return reply;
  } finally {
    clearTimeout(timer);
  }
}

// Most isolates never log a slow answer or a failure.
let host: string | undefined;
function upstreamHost(): string {
  return (host ??= new URL(UPSTREAM).host);
}

/** Logs an answer that took `elapsed` ms. */
function logSlow(elapsed: number, hedged: boolean): void {
  const host = upstreamHost();
  const ms = Math.round(elapsed);
  logEvent('warn', 'slow_upstream', `${host} answered in ${ms} ms`, {
    host,
    ms,
    hedged,
  });
}

/** Logs a query that failed on every try. */
function logFailure(error: unknown): void {
  const host = upstreamHost();
  const cause = describeError(error);
  logEvent(
    'error',
    'upstream_failed',
    `${host} failed: ${cause}`,
    {host, cause},
    error
  );
}

/** Recent upstream latency in ms (moving average), for the hedge delay. */
let latencyAverage = 30;

function recordLatency(started: number): void {
  const elapsed = Math.min(performance.now() - started, 300);
  latencyAverage = 0.8 * latencyAverage + 0.2 * elapsed;
}

/** A valid SERVFAIL is a last resort. Never initiate another request here. */
function preferSuccess(
  first: UpstreamReply,
  primary: Promise<UpstreamReply>,
  backup: Promise<UpstreamReply>,
  preservePrimary = false
): Promise<UpstreamReply> {
  const other = Promise.all([primary, backup]).then(
    ([a, b]) => {
      const peer = a === first ? b : a;
      const code = rcodeOf(peer.body);
      if (code === RCODE_NOERROR || code === RCODE_NXDOMAIN) return peer;
      return preservePrimary ? a : first;
    },
    () => first
  );
  return waitAtMost(other, SERVFAIL_HEDGE_WAIT_MS, first);
}

/**
 * Hedge the preferred lookup early. A speculative fallback is only used
 * on failure or REFUSED, so delay its retry (to UPSTREAM_BACKUP
 * if set, else to UPSTREAM, usually on the same connection), and the first
 * answer wins unless a running peer can rescue SERVFAIL.
 */
async function forward(
  question: Question['raw'],
  ecs: number[] | null,
  flags?: QueryFlags,
  fallbackNeeded?: () => boolean
): Promise<UpstreamReply> {
  const wire = buildQuery(question, ecs, flags);
  const primary = new AbortController();
  let hedged: AbortController | undefined;
  const delay = fallbackNeeded
    ? FALLBACK_HEDGE_MS
    : Math.min(HEDGE_MAX_MS, Math.max(HEDGE_MIN_MS, latencyAverage / 2));
  const started = performance.now();
  const preferred = post(UPSTREAM, wire, ecs, primary);
  let timer: ReturnType<typeof setTimeout> | null = null;
  const backup = new Promise<UpstreamReply>((resolve, reject) => {
    const retry = () => {
      if (hedged) return;
      if (fallbackNeeded && !fallbackNeeded()) {
        resolve(preferred);
        return;
      }
      if (flags?.debug) flags.debug.hedged = true;
      hedged = new AbortController();
      post(UPSTREAM_BACKUP ?? UPSTREAM, wire, ecs, hedged).then(
        resolve,
        reject
      );
    };
    timer = setTimeout(retry, delay);
    // Hedge a slow request, but retry a known failure immediately.
    void preferred.catch(retry);
  });
  try {
    let reply = await Promise.any([preferred, backup]);
    if (fallbackNeeded && !fallbackNeeded()) return reply;
    if (hedged && rcodeOf(reply.body) === RCODE_SERVFAIL) {
      reply = await preferSuccess(reply, preferred, backup);
    }
    recordLatency(started);
    const elapsed = performance.now() - started;
    if (elapsed > SLOW_UPSTREAM_MS) {
      logSlow(elapsed, hedged !== undefined);
    }
    return reply;
  } catch (error) {
    if (!fallbackNeeded || fallbackNeeded()) logFailure(error);
    throw error;
  } finally {
    clearTimeout(timer);
    if (hedged) {
      primary.abort();
      hedged.abort();
    }
  }
}

/** The DNSSEC flags of a query to the upstream resolver. */
export interface QueryFlags {
  dnssec: boolean;
  cd: boolean;
  ad: boolean;
  debug?: Diagnostics;
}

/**
 * @return The flags to ask the upstream with: those of the client's question.
 *     AD without DO asks for the AD flag only (RFC 6840 5.7).
 */
export function queryFlags(q: Question): QueryFlags {
  return {dnssec: q.dnssecOk, cd: q.cd, ad: q.ad && !q.dnssecOk};
}

/** For an explicit IPv4 /0 the normal two attempts have identical bytes.
 * Use the first successful DNS answer, with at most two requests total.
 * If neither succeeds preserve the primary DNS error when available.
 */
async function raceIdentical(
  wire: Uint8Array,
  ecs: number[]
): Promise<UpstreamReply> {
  const controllers = [new AbortController(), new AbortController()];
  const started = performance.now();
  const [primary, backup] = controllers.map(controller =>
    post(UPSTREAM, wire, ecs, controller)
  );
  try {
    const first = await Promise.any([primary, backup]);
    const code = rcodeOf(first.body);
    if (code !== RCODE_NOERROR && code !== RCODE_NXDOMAIN) {
      return await preferSuccess(first, primary, backup, true);
    }
    recordLatency(started);
    return first;
  } catch (error) {
    logFailure(error);
    throw error;
  } finally {
    for (const controller of controllers) controller.abort();
  }
}

/** Start /0 immediately after REFUSED or failure (RFC 7871 §7.1.3).
 * A stalled ECS request gets its normal hedge first. If it is still pending
 * at the fallback deadline, overlap /0 without overriding a valid ECS answer.
 */
export async function queryUpstream(
  question: Question['raw'],
  ecs: number[] | null,
  flags?: QueryFlags
): Promise<UpstreamReply> {
  const fallbackEcs = noSubnet();
  if (
    ecs &&
    fallbackEcs &&
    ecs.length === fallbackEcs.length &&
    ecs.every((byte, i) => byte === fallbackEcs[i])
  ) {
    return raceIdentical(buildQuery(question, ecs, flags), ecs);
  }
  const preferred = forward(question, ecs ?? fallbackEcs, flags);
  if (!ecs) {
    return preferred;
  }
  let needed = true;
  let fallback: Promise<UpstreamReply> | undefined;
  const startFallback = () => {
    fallback = forward(question, fallbackEcs, flags, () => needed);
    void fallback.catch(() => {}); // Only read if ECS is unusable.
  };
  // Preserve the parallel privacy race for an explicit IPv6 /0.
  if (!ecs[6]) startFallback();
  const timer = ecs[6] ? setTimeout(startFallback, FALLBACK_START_MS) : null;
  try {
    const reply = await preferred;
    if (rcodeOf(reply.body) !== RCODE_REFUSED) {
      needed = false;
      return reply;
    }
  } catch {
    // Transport failure on both preferred attempts.
  } finally {
    if (timer !== null) clearTimeout(timer);
  }
  return fallback ?? forward(question, fallbackEcs, flags, () => needed);
}

/**
 * Asks the upstream resolver, following a CDN redirect if one applies.
 */
export async function askUpstream(
  q: Question,
  ecs: number[] | null,
  flags: QueryFlags
): Promise<Result> {
  const target = redirectTarget(q);
  if (target) {
    const question = [...encodeName(target), ...u16(q.type), 0, 1];
    const {body, records} = await queryUpstream(question, ecs, flags);
    return redirectedResult(body, q, records);
  }
  const {body, records, scope} = await queryUpstream(q.raw, ecs, flags);
  body.set(u16(q.id), 0);
  if (questionCount(body) === 1) {
    body.set(q.raw, HEADER_BYTES); // The client's own case (RFC 4343).
  }
  return {body, ttl: minTtl(body, records), scope};
}

/** Queries in flight, so identical concurrent ones share one upstream call. */
const pending = new Map<string, Flight<Result>>();

/** Identity of the current lookup, used to share one Cache API read. */
export function currentLookup(key: string): Flight<Result> | undefined {
  return pending.get(key);
}

/** Forgets the latency average and the queries in flight (for tests). */
export function resetUpstream(): void {
  latencyAverage = 30;
  pending.clear();
}

/**
 * Copies a result for another client's question (same name, other id/case).
 */
function retarget({body, ttl}: Result, q: Question): Result {
  const copy = body.slice();
  copy.set(u16(q.id), 0);
  if (questionCount(body) === 1) {
    copy.set(q.raw, HEADER_BYTES);
  }
  return {body: copy, ttl};
}

/**
 * Starts `task` as the query in flight for `key`.
 * @param keepAlive Keeps the request running until the task is done, even if
 *     the request has its answer by then: other requests wait for the task.
 */
function startOwn(
  key: string,
  task: (isCurrent: () => boolean) => Promise<Result>,
  keepAlive?: (work: Promise<unknown>) => void,
  previous?: Flight<Result>
): Promise<Result> {
  let flight: Flight<Result> | undefined;
  const own = task(() => !flight || pending.get(key) === flight);
  flight = new Flight(own, previous);
  pending.set(key, flight);
  const done = () => {
    if (pending.get(key) === flight) {
      pending.delete(key);
    }
  };
  own.then(done, done);
  keepAlive?.(own.catch(() => {}));
  return own;
}

/** A waiter takes over a stalled lookup once for the entire group. */
export function coalesce(
  key: string,
  q: Question,
  task: (isCurrent: () => boolean) => Promise<Result>,
  keepAlive?: (work: Promise<unknown>) => void
): Promise<Result> {
  const flight = pending.get(key);
  if (!flight) return startOwn(key, task, keepAlive);
  return flight.join(
    SHARED_WAIT_MS,
    previous => startOwn(key, task, keepAlive, previous),
    shared => retarget(shared, q),
    () => pending.get(key)
  );
}
