/**
 * @fileoverview Resolves one question: local answers, blocking, the caches and
 * the upstream resolver. Shared by the `/dns-query` and `/resolve` endpoints.
 */

import {
  failedRecently,
  forgetFailure,
  recordFailure,
  lookupFreshLocal,
  lookupLocal,
  lookupShared,
  lookupScoped,
  startRead,
  store,
  type Hit,
} from './cache.js';
import {rememberDenial, lookupDenial} from './negative.js';
import {SERVFAIL_CACHE_WAIT_MS, SHARED_WAIT_MS} from './config.js';
import {blockReason, nxdomain, screen} from './blocking.js';
import {
  EDE_CACHED_ERROR,
  EDE_NETWORK_ERROR,
  EDE_STALE_ANSWER,
  EDE_STALE_NXDOMAIN,
  OPTION_ECS,
  RCODE_NXDOMAIN,
  RCODE_SERVFAIL,
  TTL_DISCOVERY,
  TTL_FAILURE,
  TYPE_A,
  TYPE_AAAA,
  TYPE_HTTPS,
} from './constants.js';
import {
  makeRecord,
  copyRd,
  type OptEdit,
  edeOption,
  respond,
  rewriteOpt,
  stripOpt,
} from './response.js';
import {encodeName, parseAnswers, rcodeOf} from './wire.js';
import {waitAtMost} from './wait.js';
import {makeQuestion} from './query.js';
import {cookieOption} from './cookie.js';
import {ipv4onlyAnswer, withDns64} from './dns64.js';
import {addEch, startEchProbe} from './ech.js';
import {clientEcsReply, ecsEnabled, makeEcs} from './ecs.js';
import {ddrAnswer, isDdr, localAnswer, typeAnswer} from './local.js';
import type {Question, ResolveOptions, Result} from './types.js';
import {askUpstream, coalesce, currentLookup, queryFlags} from './upstream.js';

/** Names that need no escaping in a URL (the usual case: faster to test). */
const SAFE_NAME = /^[a-z0-9.-]+$/;

/**
 * Cache key: name, type, client subnet and DNSSEC flags.
 * @return A URL, as the Cache API only accepts requests as keys.
 */
function cacheKey(host: string, q: Question, ecs: number[] | null): string {
  const subnet = ecs ? ecs.slice(4).join('-') : 'none';
  const {dnssec, cd, ad} = queryFlags(q);
  const flags = `${+dnssec}${+cd}${+ad}`;
  const name = SAFE_NAME.test(q.name) ? q.name : encodeURIComponent(q.name);
  return `https://${host}/__cache/${name}/${q.type}/${subnet}/${flags}`;
}

/** Where DNS64 keeps what it makes: the cache key, in a space of its own. */
function dns64Key(q: Question, options: ResolveOptions): string {
  return `${cacheKey(options.host, q, ecsOf(options))}/dns64`;
}

/**
 * Whether the client chose its subnet (`options.ecs` is an option, which may be
 * an empty one asking not to be located) rather than leaving it to its IP.
 */
function clientChoseEcs(options: ResolveOptions): boolean {
  return ecsEnabled() && !!options.ecs;
}

/**
 * The client subnet to send: the one chosen by the client, else its IP's;
 * null for none (or with ECS turned off).
 */
function ecsOf(options: ResolveOptions): number[] | null {
  if (!ecsEnabled()) {
    return null;
  }
  if (options.ecs !== undefined) {
    return options.ecs;
  }
  return options.ip ? makeEcs(options.ip) : null;
}

/**
 * The DDR answer (RFC 9462 4): the SVCB record naming this gateway, and the
 * A and AAAA records of its host name in the additional section, which save
 * the client a round trip. The addresses are left out if they cannot be had.
 */
async function ddrResult(
  q: Question,
  options: ResolveOptions
): Promise<Result> {
  const {host} = options;
  const owner = encodeName(host);
  const lookups = await Promise.allSettled(
    [TYPE_A, TYPE_AAAA].map(async type =>
      // Same options for both, and no subnet, so that they share cache entries.
      answer(makeQuestion(host, type), {...options, ecs: null})
    )
  );
  const hints = lookups.flatMap(lookup => {
    if (lookup.status !== 'fulfilled') {
      return [];
    }
    const {body} = lookup.value;
    return parseAnswers(body)
      .filter(r => r.type === TYPE_A || r.type === TYPE_AAAA)
      .map(r => {
        return makeRecord(
          r.type,
          Math.min(r.ttl, TTL_DISCOVERY),
          [...body.subarray(r.data, r.end)],
          owner
        );
      });
  });
  return {body: ddrAnswer(q, host, hints), ttl: TTL_DISCOVERY};
}

/**
 * Resolves a question.
 * @throws If the upstream resolver fails.
 */
export async function resolve(
  q: Question,
  options: ResolveOptions
): Promise<Result> {
  const answer = resolveQuestion(q, options);
  const result = answer instanceof Promise ? await answer : answer;
  const cookie = q.cookie
    ? await cookieOption(q, options.ip, options.env.COOKIE_SECRET)
    : null;
  const body = shape(q, result, options, cookie);
  return body === result.body ? result : {...result, body};
}

/**
 * @param chosen Whether the client chose its subnet.
 * @param ecs The subnet option the client sent, if any.
 * @return How to edit the ECS option of the response: dropped for a client
 *     that did not choose a subnet, else the client's own subnet echoed back.
 */
function ecsEdit(
  chosen: boolean,
  ecs: Uint8Array | null | undefined,
  scope?: number
): Pick<OptEdit, 'remove' | 'replace'> {
  if (!chosen || (!ecs && scope !== undefined)) {
    return {remove: OPTION_ECS};
  }
  if (!ecs) {
    return {};
  }
  return {
    replace: {
      code: OPTION_ECS,
      withData: data =>
        scope === undefined
          ? clientEcsReply(data, ecs)
          : [
              ...ecs.subarray(0, 3),
              Math.min(ecs[2], scope),
              ...ecs.subarray(4),
            ],
      // No subnet in the reply means scope 0 (RFC 7871 7.3), and a client
      // that sent one gets one back (7.2.2).
      whenMissing: [...ecs.subarray(0, 3), 0, ...ecs.subarray(4)],
    },
  };
}

/**
 * Shapes an answer for the client that asked: its RD flag, the EDNS parts
 * (an OPT record only if it sent one, ECS as it sent it, EDE for a stale
 * answer, a cookie, padding last so that the size is final).
 */
function shape(
  q: Question,
  result: Result,
  options: ResolveOptions,
  cookie: number[] | null
): Uint8Array {
  const body = copyRd(result.body, q.rd);
  if (!body[10] && !body[11]) return body; // No additional records to edit.
  if (!q.edns) {
    // The upstream always sends an OPT record; a client that sent none must
    // not get one (RFC 6891).
    return stripOpt(body);
  }
  const added: number[][] = [];
  if (result.hit && rcodeOf(body) === RCODE_SERVFAIL) {
    // RFC 8914 §4.14. Preserve EDE 23 as well for a cached network error.
    added.push(edeOption(EDE_CACHED_ERROR, ''));
  }
  if (result.stale) {
    const code =
      rcodeOf(body) === RCODE_NXDOMAIN ? EDE_STALE_NXDOMAIN : EDE_STALE_ANSWER;
    added.push(edeOption(code, ''));
  }
  if (cookie) {
    added.push(cookie);
  }
  return rewriteOpt(body, {
    ...ecsEdit(
      clientChoseEcs(options),
      q.ecs,
      result.hit ? result.scope : undefined
    ),
    add: added,
    pad: q.padding,
  });
}

// Local answers and RAM hits can be screened and shaped in this turn.
function resolveQuestion(
  q: Question,
  options: ResolveOptions
): Result | Promise<Result> {
  const {host} = options;

  const special =
    localAnswer(q, host) ?? (options.dns64 ? ipv4onlyAnswer(q) : null);
  if (special) {
    return special;
  }
  if (isDdr(q, host)) {
    return ddrResult(q, options);
  }

  const reason = blockReason(q.name);
  if (reason) {
    return nxdomain(q, reason);
  }
  const pending = answer(q, options);
  const result =
    pending instanceof Promise
      ? pending.then(reply => screen(q, reply))
      : screen(q, pending);
  if (!options.dns64) {
    return result;
  }
  const key = dns64Key(q, options);
  const lookup = async (other: Question) =>
    resolveQuestion(other, {...options, dns64: false});
  return withDns64(q, key, Promise.resolve(result), lookup);
}

/**
 * ECH needs an ordinary A lookup with default DNSSEC flags. Share a fresh
 * entry or a query in flight, but never infer Cloudflare hosting from stale
 * data. A speculative probe by itself only populates memory.
 */
async function probeAddress(
  https: Question,
  ecs: number[] | null,
  options: ResolveOptions
): Promise<Result> {
  // Preserve label boundaries and non-ASCII bytes in wire questions.
  const raw = https.raw.slice();
  raw[raw.length - 3] = TYPE_A; // HTTPS and A both have a zero high byte.
  const q = {...https, type: TYPE_A, raw, cd: false, ad: false};
  const key = cacheKey(options.host, q, ecs);
  return (
    lookupFreshLocal(key, q)?.() ??
    fetchFresh(key, q, ecs, {...options, cache: undefined, debug: undefined})
  );
}

/** Only the owner of a query in flight writes its answer to the caches. */
function fetchFresh(
  key: string,
  q: Question,
  ecs: number[] | null,
  options: ResolveOptions,
  group?: string
): Promise<Result> {
  const {cache, waitUntil} = options;
  const failure = failedRecently(key);
  if (failure) {
    if (options.debug?.cache === 'miss') options.debug.cache = 'failure';
    const body =
      failure === 'network'
        ? upstreamFailure(q).body
        : respond(q, RCODE_SERVFAIL, []);
    return Promise.resolve({body, hit: true, ttl: 0});
  }
  return coalesce(
    key,
    q,
    async isCurrent => {
      const flags = queryFlags(q);
      if (options.debug) flags.debug = options.debug;
      const upstream = askUpstream(q, ecs, flags);
      const probe =
        q.type === TYPE_HTTPS
          ? startEchProbe(q, () => probeAddress(q, ecs, options), waitUntil)
          : null;
      let answer: Result;
      try {
        answer = await upstream;
      } catch (error) {
        if (isCurrent()) recordFailure(key, 'network');
        throw error;
      }
      if (isCurrent()) {
        if (rcodeOf(answer.body) === RCODE_SERVFAIL)
          recordFailure(key, 'servfail');
        else forgetFailure(key);
      }
      const result = probe ? await addEch(answer, q, probe) : answer;
      if (!result) return answer; // ECH deadline. Let a later request try again.
      if (isCurrent()) {
        if (
          !group &&
          ecs &&
          result.scope !== undefined &&
          result.scope < ecs[6]
        ) {
          group = cacheKey(options.host, q, null);
        }
        rememberDenial(q, options.host, ecs, result);
        store(cache, key, result, waitUntil, group, ecs);
      }
      return result;
    },
    waitUntil
  );
}

/**
 * Answers a question that is neither special nor blocked: local rules, then
 * the caches and the upstream resolver.
 */
function answer(
  q: Question,
  options: ResolveOptions
): Result | Promise<Result> {
  const typed = typeAnswer(q);
  if (typed) return typed;

  const ecs = ecsOf(options);
  const key = cacheKey(options.host, q, ecs);
  let local = lookupLocal(key, q, ecs);
  let group: string | undefined;
  if (!local && ecs && ecs[6]) {
    group = cacheKey(options.host, q, null);
    local = lookupScoped(group, ecs, q);
  }
  if (options.debug) {
    if (local) {
      options.debug.cache =
        local.result.scope === undefined ? 'memory' : 'scope';
    } else {
      options.debug.cache = currentLookup(key) ? 'coalesced' : 'miss';
    }
  }
  if (local && !local.refresh) return local.result;

  if (local) {
    // Serve stale or expiring data immediately. A failure leaves it intact.
    const refreshing = fetchFresh(key, q, ecs, options).catch(() => {});
    options.waitUntil?.(refreshing);
    return local.result;
  }

  const denied = lookupDenial(q, options.host, ecs);
  if (denied) {
    if (options.debug) options.debug.cache = 'negative';
    return denied;
  }

  // Race the Cache API against upstream. coalesce keeps its owner's task
  // alive through the cache write even when a shared hit wins.
  const read =
    options.cache && !currentLookup(key)
      ? startRead(options.cache, key)
      : undefined;
  const fetching = fetchFresh(key, q, ecs, options, group);
  if (!options.cache) return fetching;
  const shared = lookupShared(
    options.cache,
    key,
    q,
    currentLookup(key),
    options.waitUntil,
    read
  ).catch(() => null);
  const chosen = firstAnswer(shared, fetching);
  const debug = options.debug;
  if (!debug) return chosen;
  return chosen.then(result => {
    if (result.hit)
      debug.cache =
        rcodeOf(result.body) === RCODE_SERVFAIL ? 'failure' : 'shared';
    return result;
  });
}

/**
 * @return The answer of whichever of the Cache API hit and the upstream call
 *     comes first; a miss or a failure waits for the other one.
 */
export async function firstAnswer(
  shared: Promise<Hit | null>,
  fetching: Promise<Result>
): Promise<Result> {
  const first = await Promise.race([
    shared.then(hit => hit?.result ?? null),
    fetching.catch(() => undefined),
  ]);
  if (first === null) return fetching; // A cache miss.
  if (first === undefined) {
    // A transport failure can still be rescued by a delayed cache hit.
    // Bound the wait even if the cache backend never settles.
    return (await waitAtMost(shared, SHARED_WAIT_MS, null))?.result ?? fetching;
  }
  if (rcodeOf(first.body) !== RCODE_SERVFAIL) return first;
  // A DNS failure is still a fulfilled upstream Promise. Do not make a
  // slow cache backend turn a quick SERVFAIL into an unbounded wait.
  return (
    (await waitAtMost(shared, SERVFAIL_CACHE_WAIT_MS, null))?.result ?? first
  );
}

/**
 * The answer when the upstream resolver cannot be reached: SERVFAIL with an
 * Extended DNS Error (RFC 8914) saying why, kept in clients' caches briefly.
 */
export function upstreamFailure(q: Question): Result {
  return {
    body: respond(q, RCODE_SERVFAIL, [], {
      code: EDE_NETWORK_ERROR,
      text: 'upstream unreachable',
    }),
    ttl: TTL_FAILURE,
  };
}
