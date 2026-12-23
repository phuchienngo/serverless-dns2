/**
 * @fileoverview DNS64 (RFC 6147): an AAAA answer made from A records, for
 * clients that reach IPv4-only hosts through a NAT64 gateway.
 */

import {lookupFreshLocal, store} from './cache.js';
import {DNS64_PREFIX} from './config.js';
import {
  RCODE_FORMERR,
  RCODE_NOERROR,
  RCODE_NOTIMP,
  RCODE_NXDOMAIN,
  RCODE_REFUSED,
  RCODE_SERVFAIL,
  TTL_LOCAL,
  TYPE_A,
  TYPE_AAAA,
  TYPE_CNAME,
  TYPE_DS,
  TYPE_PTR,
} from './constants.js';
import {makeQuestion} from './query.js';
import {makeRecord, respond, respondNegative} from './response.js';
import {
  encodeName,
  FLAG_AA,
  parseAnswers,
  readName,
  rcodeOf,
  type DnsRecord,
} from './wire.js';
import {inBlocks, type Ipv4Block} from './ipv4.js';
import type {Question, Result} from './types.js';

/**
 * IPv4 blocks that are never embedded (RFC 6052 3.1, RFC 8215): private,
 * loopback, link-local, documentation, benchmarking, multicast and reserved
 * addresses, as [address, prefix length].
 */
const NOT_GLOBAL: Ipv4Block[] = [
  [[0, 0, 0, 0], 8],
  [[10, 0, 0, 0], 8],
  [[100, 64, 0, 0], 10],
  [[127, 0, 0, 0], 8],
  [[169, 254, 0, 0], 16],
  [[172, 16, 0, 0], 12],
  [[192, 0, 0, 0], 24],
  [[192, 0, 2, 0], 24],
  [[192, 88, 99, 0], 24],
  [[192, 168, 0, 0], 16],
  [[198, 18, 0, 0], 15],
  [[198, 51, 100, 0], 24],
  [[203, 0, 113, 0], 24],
  [[224, 0, 0, 0], 3],
];

const isGlobal = (address: number[]) => !inBlocks(address, NOT_GLOBAL);

/** The start of ::ffff:0:0/96, whose AAAA records IPv6-only hosts cannot use. */
const MAPPED_PREFIX = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];

/** @return Whether a record is a usable AAAA one (RFC 6147 5.1.4). */
function isUsableAaaa(body: Uint8Array, r: DnsRecord): boolean {
  return (
    r.type === TYPE_AAAA &&
    !(r.length === 16 && MAPPED_PREFIX.every((b, i) => body[r.data + i] === b))
  );
}

/** The A records `ipv4only.arpa` has (RFC 7050): never global addresses. */
const IPV4ONLY = 'ipv4only.arpa';
const IPV4ONLY_ADDRESSES = [
  [192, 0, 0, 170],
  [192, 0, 0, 171],
];

/** Authoritative DNS64 discovery zone (RFC 8880 §7.1). Only DS at
 * the apex is resolved normally so clients can verify the delegation.
 */
export function ipv4onlyAnswer(q: Question): Result | null {
  const apex = q.name === IPV4ONLY;
  if (apex ? q.type === TYPE_DS : !q.name.endsWith('.' + IPV4ONLY)) return null;
  let body: Uint8Array;
  if (apex && (q.type === TYPE_A || q.type === TYPE_AAAA)) {
    const records = IPV4ONLY_ADDRESSES.map(a =>
      makeRecord(
        q.type,
        TTL_LOCAL,
        q.type === TYPE_A ? a : [...DNS64_PREFIX, ...a]
      )
    );
    body = respond(q, RCODE_NOERROR, records);
  } else {
    body = respondNegative(
      q,
      apex ? RCODE_NOERROR : RCODE_NXDOMAIN,
      TTL_LOCAL,
      undefined,
      encodeName(IPV4ONLY)
    );
  }
  body[2] |= FLAG_AA;
  return {body, ttl: TTL_LOCAL};
}

/**
 * @return The IPv4 address that a `ip6.arpa` name stands for, if the address
 *     it names is inside the NAT64 prefix.
 */
function embeddedAddress(name: string): number[] | null {
  const suffix = '.ip6.arpa';
  if (!name.endsWith(suffix)) {
    return null;
  }
  const nibbles = name.slice(0, -suffix.length).split('.');
  if (nibbles.length !== 32 || !nibbles.every(n => /^[0-9a-f]$/.test(n))) {
    return null;
  }
  const bytes: number[] = [];
  const forward = nibbles.reverse().map(n => parseInt(n, 16));
  for (let i = 0; i < 32; i += 2) {
    bytes.push((forward[i] << 4) | forward[i + 1]);
  }
  const inPrefix = DNS64_PREFIX.every((b, i) => bytes[i] === b);
  return inPrefix ? bytes.slice(12) : null;
}

function addressQuestion(q: Question): Question {
  return makeQuestion(q.name, TYPE_A, {dnssecOk: q.dnssecOk, cd: q.cd});
}

/** The AAAA answer made from the A records of the name (RFC 6147 5.1). */
async function synthesizeAaaa(
  q: Question,
  result: Result,
  lookup: (q: Question) => Promise<Result>
): Promise<Result | null> {
  const a = await lookup(addressQuestion(q)).catch(() => null);
  if (!a || rcodeOf(a.body) !== RCODE_NOERROR) {
    return null;
  }
  const records = parseAnswers(a.body)
    .filter(r => r.type === TYPE_A && r.length === 4)
    .map(r => ({ttl: r.ttl, address: [...a.body.subarray(r.data, r.end)]}))
    .filter(r => isGlobal(r.address))
    .map(r => ({
      ttl: Math.min(r.ttl, result.ttl),
      rdata: [...DNS64_PREFIX, ...r.address],
    }));
  if (!records.length) {
    return null;
  }
  return {
    body: respond(
      q,
      RCODE_NOERROR,
      records.map(r => makeRecord(TYPE_AAAA, r.ttl, r.rdata))
    ),
    ttl: Math.min(...records.map(r => r.ttl)),
    stale: result.stale || a.stale,
  };
}

/**
 * The PTR answer for an address inside the prefix (RFC 6147 5.3.1): a CNAME to
 * the reverse name of the embedded IPv4 address, then that name's PTR records.
 */
async function synthesizePtr(
  q: Question,
  result: Result,
  lookup: (q: Question) => Promise<Result>
): Promise<Result | null> {
  const address = embeddedAddress(q.name);
  if (!address || !isGlobal(address)) {
    return null;
  }
  const target = `${[...address].reverse().join('.')}.in-addr.arpa`;
  const ptr = await lookup(
    makeQuestion(target, TYPE_PTR, {dnssecOk: q.dnssecOk, cd: q.cd})
  ).catch(() => null);
  if (!ptr || rcodeOf(ptr.body) !== RCODE_NOERROR) {
    return null;
  }
  const owner = encodeName(target);
  const names = parseAnswers(ptr.body)
    .filter(r => r.type === TYPE_PTR)
    .map(r => ({ttl: r.ttl, name: readName(ptr.body, r.data).name}));
  if (!names.length) {
    return null;
  }
  const ttl = Math.min(...names.map(n => n.ttl), result.ttl);
  const records = [
    makeRecord(TYPE_CNAME, ttl, owner),
    ...names.map(n =>
      makeRecord(TYPE_PTR, Math.min(n.ttl, ttl), encodeName(n.name), owner)
    ),
  ];
  return {
    body: respond(q, RCODE_NOERROR, records),
    ttl,
    stale: result.stale || ptr.stale,
  };
}

/** How an answer to a question of one type is made from another lookup. */
interface Synthesizer {
  rcodes: number[];
  make: (
    q: Question,
    result: Result,
    lookup: (q: Question) => Promise<Result>
  ) => Promise<Result | null>;
}

const SYNTHESIZERS: Record<number, Synthesizer> = {
  // Any rcode but NXDOMAIN counts as an empty answer (RFC 6147 5.1.2).
  [TYPE_AAAA]: {
    rcodes: [
      RCODE_NOERROR,
      RCODE_FORMERR,
      RCODE_SERVFAIL,
      RCODE_NOTIMP,
      RCODE_REFUSED,
    ],
    make: synthesizeAaaa,
  },
  [TYPE_PTR]: {rcodes: [RCODE_NOERROR, RCODE_NXDOMAIN], make: synthesizePtr},
};

/**
 * Synthesizes an answer with DNS64 (RFC 6147) when the original answer lacks
 * data: AAAA records from A records, or PTR records for the prefix. AAAA
 * records are owned by the question name (a CNAME chain is flattened), their
 * TTL is the smaller of the A record's and the AAAA answer's (5.1.7). What is
 * made is kept in memory under `key`, so the lookup is not repeated.
 * Starts the A lookup while AAAA is pending (5.1.8). DO without CD skips
 * synthesis because a validating client would reject it (5.5). An AAAA
 * question that fails, or gets an error other than NXDOMAIN, or only AAAA
 * records in ::ffff:0:0/96, is treated as an empty answer (5.1.2-5.1.4); if no
 * A record makes an answer either, the failure stands.
 * DNS64 is a courtesy: if making an answer fails, the upstream's stands.
 * @param lookup Resolves the additional question used to synthesize an answer.
 */
export async function withDns64(
  q: Question,
  key: string,
  answer: Promise<Result>,
  lookup: (q: Question) => Promise<Result>
): Promise<Result> {
  const synthesizer = SYNTHESIZERS[q.type];
  if (!synthesizer || (q.dnssecOk && !q.cd)) {
    return answer;
  }
  const aaaa = q.type === TYPE_AAAA;
  const cached = aaaa ? lookupFreshLocal(key, q) : null;
  const address = aaaa && !cached ? lookup(addressQuestion(q)) : undefined;
  void address?.catch(() => {});

  // A failed AAAA lookup is an empty answer with a 600 s TTL (5.1.3, 5.1.7).
  let failure: unknown;
  const result = await answer.catch(error => {
    if (!aaaa) {
      throw error;
    }
    failure = error;
    return {body: respond(q, RCODE_SERVFAIL, []), ttl: 600} as Result;
  });
  const unchanged = () => {
    if (failure) {
      throw failure;
    }
    return result;
  };
  try {
    if (
      result.blocked ||
      !synthesizer.rcodes.includes(rcodeOf(result.body)) ||
      parseAnswers(result.body).some(r =>
        aaaa ? isUsableAaaa(result.body, r) : r.type === q.type
      )
    ) {
      return result;
    }
    const kept = aaaa ? cached?.() : lookupFreshLocal(key, q)?.();
    if (kept) {
      return kept;
    }
    const made = await synthesizer.make(
      q,
      result,
      address ? () => address : lookup
    );
    if (!made) {
      return unchanged();
    }
    store(undefined, key, made);
    return made;
  } catch {
    return unchanged();
  }
}
