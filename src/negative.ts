/** RFC 2308 §5 and RFC 8020. Keep only fresh, direct name errors.
 * A different-length question invalidates compression pointers, so store
 * the SOA in expanded form and rebuild the response for the new client.
 */
import {
  CLASS_IN,
  OPTION_EDE,
  RCODE_NOERROR,
  RCODE_NXDOMAIN,
  TYPE_OPT,
  TYPE_SOA,
} from './constants.js';
import {
  FLAG_AD,
  isTruncated,
  normalizeName,
  optOptions,
  questionCount,
  rcodeOf,
  readName,
  readRecords,
} from './wire.js';
import {makeRecord, respondWithSoa} from './response.js';
import {redirectTarget} from './redirects.js';
import type {Question, Result} from './types.js';

interface Denial {
  host: string;
  subnet: string;
  ad: boolean;
  authenticated: boolean;
  expires: number;
  owner: number[];
  rdata: number[];
}

// Keep at most one context per name. A context mismatch is a cache miss.
const denied = new Map<string, Denial>();
export function resetDenials(): void {
  denied.clear();
}

// A literal dot inside a wire label is not a DNS hierarchy boundary.
function eligible(q: Question): boolean {
  if (!q.name || q.cd || q.dnssecOk || q.ecs || redirectTarget(q)) return false;
  for (let i = 0; q.raw[i];) {
    const end = i + 1 + q.raw[i];
    for (++i; i < end; i++) if (q.raw[i] === 46) return false;
  }
  return true;
}

export function rememberDenial(
  q: Question,
  host: string,
  ecs: number[] | null,
  {body, ttl}: Result
): void {
  const code = rcodeOf(body);
  if (code === RCODE_NOERROR) {
    // Positive data contradicts a denial at this node or above it.
    if (denied.size) {
      denied.delete(q.name);
      if (q.ad || q.dnssecOk) {
        for (
          let dot = q.name.indexOf('.');
          dot >= 0;
          dot = q.name.indexOf('.', dot + 1)
        ) {
          denied.delete(q.name.slice(dot + 1));
        }
      }
    }
    return;
  }
  if (
    code !== RCODE_NXDOMAIN ||
    !ttl ||
    body[6] ||
    body[7] ||
    questionCount(body) !== 1 ||
    isTruncated(body) ||
    !eligible(q)
  )
    return;

  // A CNAME or DNAME denies its target, not the original question. Keep
  // signed proofs, diagnostics and other authority data on the exact path.
  try {
    const records = readRecords(body);
    const [soa] = records;
    if (
      !soa ||
      soa.section !== 'authority' ||
      soa.type !== TYPE_SOA ||
      body[soa.start + 2] ||
      body[soa.start + 3] !== CLASS_IN ||
      records.length > 2 ||
      records.some(
        r =>
          r !== soa &&
          (r.section !== 'additional' || r.type !== TYPE_OPT || r.ttl >>> 16)
      ) ||
      optOptions(body, records).some(o => o.code === OPTION_EDE)
    )
      return;
    const owner: number[] = [];
    const rdata: number[] = [];
    const zone = normalizeName(readName(body, soa.name, owner).name);
    if (zone && !q.name.endsWith('.' + zone)) return;
    const mname = readName(body, soa.data, rdata);
    const rname = readName(body, mname.next, rdata);
    if (rname.next + 20 !== soa.end) return;
    rdata.push(...body.subarray(rname.next, soa.end));
    denied.delete(q.name);
    if (denied.size >= 512) denied.delete(denied.keys().next().value!);
    denied.set(q.name, {
      host,
      subnet: ecs?.join() ?? '',
      ad: q.ad,
      authenticated: q.ad && !!(body[3] & FLAG_AD),
      expires: Date.now() + ttl * 1000,
      owner,
      rdata,
    });
  } catch {
    // An unparseable SOA cannot prove nonexistence.
  }
}

export function lookupDenial(
  q: Question,
  host: string,
  ecs: number[] | null
): Result | null {
  // The usual query lacks AD. A map miss can skip all label and flag checks.
  if (!denied.size || (!q.ad && !denied.has(q.name)) || !eligible(q))
    return null;
  for (let name = q.name; ;) {
    const entry = denied.get(name);
    if (
      entry &&
      (name === q.name || entry.authenticated) &&
      entry.host === host &&
      entry.ad === q.ad &&
      entry.subnet === (ecs?.join() ?? '')
    ) {
      const ttl = Math.floor((entry.expires - Date.now()) / 1000);
      if (ttl <= 0) {
        denied.delete(name);
        return null;
      }
      const soa = makeRecord(TYPE_SOA, ttl, entry.rdata, entry.owner);
      const body = respondWithSoa(q, RCODE_NXDOMAIN, soa);
      if (entry.authenticated) body[3] |= FLAG_AD;
      return {body, ttl, hit: true};
    }
    // Descendant cuts require authenticated denial from the trusted resolver.
    const dot = name.indexOf('.');
    if (!q.ad || dot < 0) return null;
    name = name.slice(dot + 1);
  }
}
