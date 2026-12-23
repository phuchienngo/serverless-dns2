/** @fileoverview Types shared by the gateway's modules. */

/**
 * A parsed DNS question. `name` is lower-cased for lookups, while `raw` keeps
 * the original question bytes (name, type, class) so the client's 0x20 case
 * survives.
 */
export interface Question {
  id: number;
  name: string;
  type: number;
  raw: Uint8Array | number[];
  edns: boolean;
  /** The DO bit of that record: the client wants DNSSEC records. */
  dnssecOk: boolean;
  /** The CD (checking disabled) flag of the query. */
  cd: boolean;
  /** The AD flag of the query: the client wants to know if answers validated. */
  ad: boolean;
  /** The RD flag, which a response copies. */
  rd: boolean;
  opcode: number;
  /** EDNS version of the query's OPT record (0 if there is none). */
  ednsVersion: number;
  padding: boolean;
  /** The EDNS Cookie option (RFC 7873): client cookie, then server cookie. */
  cookie: number[] | null;
  /** The data of the EDNS Client Subnet option (RFC 7871), as sent. */
  ecs: Uint8Array | null;
  /** The OPT record is invalid (RFC 6891 6.1.1): answer FORMERR. */
  malformed: boolean;
}

/** An answer ready to send back to the client. */
export interface Result {
  body: Uint8Array;
  ttl: number;
  hit?: boolean;
  stale?: boolean;
  blocked?: true;
  blockReason?: string;
  /** Validated ECS scope on an upstream answer or a scoped memory hit. */
  scope?: number;
}

export interface Env {
  /** Secret for DNS Cookies (RFC 7873); without it cookies are ignored. */
  COOKIE_SECRET?: string;
}

/** Per-request values supplied by the platform adapter. */
export interface Context {
  env: Env;
  ip: string | null;
  cache?: Cache;
  waitUntil?: (promise: Promise<unknown>) => void;
}

/** Per-request only. Never stored in shared results or the Cache API. */
export interface Diagnostics {
  cache:
    | 'none'
    | 'memory'
    | 'shared'
    | 'miss'
    | 'coalesced'
    | 'failure'
    | 'scope'
    | 'negative';
  hedged: boolean;
}

export interface ResolveOptions extends Context {
  debug?: Diagnostics;
  host: string;
  /**
   * Overrides the subnet derived from `ip`; null sends none. An option with
   * source prefix 0 is the client asking not to be located.
   */
  ecs?: number[] | null;
  dns64?: boolean;
}
