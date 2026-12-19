/** @fileoverview EDNS Client Subnet (RFC 7871) helpers. */

import {ECS_ENABLED} from './config.js';
import {
  ECS_FAMILIES,
  FAMILY_IPV4,
  FAMILY_IPV6,
  OPTION_ECS,
} from './constants.js';
import {u16} from './wire.js';

let enabled = ECS_ENABLED;

/** @return Whether the client's subnet is sent to the upstream (ECS_ENABLED). */
export function ecsEnabled(): boolean {
  return enabled;
}

/** Overrides ECS_ENABLED (for tests). */
export function setEcsEnabled(on: boolean): void {
  enabled = on;
}

/** An ECS option with source prefix 0: "do not locate the client". */
const NO_SUBNET = [...u16(OPTION_ECS), ...u16(4), ...u16(1), 0, 0];

/**
 * The option that asks not to be located (RFC 7871 7.1.2), sent when there is
 * no subnet: a resolver such as Google's would otherwise make one up from the
 * address this Worker connects from, which is Cloudflare's.
 * @return null when ECS is turned off: no option at all.
 */
export function noSubnet(): number[] | null {
  return enabled ? NO_SUBNET : null;
}

/**
 * Parses an IPv4 or IPv6 address. IPv4-mapped IPv6 becomes plain IPv4.
 * @return The family (FAMILY_IPV4 or FAMILY_IPV6) and the address bytes; null
 *     if `ip` is not a valid address.
 */
function parseIp(ip: string): {family: number; bytes: number[]} | null {
  ip = ip.trim();
  const mapped = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  if (mapped) {
    ip = mapped[1];
  }

  if (!ip.includes(':')) {
    // Parse and validate each octet once. Most cache keys use this path.
    const bytes: number[] = [];
    let octet = 0;
    let digits = 0;
    for (let i = 0; i < ip.length; i++) {
      const c = ip.charCodeAt(i);
      if (c === 46) {
        if (!digits || bytes.length === 3) return null;
        bytes.push(octet);
        octet = digits = 0;
      } else {
        if (c < 48 || c > 57 || ++digits > 3) return null;
        octet = octet * 10 + c - 48;
        if (octet > 255) return null;
      }
    }
    if (!digits || bytes.length !== 3) return null;
    bytes.push(octet);
    return {family: FAMILY_IPV4, bytes};
  }

  const halves = ip.split('::');
  if (halves.length > 2) {
    return null;
  }
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves[1] ? halves[1].split(':') : [];
  const tooLong =
    halves.length === 1 ? head.length !== 8 : head.length + tail.length > 7;
  if (tooLong) {
    return null;
  }
  const bytes = new Array<number>(16).fill(0);
  for (const groups of [head, tail]) {
    let at = groups === head ? 0 : 16 - tail.length * 2;
    for (const group of groups) {
      if (!/^[0-9a-f]{1,4}$/i.test(group)) return null;
      const n = parseInt(group, 16);
      bytes[at++] = n >> 8;
      bytes[at++] = n & 255;
    }
  }
  return {family: FAMILY_IPV6, bytes};
}

/**
 * RFC 7871 6 and 7.2.1: whether a client's option is well formed. A server
 * receiving one with a FAMILY it does not know (MUST), too few or too many
 * ADDRESS octets, or bits set past the SOURCE PREFIX-LENGTH (SHOULD) answers
 * FORMERR. The SCOPE PREFIX-LENGTH of a query is not checked: the RFC only
 * asks senders to make it 0.
 * @param data The option's data, after its code and length.
 */
export function validEcs(data: Uint8Array): boolean {
  if (data.length < 4) {
    return false;
  }
  const spec = ECS_FAMILIES[(data[0] << 8) | data[1]];
  const source = data[2];
  const address = data.subarray(4);
  if (!spec || source > spec.bits || address.length !== Math.ceil(source / 8)) {
    return false;
  }
  const spare = address.length * 8 - source; // Bits past the prefix.
  return !spare || (address[address.length - 1] & ((1 << spare) - 1)) === 0;
}

/**
 * Builds the EDNS client-subnet option.
 * @param prefix Source prefix length; defaults to /24 (IPv4) or /48
 *     (IPv6).
 * @return The option bytes, or null for an invalid input.
 */
export function makeEcs(ip: string, prefix?: number): number[] | null {
  const address = parseIp(ip);
  if (!address) {
    return null;
  }
  const {bits, prefix: defaultPrefix} = ECS_FAMILIES[address.family];
  prefix ??= defaultPrefix;
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > bits) {
    return null;
  }
  return buildOption(address.family, address.bytes, prefix);
}

/**
 * Encodes an ECS option, zeroing the address bits beyond `prefix`.
 */
function buildOption(family: number, address: number[], prefix: number) {
  const byteCount = Math.ceil(prefix / 8);
  const bytes = address.slice(0, byteCount);
  const partialBits = prefix % 8;
  if (partialBits) {
    bytes[byteCount - 1] &= (0xff << (8 - partialBits)) & 0xff; // Zero the rest.
  }
  // Both supported families and the option length fit in one low byte.
  return [0, OPTION_ECS, 0, 4 + byteCount, 0, family, prefix, 0, ...bytes];
}

/**
 * Parses the JSON API's `edns_client_subnet` parameter.
 * @param param For example `1.2.3.4/24` or `2001:db8::/48`.
 * @return The option bytes, or null if invalid.
 */
export function parseEcsParam(param: string): number[] | null {
  const [ip, prefix, ...extra] = param.split('/');
  if (extra.length || (prefix !== undefined && !/^\d{1,3}$/.test(prefix))) {
    return null;
  }
  return makeEcs(ip, prefix === undefined ? undefined : Number(prefix));
}

/**
 * Reads the client's own ECS option (as sent by dnsproxy or AdGuard Home with
 * `edns-addr`). The subnet is clamped to /24 (IPv4) or /48 (IPv6) to keep the
 * cache effective and the client's privacy.
 * @param data The data of the option, as sent; null if the query had none.
 * @return The option bytes; null if there is none or it is malformed (a query
 *     with a malformed one is refused before this, see `validEcs`; the
 *     connecting IP is used then). An empty one (source prefix 0 or an
 *     all-zero address: a privacy signal such as Firefox's `::/0`, "do not
 *     locate me") gives a source-prefix-0 option, which is sent upstream as it
 *     is so that no subnet is used (RFC 7871 7.1.2), and comes back with scope 0.
 */
export function clientEcs(data: Uint8Array | null): number[] | null {
  if (!data || !validEcs(data)) {
    return null;
  }
  const family = (data[0] << 8) | data[1];
  const source = data[2];
  const address = Array.from(data.subarray(4));
  const spec = ECS_FAMILIES[family];
  if (source === 0 || address.every(b => b === 0)) {
    return buildOption(family, [], 0);
  }
  return buildOption(family, address, Math.min(source, spec.prefix));
}

/**
 * Restores the client's original ECS source prefix and address if clamped.
 * The scope is the upstream's, at most the source prefix (RFC 7871 7.2.2); a
 * reply about another subnet than the client's (the one to the query sent
 * without a subnet may carry one) gets scope 0, which is true for any client.
 * @return Replacement option data, or null if no change is needed.
 */
export function clientEcsReply(
  received: Uint8Array,
  sent: Uint8Array
): number[] | null {
  if (sent.length < 4 || received.length < 4) {
    return null;
  }
  // The same family, and the address received is the start of the one sent.
  const ours =
    received[0] === sent[0] &&
    received[1] === sent[1] &&
    received.length <= sent.length &&
    received.subarray(4).every((b, i) => b === sent[4 + i]);
  if (ours && sent[2] === received[2]) {
    return null;
  }
  return [
    ...sent.subarray(0, 3),
    ours ? Math.min(received[3], sent[2]) : 0,
    ...sent.subarray(4),
  ];
}

/**
 * @return The `in-addr.arpa` / `ip6.arpa` name for an IP address; null if
 *     `ip` is not one.
 */
export function reverseName(ip: string): string | null {
  const address = parseIp(ip);
  if (!address) {
    return null;
  }
  if (address.family === FAMILY_IPV4) {
    return [...address.bytes].reverse().join('.') + '.in-addr.arpa';
  }
  const nibbles = address.bytes.flatMap(b => [b >> 4, b & 15]);
  return (
    nibbles
      .reverse()
      .map(n => n.toString(16))
      .join('.') + '.ip6.arpa'
  );
}
