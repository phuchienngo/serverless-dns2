/**
 * @fileoverview The blocklist and the regex rules built by `bun run
 * build-lists`. worker.ts bundles them with the Worker and hands them to
 * `loadBlocklist` when the isolate starts, so a request never waits for them.
 */

import {compilePatterns} from './regexlist.js';
import {decodeBlockset, isBlocked, type BlockSet} from './blockset.js';

/** Compiled regex rules; `allow` always wins over `block` and the blocklist. */
export interface Rules {
  block: RegExp | null;
  allow: RegExp | null;
}

// A, AAAA, HTTPS and CNAME lookups can share a name decision. Bound
// memory even for a stream of unique names. No IPs or packets are retained.
const decisions = new Map<string, string | null>();
const MAX_DECISIONS = 2048;

let hashes: BlockSet | null = null;
let rules: Rules = {block: null, allow: null};

/**
 * Sets the blocklist and the rules in use.
 * @param buffer The contents of `blocklist.bin`.
 * @param patterns The contents of `rules.json`.
 * @throws If `buffer` is not a valid blocklist.
 */
export function loadBlocklist(
  buffer: ArrayBuffer,
  patterns: {block?: string[]; allow?: string[]}
): void {
  const decoded = decodeBlockset(buffer);
  rules = {
    block: compilePatterns(patterns.block ?? []),
    allow: compilePatterns(patterns.allow ?? []),
  };
  hashes = decoded;
  decisions.clear();
}

/** Unloads the blocklist and the rules (for tests). */
export function resetBlocklist(): void {
  decisions.clear();
  hashes = null;
  rules = {block: null, allow: null};
}

/** @return The hash blocklist; null if none is loaded. */
export function peekBlocklist(): BlockSet | null {
  return hashes;
}

/** @return The regex rules. */
export function peekRules(): Rules {
  return rules;
}

/** An allow rule wins over both a listed parent and a matching block rule. */
export function blockReason(name: string): string | null {
  const cached = decisions.get(name);
  if (cached !== undefined) return cached;
  let reason = null;
  if (!rules.allow?.test(name)) {
    if (hashes && isBlocked(hashes, name)) reason = 'blocklist';
    else if (rules.block?.test(name)) reason = 'regex rule';
  }
  if (name.length <= 253) {
    if (decisions.size >= MAX_DECISIONS) decisions.clear();
    decisions.set(name, reason);
  }
  return reason;
}
