import assert from 'node:assert/strict';
import {test} from 'node:test';
import {buildBlockset} from '../scripts/blocklist-lib.js';
import {blockReason, loadBlocklist, resetBlocklist} from '../src/blocklist.js';
import {makeEcs} from '../src/ecs.js';
import {parseQuestion} from '../src/query.js';
import {makeQuery, T} from './helpers.js';

test('remembered decisions follow rule reloads and blocklist resets', () => {
  const data = buildBlockset(new Set(['listed.example']), 20);
  const buffer = data.slice().buffer as ArrayBuffer;
  const names = ['a.listed.example', 'tracker.example', 'ok.example'];
  try {
    loadBlocklist(buffer, {block: ['^tracker[.]']});
    for (let i = 0; i < 2; i++) {
      assert.deepEqual(names.map(blockReason), [
        'blocklist',
        'regex rule',
        null,
      ]);
    }
    loadBlocklist(buffer, {allow: ['[.]listed[.]example$'], block: ['^ok[.]']});
    assert.deepEqual(names.map(blockReason), [null, null, 'regex rule']);
    // A failed reload leaves both the data and the decisions intact.
    assert.throws(() => loadBlocklist(buffer, {block: ['[']}));
    assert.equal(blockReason('other.listed.example'), null);
    assert.equal(blockReason('ok.example'), 'regex rule');
  } finally {
    resetBlocklist();
  }
  assert.deepEqual(names.map(blockReason), [null, null, null]);
});

test('empty OPT and general EDNS parsing preserve the same flags and version', () => {
  for (const ednsVersion of [0, 1, 255]) {
    for (const dnssec of [true, false]) {
      const packet = makeQuery('MiXeD.example', T.A, {ednsVersion, do: dnssec});
      const parsed = parseQuestion(packet);
      assert.equal(parsed.edns, true);
      assert.equal(parsed.ednsVersion, ednsVersion);
      assert.equal(parsed.dnssecOk, dnssec);
      assert.equal(parsed.malformed, false);
      const extra = new Uint8Array(packet.length + 1);
      extra.set(packet);
      assert.deepEqual(parseQuestion(extra), parsed);
      packet[packet.length - 1] = 1;
      assert.equal(parseQuestion(packet).malformed, true);
    }
  }
});

test('IPv4 subnet parsing validates even the masked octet', () => {
  assert.deepEqual(makeEcs('001.002.003.004'), makeEcs('1.2.3.4'));
  for (const bad of [
    '1.2.3.',
    '1.2.3.0000',
    '1.2.3.256',
    '1.2.3.+1',
    '1..2.3.4',
    '1.2.3.4.5',
  ]) {
    assert.equal(makeEcs(bad), null, bad);
  }
});
