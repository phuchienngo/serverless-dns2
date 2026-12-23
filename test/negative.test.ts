import assert from 'node:assert/strict';
import {afterEach, beforeEach, test} from 'node:test';
import {parseQuestion} from '../src/query.js';
import {resolve} from '../src/resolve.js';
import {readName, readRecords} from '../src/wire.js';
import {
  T,
  makeQuery,
  makeResponse,
  mockUpstream,
  nameRdata,
  parseMsg,
  plainOptions,
  resetState,
  soaRdata,
  testClock,
  type QueryOptions,
  type ResponseSpec,
} from './helpers.js';

const missing = 'gone.example.com';
const soa = {name: 'example.com', type: T.SOA, ttl: 90, rdata: soaRdata(17)};
let reply: Partial<ResponseSpec>;
let upstream: ReturnType<typeof mockUpstream>;
beforeEach(() => {
  resetState();
  testClock.set(1800000000000);
  reply = {rcode: 3, authority: [soa]};
  upstream = mockUpstream(q =>
    makeResponse({
      qname: q.question[0].name,
      qtype: q.question[0].type,
      ...reply,
    })
  );
});
afterEach(() => {
  upstream.restore();
  testClock.reset();
  resetState();
});
function ask(
  name = missing,
  type: number = T.A,
  flags: QueryOptions = {},
  options: Record<string, unknown> = {}
) {
  return resolve(
    parseQuestion(makeQuery(name, type, flags)),
    plainOptions(options)
  );
}

test('RFC 2308: reuse a direct name error across types until the SOA minimum, preserving the new question', async () => {
  await ask();
  testClock.tick(3000);
  const debug = {cache: 'none', hedged: false};
  const second = await ask(
    'Gone.Example.COM',
    T.AAAA,
    {id: 4231, rd: false, edns: false},
    {debug}
  );
  const msg = parseMsg(second.body);
  assert.equal(debug.cache, 'negative');
  assert.ok(second.hit);
  assert.equal(second.ttl, 14);
  assert.equal(msg.authority[0].ttl, 14);
  assert.equal(msg.authority[0].name, 'example.com.');
  assert.deepEqual([...msg.authority[0].rdata], soa.rdata);
  assert.equal(msg.rcode, 3);
  assert.equal(msg.rd, false);
  assert.equal(msg.optCount, 0);
  assert.equal(msg.id, 4231);
  assert.deepEqual(msg.question, [
    {name: 'Gone.Example.COM.', type: T.AAAA, cls: 1},
  ]);
  assert.equal(upstream.calls.length, 1);
  testClock.tick(14000);
  assert.ok(!(await ask(missing, T.HTTPS)).hit);
  assert.equal(upstream.calls.length, 2);
});

test('RFC 8020: authenticated cut under a denied name, compressed SOA names relocated, no sibling or proof reuse', async () => {
  // Label at offset 17 of the original question is "example.com".
  reply.ad = true;
  reply.authority = [
    {...soa, rdata: [2, 110, 115, 192, 17, 192, 17, ...soa.rdata.slice(-20)]},
  ];
  await ask(missing, T.A, {ad: true});
  const child = await ask('long.child.' + missing, T.AAAA, {
    ad: true,
    padding: 20,
  });
  assert.ok(child.hit);
  const msg = parseMsg(child.body);
  assert.equal(msg.ad, true);
  assert.equal(msg.rcode, 3);
  assert.equal(msg.size % 468, 0);
  const start = readRecords(child.body)[0].data;
  const primary = readName(child.body, start);
  assert.equal(primary.name, 'ns.example.com.');
  assert.equal(readName(child.body, primary.next).name, 'example.com.');
  assert.ok(!(await ask('other.example.com', T.A, {ad: true})).hit);
  assert.ok(!(await ask('x.' + missing, T.A, {ad: true, do: true})).hit);
  assert.ok(!(await ask('z.' + missing, T.A, {ad: true, cd: true})).hit);
});

test('unverified NXDOMAIN does not cut a subtree', async () => {
  await ask(missing, T.A, {ad: true});
  assert.ok(!(await ask('child.' + missing, T.AAAA, {ad: true})).hit);
});

for (const [label, fields] of Object.entries({
  NODATA: {rcode: 0},
  truncated: {tc: true},
  missingSOA: {authority: []},
  badZone: {authority: [{...soa, name: 'other.com'}]},
  badClass: {authority: [{...soa, cls: 3}]},
  zeroTTL: {authority: [{...soa, ttl: 0}]},
  shortSOA: {authority: [{...soa, rdata: [0, 0, 0, 1]}]},
  invalidPointer: {
    authority: [{...soa, rdata: [192, 254, 0, ...soa.rdata.slice(-20)]}],
  },
  EDE: {opt: {options: [{code: 15, data: [0, 15]}]}},
  alias: {
    answer: [{type: T.CNAME, ttl: 5, rdata: nameRdata('other.example.com')}],
  },
})) {
  test('no cross-type denial for ' + label, async () => {
    Object.assign(reply, fields);
    await ask();
    assert.ok(!(await ask(missing, T.AAAA)).hit);
    assert.equal(upstream.calls.length, 2);
  });
}

test('scope denials by host, subnet and DNSSEC flags', async () => {
  const ctx = {ip: '203.0.113.12'};
  await ask(missing, T.A, {}, ctx);
  assert.ok((await ask(missing, T.AAAA, {}, {ip: '203.0.113.13'})).hit);
  assert.ok(!(await ask(missing, T.AAAA, {cd: true}, ctx)).hit);
  assert.ok(!(await ask(missing, T.AAAA, {do: true}, ctx)).hit);
  assert.ok(
    !(await ask(missing, T.AAAA, {}, {...ctx, host: 'other.example.org'})).hit
  );
  assert.ok(
    !(
      await ask(
        missing,
        T.AAAA,
        {},
        {ip: '203.0.114.12', host: 'other.example.org'}
      )
    ).hit
  );
});

test('RFC 8880: local DNS64 discovery, no synthesized delegation proof or prefix for ordinary clients', async () => {
  const opts = {dns64: true};
  const name = 'IPV4ONLY.arpa';
  const msg = parseMsg((await ask(name, T.A, {do: true}, opts)).body);
  assert.deepEqual(
    msg.answer.map(r => [...r.rdata]),
    [
      [192, 0, 0, 170],
      [192, 0, 0, 171],
    ]
  );
  assert.ok(msg.aa && !msg.ad && msg.opt?.do);
  assert.equal(
    parseMsg((await ask(name, T.A, {qclass: 3}, opts)).body).rcode,
    5
  );
  for (const [owner, type, rcode] of [
    [name, T.TXT, 0],
    [name, T.NS, 0],
    ['a.' + name, T.AAAA, 3],
    ['sub.' + name, T.DS, 3],
  ] as const) {
    const negative = parseMsg((await ask(owner, type, {}, opts)).body);
    assert.ok(negative.aa && !negative.ad);
    assert.equal(negative.rcode, rcode);
    assert.equal(negative.answer.length, 0);
    assert.equal(negative.authority[0].name, 'ipv4only.arpa.');
  }
  assert.equal(upstream.calls.length, 0);
  await ask(name, T.DS, {do: true}, opts);
  await ask(name, T.A);
  await ask(name, T.AAAA);
  await ask('other.ipv4only.arpa', T.A);
  assert.deepEqual(
    upstream.calls.map(c => c.query.question[0].type),
    [T.DS, T.A, T.AAAA, T.A]
  );
});

test('fresh evidence from DNSSEC queries invalidates an older subtree denial', async () => {
  reply.ad = true;
  await ask(missing, T.A, {ad: true});
  reply = {rcode: 0};
  await ask('child.' + missing, T.A, {do: true});
  const result = await ask('child.' + missing, T.AAAA, {ad: true});
  assert.equal(parseMsg(result.body).rcode, 0);
  assert.ok(!result.hit);
});

test('a client carrying wire ECS gets an upstream scope, never a synthesized /0', async () => {
  await ask(missing, T.A, {}, {ip: '192.0.2.8'});
  const result = await ask(
    missing,
    T.AAAA,
    {ecs: {family: 1, prefix: 24, address: [192, 0, 2]}},
    {ip: '192.0.2.8'}
  );
  assert.ok(!result.hit);
});

test('a compressed SOA preserves literal dots inside its mailbox label', async () => {
  const data = [192, 17, 3, 97, 46, 98, 192, 17, ...soa.rdata.slice(-20)];
  reply.authority = [{...soa, rdata: data}];
  await ask();
  const other = await ask(missing, T.AAAA);
  assert.ok(other.hit);
  const msg = parseMsg(other.body);
  const suffix = nameRdata('example.com.');
  assert.deepEqual(
    [...msg.authority[0].rdata],
    [...suffix, 3, 97, 46, 98, ...suffix, ...soa.rdata.slice(-20)]
  );
});
