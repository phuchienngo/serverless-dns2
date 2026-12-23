import assert from 'node:assert/strict';
import {afterEach, beforeEach, test} from 'node:test';
import {resolve} from '../src/resolve.js';
import {makeEcs} from '../src/ecs.js';
import {parseQuestion} from '../src/query.js';
import {
  T,
  ip4,
  makeQuery,
  makeResponse,
  parseMsg,
  mockUpstream,
  plainOptions,
  resetState,
  testClock,
} from './helpers.js';

let ttl = 120;
let scope = 0,
  refuse = false,
  upstream: ReturnType<typeof mockUpstream>;
beforeEach(() => {
  resetState();
  scope = 0;
  ttl = 120;
  refuse = false;
  upstream = mockUpstream(q => {
    const sent = q.opt!.options.find(o => o.code === 8)!.data;
    const data = [...sent];
    data[3] = scope;
    const qname = q.question[0].name;
    if (refuse && sent[2]) return makeResponse({qname, qtype: T.A, rcode: 5});
    return makeResponse({
      qname,
      qtype: T.A,
      answer: [{type: T.A, ttl, rdata: ip4('192.0.2.' + (1 + scope))}],
      opt: {options: [{code: 8, data}]},
    });
  });
});
afterEach(() => {
  upstream.restore();
  testClock.reset();
});
async function ask(ip: string, cd = false, host = 'dns.test') {
  const ecs = makeEcs(ip)!;
  const q = parseQuestion(
    makeQuery('scope.example.com', T.A, {
      cd,
      ecs: {family: ecs[5] as 1 | 2, prefix: ecs[6], address: ecs.slice(8)},
    })
  );
  const result = await resolve(q, plainOptions({ecs, host}));
  const msg = parseMsg(result.body);
  return {
    hit: !!result.hit,
    ecs: [...msg.opt!.options.find(o => o.code === 8)!.data],
    last: msg.answer[0].rdata[3],
  };
}
test('a verified global scope shares positive answers, restores the asking subnet and isolates flags and hosts', async () => {
  await ask('203.0.113.1');
  assert.deepEqual(await ask('198.51.100.7'), {
    hit: true,
    ecs: [0, 1, 24, 0, 198, 51, 100],
    last: 1,
  });
  assert.equal((await ask('2001:db8::1')).hit, true);
  assert.equal((await ask('198.51.100.7', true)).hit, false);
  assert.equal((await ask('198.51.100.7', false, 'other.test')).hit, false);
});
test('longest matching network wins, even for a non-byte prefix', async () => {
  scope = 23;
  await ask('192.0.2.1');
  scope = 16;
  assert.equal((await ask('192.0.4.1')).hit, false);
  assert.deepEqual(await ask('192.0.3.1'), {
    hit: true,
    ecs: [0, 1, 24, 23, 192, 0, 3],
    last: 24,
  });
  assert.equal((await ask('192.0.5.1')).last, 17);
  assert.equal((await ask('192.1.3.1')).hit, false);
});
test('scoped entries do not cross IPv6 network boundaries or their TTL', async () => {
  scope = 37;
  await ask('2001:db8:1000::1');
  assert.equal((await ask('2001:db8:17ff::1')).hit, true);
  assert.equal((await ask('2001:db8:1800::1')).hit, false);
  testClock.tick(121000);
  assert.equal((await ask('2001:db8:1100::1')).hit, false);
});
test('no sharing from a privacy fallback or an explicit /0 in either direction', async () => {
  refuse = true;
  await ask('203.0.113.1');
  refuse = false;
  const privacy = plainOptions({ecs: makeEcs('0.0.0.0', 0)});
  const query = parseQuestion(makeQuery('scope.example.com', T.A));
  assert.ok(!(await resolve(query, privacy)).hit);
  assert.equal((await ask('198.51.100.2')).hit, false);
  assert.equal((await ask('192.0.2.1')).hit, true);
  assert.ok(!(await resolve(query, plainOptions({ecs: makeEcs('::', 0)}))).hit);
});

test('a scoped reply removes ECS from an automatic-subnet client, including on a RAM hit', async () => {
  await ask('198.51.100.3');
  const q = parseQuestion(makeQuery('Scope.example.com', T.A, {id: 7}));
  const debug = {cache: 'none', hedged: false};
  const reply = await resolve(q, plainOptions({ip: '192.0.2.1', debug}));
  const msg = parseMsg(reply.body);
  assert.equal(debug.cache, 'scope');
  assert.equal(msg.id, 7);
  assert.equal(msg.question[0].name, 'Scope.example.com.');
  assert.ok(!msg.opt?.options.some(o => o.code === 8));
});
test('a scope longer than the source does not authorize sharing', async () => {
  scope = 64;
  await ask('2001:db8:1000::1');
  assert.equal((await ask('2001:db8:1001::1')).hit, false);
});

test('a concurrent narrower result beats an exact key with global scope', async () => {
  const global = ask('192.0.2.1');
  scope = 16;
  const narrow = ask('192.0.3.1');
  await Promise.all([global, narrow]);
  const again = await ask('192.0.2.1');
  assert.equal(again.last, 17);
  assert.equal(again.ecs[3], 16);
});

test('a cross-subnet response expires at the original TTL even below the local floor', async () => {
  testClock.set(1800000000000);
  ttl = 3;
  await ask('192.0.2.1');
  testClock.tick(1000);
  const q = parseQuestion(makeQuery('scope.example.com', T.A));
  const hit = await resolve(q, plainOptions({ip: '198.51.100.1'}));
  assert.equal(hit.hit, true);
  assert.equal(parseMsg(hit.body).answer[0].ttl, 2);
  testClock.tick(2000);
  assert.equal((await ask('198.51.100.1')).hit, false);
});
