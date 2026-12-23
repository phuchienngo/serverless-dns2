/** Regression tests for bursts on a single isolate. All I/O is simulated. */
import assert from 'node:assert/strict';
import {beforeEach, afterEach, test} from 'node:test';
import {SHARED_WAIT_MS} from '../src/config.js';
import {Loaded} from '../src/loaded.js';
import {noSubnet} from '../src/ecs.js';
import {loadCloudflareRanges} from '../src/cloudflare-ips.js';
import {resolve, firstAnswer} from '../src/resolve.js';
import {parseQuestion} from '../src/query.js';
import {resetCache} from '../src/cache.js';
import {coalesce} from '../src/upstream.js';
import {
  makeQuery,
  makeResponse,
  mockUpstream,
  ip4,
  parseMsg,
  plainOptions,
  resetState,
  T,
  type Msg,
} from './helpers.js';

const name = 'burst.example.com';
const sleep = (ms: number) => new Promise<void>(done => setTimeout(done, ms));
function gate() {
  let release!: () => void;
  const waiting = new Promise<void>(done => (release = done));
  return {waiting, release};
}
function answer(q: Msg, ip = '1.1.1.1') {
  return makeResponse({
    qname: q.question[0].name,
    qtype: T.A,
    answer: [{type: T.A, ttl: 120, rdata: ip4(ip)}],
  });
}
const question = (id = 1, type: number = T.A) =>
  parseQuestion(makeQuery(id % 2 ? name : name.toUpperCase(), type, {id}));
const ask = (
  id: number,
  options: Record<string, unknown> = {},
  type: number = T.A
) => resolve(question(id, type), plainOptions(options));
const result = (rcode = 0) => ({
  body: makeResponse({qname: name, qtype: T.A, rcode}),
  ttl: 60,
});
function fakeCache() {
  const entries = new Map<string, Response>();
  return {
    reads: 0,
    writes: 0,
    async match(req: Request) {
      this.reads++;
      return entries.get(req.url)?.clone();
    },
    async put(req: Request, res: Response) {
      this.writes++;
      entries.set(req.url, res);
    },
  };
}
let upstream: ReturnType<typeof mockUpstream> | undefined;
beforeEach(resetState);
afterEach(() => {
  upstream?.restore();
  upstream = undefined;
});

test('one replacement for a group after timeout, including a delayed replacement', async () => {
  const late = gate();
  let runs = 0;
  const task = async () => {
    runs++;
    await late.waiting;
    return result();
  };
  const batch = Array.from({length: 12}, (_, i) =>
    coalesce('burst', question(i), task)
  );
  await sleep(SHARED_WAIT_MS + 18);
  late.release();
  await Promise.all(batch);
  assert.equal(runs, 2);
});

test('one replacement even if the first owner fails and the new one finishes immediately', async () => {
  let runs = 0;
  const task = async () => {
    if (++runs === 1) throw Error('reset');
    return result();
  };
  const batch = Array.from({length: 10}, (_, i) =>
    coalesce('fail', question(i), task)
  );
  const results = await Promise.allSettled(batch);
  assert.equal(results.filter(r => r.status === 'fulfilled').length, 9);
  assert.equal(runs, 2);
});

test('concurrent ECH config waiters elect one replacement', async () => {
  const late = gate();
  let runs = 0;
  const memo = new Loaded(async () => {
    runs++;
    await late.waiting;
    return 'config';
  });
  const batch = Array.from({length: 8}, () => memo.get(undefined));
  await sleep(SHARED_WAIT_MS + 18);
  late.release();
  await Promise.all(batch);
  assert.equal(runs, 2);
});

test('a superseded response cannot replace the newer answer in either cache', async () => {
  const old = gate(),
    cache = fakeCache();
  let slow = true;
  upstream = mockUpstream(async q => {
    if (!slow) return answer(q, '1.0.0.1');
    await old.waiting;
    return answer(q);
  });
  const original = ask(1, {cache});
  await sleep(SHARED_WAIT_MS + 10);
  slow = false;
  try {
    await ask(2, {cache});
  } finally {
    old.release();
  }
  await original;
  const ip = async () => [
    ...parseMsg((await ask(3, {cache})).body).answer[0].rdata,
  ];
  assert.deepEqual(await ip(), ip4('1.0.0.1'));
  assert.equal(cache.writes, 1);
  resetCache();
  const hit = await cache.match(
    new Request('https://dns.test/__cache/' + name + '/1/none/000')
  );
  assert.deepEqual(
    [...parseMsg(new Uint8Array(await hit!.arrayBuffer())).answer[0].rdata],
    ip4('1.0.0.1')
  );
});

test('one Cache API match on concurrent hits with client-specific copies', async () => {
  const cache = fakeCache();
  const hold = gate();
  let refresh = false;
  upstream = mockUpstream(async q => {
    if (refresh) await hold.waiting;
    return answer(q);
  });
  await ask(1, {cache});
  resetCache();
  cache.reads = 0;
  refresh = true;
  const work: Promise<unknown>[] = [];
  try {
    const batch = await Promise.all(
      [1, 2, 3, 4].map(i =>
        ask(i, {cache, waitUntil: (p: Promise<unknown>) => work.push(p)})
      )
    );
    for (const [i, r] of batch.entries()) {
      assert.ok(r.hit);
      assert.equal(parseMsg(r.body).id, i + 1);
      assert.equal(
        parseMsg(r.body).question[0].name,
        (i % 2 ? name.toUpperCase() : name) + '.'
      );
    }
    assert.equal(cache.reads, 1);
  } finally {
    hold.release();
    await Promise.all(work);
  }
});

test('SERVFAIL gives a fresh cache entry a chance but a stuck read is bounded', async () => {
  const error = result(2),
    fresh = {result: result(), refresh: false};
  assert.equal(
    await firstAnswer(
      sleep(3).then(() => fresh),
      Promise.resolve(error)
    ),
    fresh.result
  );
  assert.equal(
    await firstAnswer(Promise.resolve(null), Promise.resolve(error)),
    error
  );
  const never = new Promise<null>(() => {});
  assert.equal(
    await Promise.race([
      firstAnswer(never, Promise.resolve(error)),
      sleep(250).then(() => null),
    ]),
    error
  );
  for (const code of [0, 3, 5]) {
    const fast = result(code);
    assert.equal(
      await firstAnswer(
        sleep(3).then(() => fresh),
        Promise.resolve(fast)
      ),
      fast
    );
  }
});

test('no ECH config lets an empty HTTPS reply finish while the A probe is pending', async () => {
  const hold = gate();
  loadCloudflareRanges({v4: ['104.16.0.0/13']});
  upstream = mockUpstream(async q => {
    const {name: qname, type: qtype} = q.question[0];
    if (qtype === T.A) {
      await hold.waiting;
      return answer(q);
    }
    return makeResponse({qname, qtype});
  });
  const pending = ask(1, {}, T.HTTPS);
  try {
    const fast = await Promise.race([pending, sleep(30).then(() => null)]);
    assert.ok(fast);
    assert.equal(parseMsg(fast.body).answer.length, 0);
  } finally {
    hold.release();
    await pending;
  }
});

test('identical IPv4 /0 requests can use the second valid answer immediately', async () => {
  let first = true;
  const hold = gate();
  upstream = mockUpstream(async q => {
    if (first) {
      first = false;
      await hold.waiting;
    }
    return answer(q);
  });
  const pending = ask(1, {ecs: noSubnet()});
  try {
    assert.ok(await Promise.race([pending, sleep(30).then(() => null)]));
    assert.deepEqual(upstream.calls[0].raw, upstream.calls[1].raw);
  } finally {
    hold.release();
    await pending;
  }
});

test('waiters can replace two abandoned owners without each starting work', async () => {
  let runs = 0;
  const request = (id: number) =>
    coalesce('abandoned', question(id), async () => {
      if (++runs <= 2) return new Promise<never>(() => {});
      const own = result();
      new DataView(own.body.buffer).setUint16(0, id);
      return own;
    });
  void request(1);
  void request(2);
  const pending = Promise.all(
    Array.from({length: 5}, (_, i) => request(i + 3))
  );
  const answers = await Promise.race([pending, sleep(800).then(() => null)]);
  assert.ok(answers);
  assert.equal(runs, 3);
  assert.deepEqual(
    answers.map(r => parseMsg(r.body).id),
    [3, 4, 5, 6, 7]
  );
});

test('a failed replacement does not launch a retry for every waiter', async () => {
  let runs = 0;
  const task = async () => {
    runs++;
    throw Error('failure');
  };
  const batch = Array.from({length: 10}, () =>
    coalesce('fail-twice', question(), task)
  );
  const settled = await Promise.allSettled(batch);
  assert.ok(settled.every(r => r.status === 'rejected'));
  assert.equal(runs, 2);
});

test('a prompt ECS success cancels the speculative fallback and its hedge', async () => {
  const hold = gate();
  upstream = mockUpstream(async q => {
    if (q.opt?.options.find(o => o.code === 8)?.data[2] === 0)
      await hold.waiting;
    return answer(q);
  });
  try {
    const reply = await ask(1, {ip: '203.0.113.72'});
    assert.equal(parseMsg(reply.body).rcode, 0);
    await sleep(75);
    assert.equal(upstream.calls.length, 1);
  } finally {
    hold.release();
  }
});

test('the identical /0 race skips SERVFAIL and caches the good reply', async () => {
  let count = 0;
  upstream = mockUpstream(async q => {
    if (++count === 1) return result(2).body;
    await sleep(2);
    return answer(q);
  });
  const opts = {ecs: noSubnet()};
  assert.equal(parseMsg((await ask(1, opts)).body).rcode, 0);
  assert.equal((await ask(2, opts)).hit, true);
  assert.equal(count, 2);
});

test('a pair of DNS failures on /0 preserves the primary rcode', async () => {
  let count = 0;
  upstream = mockUpstream(() => result(++count === 1 ? 2 : 5).body);
  assert.equal(parseMsg((await ask(1, {ecs: noSubnet()})).body).rcode, 2);
  assert.equal(count, 2);
});

test('a shared cache match masks a faster upstream SERVFAIL through resolve', async () => {
  const cache = fakeCache();
  let fail = false;
  upstream = mockUpstream(q => (fail ? result(2).body : answer(q)));
  await ask(1, {cache});
  resetCache();
  fail = true;
  const match = cache.match.bind(cache);
  cache.match = async req => {
    await sleep(3);
    return match(req);
  };
  const a = await ask(2, {cache});
  assert.equal(a.hit, true);
  assert.equal(parseMsg(a.body).rcode, 0);
  assert.equal(parseMsg(a.body).id, 2);
  assert.equal(cache.writes, 1);
});

test('clients arriving after a Cache API miss share it while upstream is pending', async () => {
  const cache = fakeCache(),
    hold = gate();
  upstream = mockUpstream(async q => {
    await hold.waiting;
    return answer(q);
  });
  const owner = ask(1, {cache});
  await sleep(5);
  const later = ask(2, {cache});
  hold.release();
  await Promise.all([owner, later]);
  assert.equal(cache.reads, 1);
});

test('a second ECS attempt can win before the speculative fallback starts', async () => {
  const hold = gate();
  let preferred = 0;
  let fallback = 0;
  upstream = mockUpstream(async q => {
    if (q.opt?.options.find(o => o.code === 8)?.data[2] === 0) {
      fallback++;
      await hold.waiting;
    } else if (++preferred === 1) {
      await hold.waiting;
    }
    return answer(q);
  });
  try {
    const reply = await ask(1, {ip: '203.0.113.72'});
    assert.equal(parseMsg(reply.body).rcode, 0);
    assert.equal(preferred, 2);
    assert.equal(fallback, 0);
  } finally {
    hold.release();
  }
});

test('an explicit IPv4 /0 SERVFAIL also bounds a stalled peer', async () => {
  const stalled = gate();
  let calls = 0;
  upstream = mockUpstream(async q => {
    if (++calls === 1) return result(2).body;
    await stalled.waiting;
    return answer(q);
  });
  try {
    const reply = await Promise.race([
      ask(1, {ecs: noSubnet()}),
      sleep(180).then(() => null),
    ]);
    assert.ok(reply);
    assert.equal(parseMsg(reply.body).rcode, 2);
    assert.equal(calls, 2);
  } finally {
    stalled.release();
  }
});

test('a good shared response still wins during failure backoff', async () => {
  const cache = fakeCache();
  const source = fakeCache();
  upstream = mockUpstream(q => answer(q));
  await ask(1, {cache: source});
  resetCache();
  upstream.restore();
  upstream = mockUpstream(() => result(2).body);
  assert.equal(parseMsg((await ask(2, {cache})).body).rcode, 2);
  const debug = {cache: 'none', hedged: false};
  const reply = await ask(3, {cache: source, debug});
  assert.equal(parseMsg(reply.body).rcode, 0);
  assert.equal(debug.cache, 'shared');
  assert.equal(upstream.calls.length, 1);
  assert.equal(cache.writes, 0);
});

test('a cold request starts the edge read first without waiting for it or duplicating it', async () => {
  const order: string[] = [];
  const hold = gate();
  const cache = fakeCache();
  cache.match = async () => {
    order.push('edge');
    await hold.waiting;
    return undefined;
  };
  upstream = mockUpstream(q => {
    order.push('upstream');
    return answer(q);
  });
  try {
    const pair = Promise.all([ask(1, {cache}), ask(2, {cache})]);
    assert.deepEqual(order, ['edge', 'upstream']);
    const replies = await Promise.race([pair, sleep(100).then(() => null)]);
    assert.ok(replies);
    assert.deepEqual(
      replies.map(r => parseMsg(r.body).id),
      [1, 2]
    );
  } finally {
    hold.release();
  }
});

test('a delayed /0 fallback is not retried after preferred ECS succeeds', async () => {
  const preferred = gate();
  const privacy = gate();
  let fallbacks = 0;
  upstream = mockUpstream(async q => {
    if (q.opt?.options.find(o => o.code === 8)?.data[2] === 0) {
      fallbacks++;
      preferred.release();
      await privacy.waiting;
    } else {
      await preferred.waiting;
    }
    return answer(q);
  });
  try {
    const result = await ask(1, {ip: '203.0.113.72'});
    assert.equal(parseMsg(result.body).rcode, 0);
    await sleep(75);
    assert.equal(fallbacks, 1);
  } finally {
    preferred.release();
    privacy.release();
  }
});
