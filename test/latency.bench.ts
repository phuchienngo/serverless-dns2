/** Run from the repository root after build-lists. The upstream and Cache API are mocked. */
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {loadBlocklist} from '../src/blocklist.js';
import {resetCache} from '../src/cache.js';
import {route} from '../src/handlers.js';
import {ip4, makeQuery, makeResponse, soaRdata, T} from './helpers.js';

loadBlocklist(
  new Uint8Array(readFileSync('build/blocklist.bin')).buffer,
  JSON.parse(readFileSync('build/rules.json', 'utf8'))
);

const host = 'https://dns.test';
const name = 'www.example.com';
const ctx = {
  env: {},
  ip: '203.0.113.7',
  cache: {
    match: async () => undefined,
    put: async () => {},
  } as unknown as Cache,
  // Omit waitUntil so speculative background work cannot outlive this mock.
};
const wire = (domain: string, type: number = T.A) =>
  Buffer.from(makeQuery(domain, type));
const get = (domain: string, type: number = T.A) =>
  new Request(
    host + '/dns-query?dns=' + wire(domain, type).toString('base64url')
  );
const query = wire(name);
const post = () =>
  new Request(host + '/dns-query', {
    method: 'POST',
    headers: {'content-type': 'application/dns-message'},
    body: query,
  });
const answer = makeResponse({
  qname: name,
  qtype: T.A,
  answer: ['1.1.1.1', '1.0.0.1'].map(ip => ({
    type: T.A,
    ttl: 300,
    rdata: ip4(ip),
  })),
});

async function measure(
  label: string,
  request: Request | (() => Request),
  miss = false
) {
  const samples: number[] = [];
  for (let i = 0; i < 12000; i++) {
    if (miss) resetCache();
    const req = typeof request === 'function' ? request() : request;
    const start = performance.now();
    const res = await route(req, ctx);
    const us = (performance.now() - start) * 1000;
    if (i >= 2000) samples.push(us);
    assert.equal(res.status, 200);
    if (i === 1) {
      assert.equal(res.headers.has('x-cache'), label.includes('hit'));
      if (label.includes('JSON')) {
        const json = (await res.json()) as {Status: number; Answer: unknown[]};
        assert.equal(json.Status, 0);
        assert.equal(json.Answer.length, 2);
      } else {
        const bytes = new Uint8Array(await res.arrayBuffer());
        const negative =
          label.includes('blocked') || label.includes('NXDOMAIN');
        assert.equal(bytes[3] & 15, negative ? 3 : 0);
        assert.equal(bytes[7], negative ? 0 : 2);
      }
    }
  }
  samples.sort((a, b) => a - b);
  console.log(
    label,
    ...[0.5, 0.95, 0.99].map(p =>
      samples[Math.floor(p * samples.length)].toFixed(2)
    )
  );
}

const original = globalThis.fetch;
globalThis.fetch = async () => new Response(answer);
try {
  console.log('route (µs), p50 p95 p99');
  await measure('GET hit', get(name));
  await measure('POST hit', post);
  await measure('JSON hit', new Request(host + '/resolve?name=' + name));
  await measure('GET blocked', get('analytics.example.com'));
  await measure('GET miss (mock ECS)', get(name), true);
  const missing = 'gone.example.com';
  const denied = makeResponse({
    qname: missing,
    qtype: T.A,
    rcode: 3,
    authority: [
      {name: 'example.com', type: T.SOA, ttl: 300, rdata: soaRdata(300)},
    ],
  });
  let calls = 0;
  globalThis.fetch = async () => {
    calls++;
    return new Response(denied);
  };
  await route(get(missing), ctx);
  const initial = calls;
  assert.ok(initial > 0);
  await measure('GET NXDOMAIN hit (AAAA after A)', get(missing, T.AAAA));
  assert.equal(calls, initial);
} finally {
  globalThis.fetch = original;
}
