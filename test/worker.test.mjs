import test from 'node:test';
import assert from 'node:assert/strict';
import { handleRequest, validatePublicUrl, isBlockedIp, detectTechFromResponse } from '../src/worker.mjs';

const ENV = { ZYLA_SECRET: 'test-secret-123' };

test('OPTIONS returns 204 CORS', async () => {
  const res = await handleRequest(new Request('https://example.workers.dev/v1/dns-whois-audit', { method: 'OPTIONS' }), ENV);
  assert.equal(res.status, 204);
  assert.equal(res.headers.get('access-control-allow-origin'), '*');
});

test('/health returns 200 without auth', async () => {
  const res = await handleRequest(new Request('https://example.workers.dev/health'), ENV);
  assert.equal(res.status, 200);
  const json = await res.json();
  assert.equal(json.ok, true);
  assert.equal(json.endpoints.length, 5);
});

test('missing or bad secret returns 401', async () => {
  const r1 = await handleRequest(new Request('https://example.workers.dev/v1/ip-asn-intel?ip=1.1.1.1'), ENV);
  assert.equal(r1.status, 401);
  const r2 = await handleRequest(
    new Request('https://example.workers.dev/v1/ip-asn-intel?ip=1.1.1.1', { headers: { 'X-Zyla-Secret': 'wrong' } }),
    ENV
  );
  assert.equal(r2.status, 401);
});

test('SSRF guard blocks private and loopback addresses', () => {
  assert.equal(isBlockedIp('127.0.0.1'), true);
  assert.equal(isBlockedIp('10.0.0.5'), true);
  assert.equal(isBlockedIp('169.254.169.254'), true);
  assert.equal(isBlockedIp('192.168.1.1'), true);
  assert.equal(isBlockedIp('172.16.0.1'), true);
  assert.equal(isBlockedIp('::1'), true);
  assert.equal(isBlockedIp('1.1.1.1'), false);
  assert.equal(validatePublicUrl('http://localhost:8080').ok, false);
  assert.equal(validatePublicUrl('file:///etc/passwd').ok, false);
  assert.equal(validatePublicUrl('https://example.com').ok, true);
});

test('tech stack detector identifies Cloudflare, Next.js, Stripe, Sentry', () => {
  const h = new Headers({ 'cf-ray': 'abc', 'x-powered-by': 'Next.js' });
  const html = '<script src="https://js.stripe.com/v3/"></script><script src="https://browser.sentry-cdn.com/x.js"></script>';
  const names = detectTechFromResponse(h, html).map((t) => t.name);
  assert.deepEqual(names.sort(), ['Cloudflare', 'Next.js', 'Sentry', 'Stripe'].sort());
});

test('meta-seo-extract parses title, og, headings, and security headers', async () => {
  const mockFetch = async () =>
    new Response('<html><head><title>Hello</title><meta name="description" content="Desc"><meta property="og:title" content="OG Hello"></head><body><h1>Main</h1></body></html>', {
      status: 200,
      headers: { 'strict-transport-security': 'max-age=31536000', 'x-content-type-options': 'nosniff' },
    });
  const res = await handleRequest(
    new Request('https://example.workers.dev/v1/meta-seo-extract?url=https://example.com', {
      headers: { 'X-Zyla-Secret': ENV.ZYLA_SECRET },
    }),
    ENV,
    mockFetch
  );
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.seo.title, 'Hello');
  assert.equal(body.seo.openGraph.title, 'OG Hello');
  assert.deepEqual(body.seo.headings.h1, ['Main']);
  assert.equal(body.securityHeaders.score, '2/6');
});
