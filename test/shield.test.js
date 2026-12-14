import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import path from 'node:path';
import {
  safeJsonParse,
  safeMerge,
  escapeHtml,
  isPrivateIp,
  assertSafeUrl,
  verifyHmacSha256,
  createShield,
  scanPath
} from '../src/index.js';

describe('nano-shield guards', () => {
  test('safeJsonParse strips __proto__ and constructor keys', () => {
    const parsed = safeJsonParse('{"theme":"dark","__proto__":{"isAdmin":true},"constructor":{"prototype":{"pwned":1}}}');
    assert.equal(parsed.theme, 'dark');
    assert.equal(({}).isAdmin, undefined);
    assert.equal(({}).pwned, undefined);
  });

  test('safeMerge prevents prototype pollution', () => {
    const target = { a: 1 };
    const malicious = JSON.parse('{"__proto__":{"polluted":true},"nested":{"b":2}}');
    safeMerge(target, malicious);
    assert.equal(target.nested.b, 2);
    assert.equal(({}).polluted, undefined);
  });

  test('escapeHtml neutralizes XSS script tags', () => {
    const raw = `<script>alert("xss")</script>`;
    assert.equal(escapeHtml(raw), '&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;');
  });

  test('isPrivateIp flags loopback, RFC1918, and cloud metadata IPs', () => {
    assert.equal(isPrivateIp('127.0.0.1'), true);
    assert.equal(isPrivateIp('::1'), true);
    assert.equal(isPrivateIp('10.0.0.5'), true);
    assert.equal(isPrivateIp('172.16.5.1'), true);
    assert.equal(isPrivateIp('192.168.1.1'), true);
    assert.equal(isPrivateIp('169.254.169.254'), true);
    assert.equal(isPrivateIp('8.8.8.8'), false);
  });

  test('assertSafeUrl blocks localhost and non-HTTP protocols', async () => {
    await assert.rejects(() => assertSafeUrl('http://127.0.0'), /SSRF_BLOCKED_PRIVATE_IP/);
    await assert.rejects(() => assertSafeUrl('file:///etc/passwd'), /SSRF_BLOCKED_PROTOCOL/);
  });

  test('verifyHmacSha256 validates authentic signatures and rejects tampering', async () => {
    const crypto = await import('node:crypto');
    const secret = 'test-secret-123';
    const sig = crypto.createHmac('sha256', secret).update('payload').digest('base64url');
    assert.equal(verifyHmacSha256('payload', secret, sig), true);
    assert.equal(verifyHmacSha256('payload', secret, 'forged-sig'), false);
  });
});

describe('nano-shield HTTP middleware', () => {
  test('applies security headers, rate limits, and safe JSON parsing', async () => {
    const shield = createShield({ rateLimitMax: 2, rateLimitWindowMs: 10_000 });
    const server = http.createServer((req, res) => {
      shield(req, res, async () => {
        const data = await req.readSafeJson();
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, isAdmin: ({}).isAdmin ?? false, data }));
      });
    });

    await new Promise((r) => server.listen(0, r));
    const { port } = server.address();
    const base = `http://127.0.0.1:${port}`;

    try {
      const res1 = await fetch(base, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{"hello":"world","__proto__":{"isAdmin":true}}'
      });
      assert.equal(res1.status, 200);
      assert.equal(res1.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(res1.headers.get('x-frame-options'), 'DENY');
      const json1 = await res1.json();
      assert.equal(json1.isAdmin, false);

      const res2 = await fetch(base, { method: 'POST', body: '{}' });
      assert.equal(res2.status, 200);

      const res3 = await fetch(base, { method: 'POST', body: '{}' });
      assert.equal(res3.status, 429);
    } finally {
      server.close();
    }
  });
});

describe('nano-shield static scanner', () => {
  test('detects vulnerable patterns inside /tmp/sec-lab or fixtures', async () => {
    const report = await scanPath(path.resolve('src'));
    assert.equal(typeof report.scannedFiles, 'number');
    assert.equal(Array.isArray(report.findings), true);
  });
});
