# nano-shield

Zero-dependency Node.js security middleware, SSRF/prototype-pollution guards, and static vulnerability scanner built on native `node:http`, `node:crypto`, `node:dns`, and `node:net`.

## Features

- **HTTP Security Middleware (`createShield`)**: Injects CSP, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, sliding-window per-IP rate limiting, byte-bounded JSON body parsing, and `X-Powered-By` removal.
- **Prototype Pollution Guards (`safeJsonParse`, `safeMerge`)**: Strips `__proto__`, `constructor`, and `prototype` keys during JSON parsing and recursive object merges.
- **SSRF Protection (`assertSafeUrl`, `isPrivateIp`)**: Resolves hostnames via `dns.lookup()` and blocks loopback, RFC1918 private networks, and cloud metadata (`169.254.169.254`) ranges.
- **XSS & Timing-Safe Crypto (`escapeHtml`, `verifyHmacSha256`)**: Contextual HTML escaping and constant-time HMAC-SHA256 verification via `crypto.timingSafeEqual`.
- **Static Security Auditor CLI (`nano-shield --scan`)**: Scans `.js`, `.mjs`, `.cjs`, and `.ts` files against 10 vulnerability rules (SQLi, unverified `jwt.decode()`, command injection, path traversal, SSRF, `eval()`, DOM XSS, weak hashes, and hardcoded secrets).

## Quick Start

~~~js
import http from 'node:http';
import { createShield } from 'nano-shield';

const shield = createShield({ maxBodyBytes: 102400, rateLimitMax: 100 });

const server = http.createServer((req, res) => {
  shield(req, res, async () => {
    const body = await req.readSafeJson();
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ received: body }));
  });
});

server.listen(3000);
~~~

## CLI Security Scanner

~~~bash
node ./bin/cli.js --scan ./src
node ./bin/cli.js --scan ./src --json
~~~

## Test

~~~bash
npm test
~~~
