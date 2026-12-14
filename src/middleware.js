import { safeJsonParse } from './guards.js';

const DEFAULT_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Permissions-Policy': 'geolocation=(), microphone=(), camera=()',
  'Content-Security-Policy': "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
};

/**
 * Creates a zero-dependency security middleware for node:http servers.
 */
export function createShield({
  maxBodyBytes = 1024 * 100, // 100 KB limit
  rateLimitWindowMs = 60_000,
  rateLimitMax = 100,
  customHeaders = {}
} = {}) {
  const hits = new Map();
  const headers = { ...DEFAULT_HEADERS, ...customHeaders };

  // Periodically prune expired rate-limit entries
  const cleanup = setInterval(() => {
    const now = Date.now();
    for (const [ip, entry] of hits) {
      if (now > entry.resetAt) hits.delete(ip);
    }
  }, rateLimitWindowMs);
  cleanup.unref();

  return function shield(req, res, next) {
    // 1. Apply strict defensive HTTP headers
    for (const [key, val] of Object.entries(headers)) {
      if (val !== null) res.setHeader(key, val);
    }
    res.removeHeader('X-Powered-By');

    // 2. Enforce per-IP sliding window rate limiting
    const ip = req.socket?.remoteAddress || 'unknown';
    const now = Date.now();
    let record = hits.get(ip);
    if (!record || now > record.resetAt) {
      record = { count: 0, resetAt: now + rateLimitWindowMs };
      hits.set(ip, record);
    }
    record.count += 1;
    res.setHeader('X-RateLimit-Limit', String(rateLimitMax));
    res.setHeader('X-RateLimit-Remaining', String(Math.max(0, rateLimitMax - record.count)));

    if (record.count > rateLimitMax) {
      res.writeHead(429, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Too Many Requests' }));
      return;
    }

    // 3. Attach safe, size-bounded JSON body parser
    req.readSafeJson = () =>
      new Promise((resolve, reject) => {
        let bytes = 0;
        const chunks = [];
        req.on('data', (chunk) => {
          bytes += chunk.length;
          if (bytes > maxBodyBytes) {
            req.destroy();
            reject(new Error(`PAYLOAD_TOO_LARGE: Exceeded ${maxBodyBytes} bytes`));
            return;
          }
          chunks.push(chunk);
        });
        req.on('end', () => {
          try {
            const text = Buffer.concat(chunks).toString('utf8');
            resolve(text ? safeJsonParse(text) : {});
          } catch (err) {
            reject(new Error(`INVALID_JSON: ${err.message}`));
          }
        });
        req.on('error', reject);
      });

    if (typeof next === 'function') next();
  };
}
