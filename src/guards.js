import dns from 'node:dns/promises';
import net from 'node:net';
import crypto from 'node:crypto';

const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * Parses JSON while stripping prototype-polluting keys (__proto__, constructor, prototype).
 */
export function safeJsonParse(raw) {
  return JSON.parse(raw, (key, value) => {
    if (DANGEROUS_KEYS.has(key)) return undefined;
    return value;
  });
}

/**
 * Recursively merges objects without polluting Object.prototype.
 */
export function safeMerge(target, source) {
  if (!source || typeof source !== 'object') return target;
  for (const key of Object.keys(source)) {
    if (DANGEROUS_KEYS.has(key)) continue;
    const val = source[key];
    if (val && typeof val === 'object' && !Array.isArray(val)) {
      if (!Object.prototype.hasOwnProperty.call(target, key) || typeof target[key] !== 'object' || target[key] === null) {
        target[key] = Object.create(null);
      }
      safeMerge(target[key], val);
    } else {
      target[key] = val;
    }
  }
  return target;
}

/**
 * Escapes HTML special characters to neutralize Reflected and Stored XSS.
 */
export function escapeHtml(input) {
  return String(input)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

/**
 * Detects loopback, RFC1918 private, and link-local (cloud metadata) IPs.
 */
export function isPrivateIp(ip) {
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    return (
      lower === '::1' ||
      lower === '::' ||
      lower.startsWith('fc') ||
      lower.startsWith('fd') ||
      lower.startsWith('fe80') ||
      lower.startsWith('::ffff:127.') ||
      lower.startsWith('::ffff:10.') ||
      lower.startsWith('::ffff:192.168.') ||
      lower.startsWith('::ffff:169.254.')
    );
  }
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168)
  );
}

/**
 * Validates an outbound URL against SSRF by checking protocol and resolved DNS IP.
 */
export async function assertSafeUrl(rawUrl, { allowedProtocols = ['http:', 'https:'] } = {}) {
  const parsed = new URL(rawUrl);
  if (!allowedProtocols.includes(parsed.protocol)) {
    throw new Error(`SSRF_BLOCKED_PROTOCOL: ${parsed.protocol}`);
  }
  const { address } = await dns.lookup(parsed.hostname);
  if (isPrivateIp(address)) {
    throw new Error(`SSRF_BLOCKED_PRIVATE_IP: ${parsed.hostname} resolved to ${address}`);
  }
  return parsed.toString();
}

/**
 * Constant-time HMAC-SHA256 verification to prevent timing side-channel leaks.
 */
export function verifyHmacSha256(data, secret, providedSignature, encoding = 'base64url') {
  if (typeof providedSignature !== 'string' || !providedSignature) return false;
  const expected = crypto.createHmac('sha256', secret).update(data).digest(encoding);
  const a = Buffer.from(providedSignature);
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
