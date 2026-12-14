import fs from 'node:fs/promises';
import path from 'node:path';

const IGNORE_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'coverage']);
const TARGET_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts']);

export const SECURITY_RULES = [
  {
    id: 'SQLI_TEMPLATE_LITERAL',
    severity: 'HIGH',
    title: 'Potential SQL Injection via template literal interpolation',
    pattern: /\.(query|prepare|exec|execute)\s*\(\s*`[^`]*\$\{[^}]+\}[^`]*`/g,
    remediation: 'Use parameterized queries (? or $1) instead of interpolating variables into SQL strings.'
  },
  {
    id: 'SQLI_STRING_CONCAT',
    severity: 'HIGH',
    title: 'Potential SQL Injection via string concatenation',
    pattern: /['"`]\s*(SELECT|INSERT|UPDATE|DELETE|DROP)\b[^'"`]*['"`]\s*\+/gi,
    remediation: 'Bind parameters via prepared statements instead of concatenating strings with +.'
  },
  {
    id: 'JWT_UNVERIFIED_DECODE',
    severity: 'HIGH',
    title: 'Unverified jwt.decode() used without signature check',
    pattern: /\bjwt\.decode\s*\(/g,
    remediation: 'Replace jwt.decode() with jwt.verify() or verifyHmacSha256() and enforce an algorithm allowlist.'
  },
  {
    id: 'CMD_INJECTION_EXEC',
    severity: 'CRITICAL',
    title: 'Potential Command Injection via child_process.exec/execSync',
    pattern: /\b(exec|execSync)\s*\(\s*`[^`]*\$\{[^}]+\}[^`]*`/g,
    remediation: 'Use execFile() or spawn() with an explicit argument array instead of shell string interpolation.'
  },
  {
    id: 'PATH_TRAVERSAL_FS',
    severity: 'HIGH',
    title: 'Potential Path Traversal via dynamic file path in fs call',
    pattern: /\bfs\.(readFile|readFileSync|createReadStream|writeFile|writeFileSync)\s*\(\s*(`[^`]*\$\{[^}]+\}[^`]*`|path\.join\s*\([^)]*req\.)/g,
    remediation: 'Resolve the canonical path with path.resolve() and verify it starts with your intended base directory.'
  },
  {
    id: 'SSRF_DYNAMIC_FETCH',
    severity: 'HIGH',
    title: 'Potential SSRF via unvalidated request input passed to fetch()',
    pattern: /\bfetch\s*\(\s*(req\.|body\.|query\.|params\.)/g,
    remediation: 'Validate outbound URLs with assertSafeUrl() before passing user-controlled input to fetch().'
  },
  {
    id: 'DANGEROUS_EVAL',
    severity: 'CRITICAL',
    title: 'Dynamic code execution via eval() or new Function()',
    pattern: /\b(eval|Function)\s*\(/g,
    remediation: 'Avoid eval() and new Function(); parse structured data safely with JSON.parse().'
  },
  {
    id: 'XSS_INNER_HTML',
    severity: 'MEDIUM',
    title: 'Potential DOM XSS via innerHTML / dangerouslySetInnerHTML',
    pattern: /(\.innerHTML\s*=|dangerouslySetInnerHTML)/g,
    remediation: 'Use textContent or escapeHtml() before inserting untrusted strings into the DOM.'
  },
  {
    id: 'WEAK_CRYPTO_HASH',
    severity: 'MEDIUM',
    title: 'Weak cryptographic hash algorithm (MD5 or SHA-1)',
    pattern: /createHash\s*\(\s*['"`](md5|sha1)['"`]\s*\)/gi,
    remediation: 'Use SHA-256 or stronger (crypto.createHash("sha256")) for integrity checks, and scrypt/argon2 for passwords.'
  },
  {
    id: 'HARDCODED_SECRET',
    severity: 'HIGH',
    title: 'Potential hardcoded API key, token, or JWT secret',
    pattern: /\b(SECRET|API_KEY|JWT_SECRET|PASSWORD|PRIVATE_KEY)\s*[:=]\s*['"`][A-Za-z0-9_\-./+=]{12,}['"`]/g,
    remediation: 'Move secrets into environment variables (process.env) and exclude .env files from version control.'
  }
];

async function walkFiles(dir, results = []) {
  const entries = await fs.readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    if (IGNORE_DIRS.has(entry.name)) continue;
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      await walkFiles(fullPath, results);
    } else if (TARGET_EXTS.has(path.extname(entry.name))) {
      results.push(fullPath);
    }
  }
  return results;
}

/**
 * Scans a directory or single file for common Node.js security anti-patterns.
 */
export async function scanPath(targetPath) {
  const stat = await fs.stat(targetPath);
  const files = stat.isDirectory() ? await walkFiles(targetPath) : [targetPath];
  const findings = [];

  for (const file of files) {
    const content = await fs.readFile(file, 'utf8');
    const lines = content.split('\n');

    for (const rule of SECURITY_RULES) {
      rule.pattern.lastIndex = 0;
      let match;
      while ((match = rule.pattern.exec(content)) !== null) {
        const lineNum = content.slice(0, match.index).split('\n').length;
        findings.push({
          ruleId: rule.id,
          severity: rule.severity,
          title: rule.title,
          file: path.relative(process.cwd(), file) || path.basename(file),
          line: lineNum,
          snippet: (lines[lineNum - 1] || '').trim(),
          remediation: rule.remediation
        });
      }
    }
  }

  return {
    scannedFiles: files.length,
    totalFindings: findings.length,
    findings
  };
}
