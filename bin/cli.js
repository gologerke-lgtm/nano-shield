#!/usr/bin/env node
import path from 'node:path';
import { scanPath } from '../src/scanner.js';

const args = process.argv.slice(2);
const scanIdx = args.indexOf('--scan');
const target = scanIdx !== -1 && args[scanIdx + 1] ? args[scanIdx + 1] : (args[0] || '.');
const jsonOutput = args.includes('--json');

const resolvedTarget = path.resolve(process.cwd(), target);

try {
  const report = await scanPath(resolvedTarget);

  if (jsonOutput) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(report.totalFindings > 0 ? 1 : 0);
  }

  console.log(`\n🛡️  nano-shield security audit: ${resolvedTarget}`);
  console.log(`   Scanned ${report.scannedFiles} file(s) — Found ${report.totalFindings} issue(s)\n`);

  if (report.totalFindings === 0) {
    console.log('✅ No high-risk vulnerability patterns detected.\n');
    process.exit(0);
  }

  for (const f of report.findings) {
    console.log(`[${f.severity}] ${f.ruleId} — ${f.title}`);
    console.log(`  Location : ${f.file}:${f.line}`);
    console.log(`  Code     : ${f.snippet}`);
    console.log(`  Fix      : ${f.remediation}\n`);
  }

  process.exit(1);
} catch (err) {
  console.error(`Error scanning ${resolvedTarget}: ${err.message}`);
  process.exit(2);
}
