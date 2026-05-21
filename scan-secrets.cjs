#!/usr/bin/env node
/**
 * scan-secrets
 * Scans git-tracked files for inlined API keys and secrets.
 *
 * Usage:
 *   npx scan-secrets                  # scan tracked files only
 *   npx scan-secrets --all            # scan all files including untracked
 *   npx scan-secrets --strict         # exit 1 if any findings (CI/pre-commit)
 *   npx scan-secrets --json           # output findings as JSON
 */

const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const args = process.argv.slice(2);
const ALL_FILES = args.includes('--all');
const STRICT = args.includes('--strict');
const JSON_OUT = args.includes('--json');

// ─── Secret patterns ──────────────────────────────────────────────────────────
const PATTERNS = [
  { name: 'OpenRouter key',     regex: /sk-or-v1-[a-f0-9]{60,}/g },
  { name: 'OpenAI key',         regex: /sk-[a-zA-Z0-9]{40,}/g },
  { name: 'Anthropic key',      regex: /sk-ant-[a-zA-Z0-9\-]{80,}/g },
  { name: 'GitHub PAT (new)',   regex: /github_pat_[a-zA-Z0-9_]{40,}/g },
  { name: 'GitHub PAT (old)',   regex: /ghp_[a-zA-Z0-9]{36,}/g },
  { name: 'AWS access key',     regex: /AKIA[A-Z0-9]{16}/g },
  { name: 'AWS secret key',     regex: /(?:aws_secret|AWS_SECRET)[^\n]{0,20}[a-zA-Z0-9+/]{40}/g },
  { name: 'JWT token',          regex: /eyJhbGciOi[a-zA-Z0-9\-_]+\.[a-zA-Z0-9\-_]+\.[a-zA-Z0-9\-_]+/g },
  { name: 'n8n encryption key', regex: /"encryptionKey"\s*:\s*"[^"]{20,}"/g },
  { name: 'Serper key',         regex: /(?:SERPER_API_KEY|serper)[^\n]{0,10}[a-f0-9]{32,}/gi },
  { name: 'Stripe key',         regex: /(?:sk|pk)_(?:live|test)_[a-zA-Z0-9]{24,}/g },
  { name: 'Telegram bot token', regex: /\d{8,10}:[a-zA-Z0-9\-_]{35}/g },
  { name: 'Generic bearer',     regex: /Bearer\s+(?!\\$\()[a-zA-Z0-9\-_\.]{40,}/g },
  { name: 'Generic hex secret', regex: /(?:secret|token|password|api_key|apikey)\s*[=:]\s*["']?[a-f0-9]{40,}["']?/gi },
];

// ─── Skip rules ───────────────────────────────────────────────────────────────
const SKIP_PATHS = [
  /node_modules/,
  /\.next\//,
  /\.cache\//,
  /\.git\//,
  /package-lock\.json$/,
  /yarn\.lock$/,
  /pnpm-lock\.yaml$/,
  /\.sqlite/,
  /\.(png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot|pdf|zip|tar|gz)$/i,
  /scan-secrets\.cjs$/,
];

const SAFE_LINE_PATTERNS = [
  /^\s*#/,
  /^\s*\/\//,
  /^\s*\*/,
  /\$\{[A-Z_]+\}/,
  /process\.env\./,
  /ghp_\.\.\./,
  /sk-or-\.\.\./,
  /your[-_]?api[-_]?key/i,
  /example/i,
  /placeholder/i,
];

// ─── Helpers ──────────────────────────────────────────────────────────────────
function getTrackedFiles() {
  try {
    return execSync('git ls-files', { encoding: 'utf8' }).split('\n').filter(Boolean);
  } catch {
    console.error('Not a git repo or git not available.');
    process.exit(1);
  }
}

function getAllFiles(dir = '.', results = []) {
  for (const entry of fs.readdirSync(dir)) {
    const full = path.join(dir, entry);
    if (SKIP_PATHS.some(p => p.test(full))) continue;
    try {
      const stat = fs.statSync(full);
      if (stat.isDirectory()) getAllFiles(full, results);
      else results.push(full);
    } catch { /* skip unreadable */ }
  }
  return results;
}

function isBinary(filePath) {
  try {
    const buf = Buffer.alloc(512);
    const fd = fs.openSync(filePath, 'r');
    const bytesRead = fs.readSync(fd, buf, 0, 512, 0);
    fs.closeSync(fd);
    for (let i = 0; i < bytesRead; i++) {
      if (buf[i] === 0) return true;
    }
    return false;
  } catch {
    return true;
  }
}

// ─── Scan ─────────────────────────────────────────────────────────────────────
const files = ALL_FILES ? getAllFiles() : getTrackedFiles();
const findings = [];

for (const filePath of files) {
  if (SKIP_PATHS.some(p => p.test(filePath))) continue;
  if (!fs.existsSync(filePath)) continue;
  if (isBinary(filePath)) continue;

  let content;
  try { content = fs.readFileSync(filePath, 'utf8'); } catch { continue; }

  const lines = content.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (SAFE_LINE_PATTERNS.some(p => p.test(line))) continue;

    for (const { name, regex } of PATTERNS) {
      regex.lastIndex = 0;
      const match = regex.exec(line);
      if (match) {
        const value = match[0];
        findings.push({
          file: filePath,
          line: i + 1,
          type: name,
          redacted: value.length > 20 ? value.slice(0, 8) + '...' + value.slice(-4) : value,
        });
      }
    }
  }
}

// ─── Output ───────────────────────────────────────────────────────────────────
if (JSON_OUT) {
  console.log(JSON.stringify({ scanned: files.length, findings }, null, 2));
} else {
  console.log('\n=== scan-secrets ===');
  console.log(`Scanned: ${files.length} files  |  Mode: ${ALL_FILES ? 'all files' : 'git-tracked only'}\n`);

  if (findings.length === 0) {
    console.log('✓ No secrets found.');
  } else {
    console.log(`⚠  ${findings.length} potential secret(s) found:\n`);
    for (const f of findings) {
      console.log(`  [${f.type}]`);
      console.log(`    ${f.file}:${f.line}`);
      console.log(`    ${f.redacted}\n`);
    }
    console.log('Fix options:');
    console.log('  1. Move to .env.local / .env (ensure it is gitignored)');
    console.log('  2. git rm --cached <file>  then add to .gitignore');
    console.log('  3. If in git history: rotate the key + scrub history with BFG or git filter-repo');
  }
  console.log('');
}

if (STRICT && findings.length > 0) process.exit(1);
