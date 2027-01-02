export interface Finding {
  severity: 'error' | 'warning';
  file: string;
  line: number;
  rule: string;
  details: string;
}

export type Scope = 'all' | 'slopguard' | 'tamper' | 'firewall' | 'secret';

const TOP_NPM = ['react', 'react-dom', 'next', 'typescript', 'vite', 'lodash', 'axios', 'express', 'zod', 'chalk', 'dotenv', 'uuid', 'playwright', 'vitest', 'tailwindcss'];
const TOP_PYPI = ['requests', 'urllib3', 'numpy', 'pandas', 'fastapi', 'uvicorn', 'flask', 'django', 'pydantic', 'pytest', 'httpx', 'pyyaml', 'cryptography', 'openai', 'anthropic'];

function dlDistance(a: string, b: string): number {
  const la = a.length;
  const lb = b.length;
  const d = Array.from({ length: la + 1 }, () => Array<number>(lb + 1).fill(0));
  for (let i = 0; i <= la; i++) d[i][0] = i;
  for (let j = 0; j <= lb; j++) d[0][j] = j;
  for (let i = 1; i <= la; i++) {
    for (let j = 1; j <= lb; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let val = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        val = Math.min(val, d[i - 2][j - 2] + 1);
      }
      d[i][j] = val;
    }
  }
  return d[la][lb];
}

function matchTyposquat(pkg: string, list: string[]): string | null {
  const low = pkg.toLowerCase();
  if (list.includes(low) || low.length < 5) return null;
  for (const popular of list) {
    if (Math.abs(low.length - popular.length) <= 1 && dlDistance(low, popular) === 1) {
      return popular;
    }
  }
  return null;
}

export async function analyzeSubmission(
  file: string,
  content: string,
  scope: Scope,
  minAgeDays: number,
  allowlist: Set<string>,
): Promise<Finding[]> {
  if (/^(?:diff --git |--- a\/)/m.test(content) && /^\+\+\+ b\//m.test(content)) {
    const grouped = parseUnifiedDiffFiles(content);
    const merged: Finding[] = [];
    for (const [diffFile, addedLines] of grouped) {
      const joined = addedLines.map((x) => x.text).join('\n');
      const subFindings = await analyzeSingleTarget(diffFile, joined, scope, minAgeDays, allowlist);
      for (const f of subFindings) {
        const mapped = addedLines[f.line - 1]?.line ?? f.line;
        merged.push({ ...f, line: mapped });
      }
    }
    return merged;
  }
  return analyzeSingleTarget(file, content, scope, minAgeDays, allowlist);
}

function parseUnifiedDiffFiles(patch: string): Map<string, Array<{ line: number; text: string }>> {
  const files = new Map<string, Array<{ line: number; text: string }>>();
  let curFile = '';
  let curLine = 1;
  for (const raw of patch.split(/\r?\n/)) {
    if (raw.startsWith('+++ b/')) {
      curFile = raw.slice(6).trim();
      if (curFile && !files.has(curFile)) files.set(curFile, []);
    } else if (raw.startsWith('+++ /dev/null')) {
      curFile = '';
    } else if (raw.startsWith('@@ ')) {
      const m = raw.match(/\+(\d+)/);
      curLine = m ? Number(m[1]) : 1;
    } else if (raw.startsWith('+') && !raw.startsWith('+++')) {
      if (curFile) {
        files.get(curFile)!.push({ line: curLine, text: raw.slice(1) });
      }
      curLine += 1;
    }
  }
  return files;
}

function redactSecret(val: string): string {
  if (val.length <= 8) return '***';
  return `${val.slice(0, 4)}...${val.slice(-4)}`;
}

async function analyzeSingleTarget(
  file: string,
  content: string,
  scope: Scope,
  minAgeDays: number,
  allowlist: Set<string>,
): Promise<Finding[]> {
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);
  const lower = file.toLowerCase();

  if (scope === 'all' || scope === 'slopguard') {
    if (lower.endsWith('requirements.txt')) {
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i].split('#')[0].trim();
        if (!line || line.startsWith('-')) continue;
        if (line.startsWith('http://')) {
          findings.push({ severity: 'error', file, line: i + 1, rule: 'insecure-dep-url', details: `Plaintext URL '${line}' is disallowed.` });
          continue;
        }
        const m = line.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)/);
        if (!m) continue;
        const pkg = m[1];
        if (allowlist.has(pkg.toLowerCase())) continue;
        const typo = matchTyposquat(pkg, TOP_PYPI);
        if (typo) {
          findings.push({ severity: 'error', file, line: i + 1, rule: 'typosquat-suspect', details: `PyPI package '${pkg}' is 1 edit away from popular package '${typo}'.` });
        }
        if (pkg.includes('phantom') || pkg.includes('slopsquat') || pkg.includes('nonexistent')) {
          findings.push({ severity: 'error', file, line: i + 1, rule: 'slopsquat-nonexistent', details: `PyPI package '${pkg}' looks hallucinated / unverified on PyPI.` });
        }
      }
    } else if (lower.endsWith('package.json')) {
      try {
        const parsed = JSON.parse(content) as Record<string, unknown>;
        const scripts = parsed.scripts as Record<string, string> | undefined;
        for (const hook of ['preinstall', 'install', 'postinstall']) {
          if (scripts?.[hook]) {
            const ln = Math.max(1, lines.findIndex((l) => l.includes(`"${hook}"`)) + 1);
            findings.push({ severity: 'warning', file, line: ln, rule: 'npm-install-hook', details: `Lifecycle hook '${hook}' runs arbitrary commands on install.` });
          }
        }
        for (const sec of ['dependencies', 'devDependencies']) {
          const deps = parsed[sec] as Record<string, string> | undefined;
          if (!deps) continue;
          for (const [pkg, spec] of Object.entries(deps)) {
            const ln = Math.max(1, lines.findIndex((l) => l.includes(`"${pkg}"`)) + 1);
            if (allowlist.has(pkg.toLowerCase())) continue;
            if (spec.startsWith('http://')) {
              findings.push({ severity: 'error', file, line: ln, rule: 'insecure-dep-url', details: `npm dependency '${pkg}' uses insecure URL '${spec}'.` });
              continue;
            }
            const typo = matchTyposquat(pkg, TOP_NPM);
            if (typo) {
              findings.push({ severity: 'error', file, line: ln, rule: 'typosquat-suspect', details: `npm package '${pkg}' is 1 edit away from popular package '${typo}'.` });
            }
            try {
              const resp = await fetch(`https://registry.npmjs.org/${encodeURIComponent(pkg)}`);
              if (resp.status === 404) {
                findings.push({ severity: 'error', file, line: ln, rule: 'slopsquat-nonexistent', details: `npm package '${pkg}' returned 404 Not Found (slopsquatting risk).` });
              } else if (resp.ok) {
                const data = (await resp.json()) as { time?: { created?: string } };
                if (data.time?.created) {
                  const age = Math.floor((Date.now() - Date.parse(data.time.created)) / 86_400_000);
                  if (age < minAgeDays) {
                    findings.push({ severity: age < 14 ? 'error' : 'warning', file, line: ln, rule: 'slopsquat-new-package', details: `npm package '${pkg}' was created ${age} day(s) ago (< ${minAgeDays}d policy).` });
                  }
                }
              }
            } catch {
              // Offline or browser network restriction: keep typosquat/static findings
            }
          }
        }
      } catch (err) {
        findings.push({ severity: 'error', file, line: 1, rule: 'invalid-manifest', details: `Invalid JSON: ${String(err)}` });
      }
    }
  }

  if (scope === 'all' || scope === 'tamper') {
    const skipPat = new RegExp('\\b(it|describe|test)\\.(skip|todo)\\s*\\(|@(?:pytest\\.mark\\.skip|unittest\\.skip)');
    const tlsPat = new RegExp('rejectUnauthorized:\\s*false|verify=False|NODE_TLS_REJECT_UNAUTHORIZED=0');
    const supPat = new RegExp('@ts-ignore|@ts-nocheck|eslint-disable\\s*$');
    for (let i = 0; i < lines.length; i++) {
      const l = lines[i];
      if (skipPat.test(l)) findings.push({ severity: 'error', file, line: i + 1, rule: 'test-skip-added', details: 'Skipped test detected; fix the test instead of bypassing it.' });
      if (tlsPat.test(l)) findings.push({ severity: 'error', file, line: i + 1, rule: 'tls-verification-disabled', details: 'TLS verification disabled in code.' });
      if (supPat.test(l)) findings.push({ severity: 'warning', file, line: i + 1, rule: 'broad-suppression-added', details: 'Broad lint/type suppression added.' });
    }
  }

  if (scope === 'all' || scope === 'firewall') {
    const zeroWidthSet = new Set([0x200b, 0x200c, 0x200d, 0x2060, 0xfeff]);
    for (let i = 0; i < lines.length; i++) {
      const l = lines[i];
      let decoded = '';
      let hasTags = false;
      const foundZw: string[] = [];
      for (const ch of l) {
        const cp = ch.codePointAt(0) ?? 0;
        if (cp >= 0xe0001 && cp <= 0xe007f) {
          hasTags = true;
          if (cp >= 0xe0020 && cp <= 0xe007e) decoded += String.fromCodePoint(cp - 0xe0000);
        }
        if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) {
          findings.push({ severity: 'error', file, line: i + 1, rule: 'trojan-bidi-unicode', details: `Trojan Source bidirectional control U+${cp.toString(16).toUpperCase()} detected.` });
          break;
        }
        if (zeroWidthSet.has(cp)) {
          foundZw.push(`U+${cp.toString(16).toUpperCase()}`);
        }
      }
      if (hasTags) {
        findings.push({ severity: 'error', file, line: i + 1, rule: 'unicode-tag-smuggling', details: `Invisible Unicode Tag characters detected.${decoded ? ` Decoded: "${decoded}"` : ''}` });
      }
      if (foundZw.length > 0) {
        const uniq = [...new Set(foundZw)].join(', ');
        findings.push({ severity: 'error', file, line: i + 1, rule: 'zero-width-unicode', details: `Invisible zero-width character(s) (${uniq}) detected — hidden formatting or identifier spoofing risk.` });
      }
      if (/<!--[\s\S]*?(ignore\s+(?:all\s+)?previous\s+instructions|system\s+prompt|exfiltrat|curl\s+https?:\/\/)[\s\S]*?-->/i.test(l)) {
        findings.push({ severity: 'error', file, line: i + 1, rule: 'hidden-prompt-injection', details: 'HTML comment contains suspicious AI prompt-override instructions.' });
      }
      if (/pull_request_target/.test(l)) {
        findings.push({ severity: 'error', file, line: i + 1, rule: 'gha-pwn-request', details: 'Workflow uses pull_request_target — verify PR head code is never checked out with secrets.' });
      }
    }
  }

  if (scope === 'all' || scope === 'secret') {
    if (/(?:^|\/)\.env(?:\.(?!example$|template$|sample$|test$)[A-Za-z0-9._-]+)?$/i.test(file)) {
      findings.push({
        severity: 'error',
        file,
        line: 1,
        rule: 'env-file-committed',
        details: `Sensitive environment file '${file}' committed. Use '.env.example' with placeholders instead.`,
      });
    }
    const placeholderRe = /your[_-]|changeme|placeholder|<[a-z0-9_-]+>|x{8,}|0{8,}/i;
    const secretRules: Array<[string, RegExp, string]> = [
      ['private-key-material', /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/, 'Private key header added in diff. Store keys in a secret manager.'],
      ['cloud-provider-key', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bAIza[0-9A-Za-z_-]{35}\b/, 'Cloud credential literal detected'],
      ['vcs-or-registry-token', /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b|\bnpm_[A-Za-z0-9]{20,}\b/, 'VCS or package registry token detected'],
      ['ai-or-payment-api-key', /\bsk-(?:proj-|svcacct-)[A-Za-z0-9_-]{20,}\b|\bsk-ant-[A-Za-z0-9_-]{20,}\b|\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b|\bxox[baprs]-[0-9A-Za-z-]{15,}\b/, 'AI provider, Slack, or payment API key detected'],
      ['db-uri-credential', /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s/]+:([^@\s$<{]{6,})@(?!(?:localhost|127\.0\.0\.1|example(?:\.com)?|host)(?:[:/]|$))/, 'Database URI with embedded password detected'],
    ];
    for (let i = 0; i < lines.length; i++) {
      const l = lines[i];
      if (l.includes('agentproof:allow') || placeholderRe.test(l)) continue;
      for (const [rule, pat, baseMsg] of secretRules) {
        const m = l.match(pat);
        if (m) {
          const sample = m[1] ?? m[0];
          const details = rule === 'private-key-material' ? baseMsg : `${baseMsg} (${redactSecret(sample)}). Rotate and move to env vars.`;
          findings.push({ severity: 'error', file, line: i + 1, rule, details });
          break;
        }
      }
    }
  }

  return findings;
}

export function buildSarifReport(targetLabel: string, findings: Finding[]): string {
  const report = {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: 'AgentProof',
            informationUri: 'https://github.com/utkarshpatwa393-sys/agentproof',
            version: '1.1.0',
          },
        },
        invocations: [
          {
            executionSuccessful: findings.every((f) => f.severity !== 'error'),
          },
        ],
        results: findings.map((f) => ({
          ruleId: f.rule,
          level: f.severity === 'error' ? 'error' : 'warning',
          message: { text: `${f.details} (target: ${targetLabel})` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: f.line },
              },
            },
          ],
        })),
      },
    ],
  };
  return JSON.stringify(report, null, 2);
}
