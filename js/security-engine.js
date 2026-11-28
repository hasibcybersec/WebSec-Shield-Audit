/**
 * Core Web Security Auditing Engine
 * CSP Policy Analyzer, HTTP Header/CORS/Cookie Auditor,
 * DOM XSS Sink Scanner, SRI Hash & RFC 9116 security.txt Generator.
 */

const CORE_HEADERS = [
  { key: 'content-security-policy', label: 'Content-Security-Policy', desc: 'Restricts script, frame, and resource origins to mitigate XSS.' },
  { key: 'strict-transport-security', label: 'Strict-Transport-Security', desc: 'Enforces HTTPS connections and blocks SSL-stripping attacks.' },
  { key: 'x-frame-options', label: 'X-Frame-Options', desc: 'Mitigates clickjacking via unauthorized iframe embedding.' },
  { key: 'x-content-type-options', label: 'X-Content-Type-Options', desc: 'Prevents MIME-type confusion when set to nosniff.' },
  { key: 'referrer-policy', label: 'Referrer-Policy', desc: 'Limits sensitive URL path leakage in Referer headers.' },
  { key: 'permissions-policy', label: 'Permissions-Policy', desc: 'Disables unnecessary browser features (camera, mic, geolocation).' },
];

const XSS_PATTERNS = [
  { regex: /\.innerHTML\s*=/, severity: 'bad', name: 'DOM Sink: innerHTML', fix: 'Use textContent/innerText or sanitize HTML with DOMPurify before assignment.' },
  { regex: /\.outerHTML\s*=/, severity: 'bad', name: 'DOM Sink: outerHTML', fix: 'Avoid direct HTML string replacement; build DOM nodes via createElement().' },
  { regex: /document\.write(ln)?\s*\(/, severity: 'bad', name: 'DOM Sink: document.write()', fix: 'Replace with safe DOM insertion (appendChild / textContent).' },
  { regex: /\.insertAdjacentHTML\s*\(/, severity: 'bad', name: 'DOM Sink: insertAdjacentHTML()', fix: 'Sanitize input with DOMPurify or use insertAdjacentText().' },
  { regex: /\beval\s*\(/, severity: 'bad', name: 'Code Execution Sink: eval()', fix: 'Eliminate eval(); use JSON.parse() or explicit dispatch maps.' },
  { regex: /new\s+Function\s*\(/, severity: 'bad', name: 'Code Execution Sink: new Function()', fix: 'Avoid dynamic function compilation from strings.' },
  { regex: /(setTimeout|setInterval)\s*\(\s*['"`]/, severity: 'warn', name: 'String Timer Execution', fix: 'Pass a function reference instead of a code string to setTimeout/setInterval.' },
  { regex: /(window\.location|location\.href|location\.assign|location\.replace)\s*=/, severity: 'warn', name: 'Open Redirect / JS URI Sink', fix: 'Validate URL protocol is http(s): against an allowlist to block javascript: URIs.' },
  { regex: /(window\.location\.(search|hash)|document\.URL|document\.referrer|window\.name)/, severity: 'warn', name: 'Untrusted DOM Source', fix: 'Treat URL/referrer/window.name values as untrusted and validate/encode before use.' },
];

/**
 * Parses and grades a Content-Security-Policy string.
 */
export function analyzeCsp(policyText) {
  const directives = new Map();
  for (const part of policyText.split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const tokens = trimmed.split(/\s+/);
    const name = tokens[0].toLowerCase();
    directives.set(name, tokens.slice(1));
  }

  let score = 100;
  let highRisks = 0;
  const findings = [];

  if (directives.size === 0) {
    return {
      grade: 'F',
      score: 0,
      directiveCount: 0,
      highRisks: 1,
      findings: [{ level: 'bad', tag: 'CRITICAL', text: 'Empty CSP policy — browser allows inline scripts and arbitrary external origins.' }],
      hardened: buildHardenedCsp(),
    };
  }

  const checkRisk = (level, tag, penalty, text) => {
    score -= penalty;
    if (level === 'bad') highRisks += 1;
    findings.push({ level, tag, text });
  };

  if (!directives.has('default-src')) {
    checkRisk('warn', 'HIGH', 15, 'Missing "default-src" fallback directive — unspecified resource types fall back to unrestricted.');
  }

  const scriptSrc = directives.get('script-src') || directives.get('default-src') || [];
  if (scriptSrc.includes("'unsafe-inline'")) {
    checkRisk('bad', 'CRITICAL', 28, "script-src allows 'unsafe-inline' — enables direct <script> XSS execution unless nonces/hashes override it.");
  }
  if (scriptSrc.includes("'unsafe-eval'")) {
    checkRisk('bad', 'HIGH', 18, "script-src allows 'unsafe-eval' — permits eval(), Function(), and string timers.");
  }
  if (scriptSrc.includes('*') || scriptSrc.some((v) => v.startsWith('http:') || v === 'data:')) {
    checkRisk('bad', 'CRITICAL', 25, 'script-src permits wildcard (*), plain HTTP, or data: URIs — attackers can load arbitrary scripts.');
  }

  for (const [dir, vals] of directives.entries()) {
    if (dir !== 'script-src' && vals.includes('*')) {
      checkRisk('warn', 'MEDIUM', 8, `Directive "${dir}" uses wildcard (*), allowing resources from any domain.`);
    }
  }

  const objectSrc = directives.get('object-src');
  if (!objectSrc || !objectSrc.includes("'none'")) {
    checkRisk('warn', 'MEDIUM', 10, 'Missing "object-src \'none\'" — legacy Flash/plugin payloads may bypass script restrictions.');
  }

  if (!directives.has('frame-ancestors')) {
    checkRisk('warn', 'MEDIUM', 10, 'Missing "frame-ancestors" directive — clickjacking protection relies solely on X-Frame-Options.');
  }

  if (!directives.has('base-uri')) {
    checkRisk('warn', 'LOW', 6, 'Missing "base-uri \'self\'" (or \'none\') — attackers with HTML injection may hijack relative script URLs.');
  }

  if (findings.length === 0) {
    findings.push({ level: 'ok', tag: 'PASS', text: 'Strict baseline CSP detected: no unsafe-inline/eval, wildcards, or missing anti-framing directives.' });
  }

  score = Math.max(0, Math.min(100, score));
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';

  return {
    grade,
    score,
    directiveCount: directives.size,
    highRisks,
    findings,
    hardened: buildHardenedCsp(),
  };
}

function buildHardenedCsp() {
  return [
    "default-src 'self';",
    "script-src 'self';",
    "style-src 'self';",
    "img-src 'self' https: data:;",
    "font-src 'self' https://fonts.gstatic.com;",
    "connect-src 'self';",
    "object-src 'none';",
    "base-uri 'self';",
    "frame-ancestors 'none';",
    "upgrade-insecure-requests;"
  ].join(' ');
}

/**
 * Audits raw HTTP response headers for AppSec headers, CORS flaws, cookies, and leaks.
 */
export function analyzeHttpHeaders(rawText) {
  const headerMap = new Map();
  const cookies = [];

  for (const line of rawText.split(/\r?\n/)) {
    const idx = line.indexOf(':');
    if (idx <= 0) continue;
    const name = line.slice(0, idx).trim().toLowerCase();
    const value = line.slice(idx + 1).trim();
    if (name === 'set-cookie') cookies.push(value);
    else headerMap.set(name, value);
  }

  const findings = [];
  let corePresent = 0;

  for (const h of CORE_HEADERS) {
    const val = headerMap.get(h.key);
    if (val) {
      corePresent += 1;
      if (h.key === 'x-content-type-options' && val.toLowerCase() !== 'nosniff') {
        findings.push({ level: 'warn', tag: 'HEADER', text: `X-Content-Type-Options should be "nosniff" (found "${val}").` });
      } else {
        findings.push({ level: 'ok', tag: 'PASS', text: `${h.label}: ${val}` });
      }
    } else {
      findings.push({ level: 'bad', tag: 'MISSING', text: `Missing ${h.label} — ${h.desc}` });
    }
  }

  // CORS Checks
  const acao = headerMap.get('access-control-allow-origin');
  const acac = (headerMap.get('access-control-allow-credentials') || '').toLowerCase();
  if (acao === '*' && acac === 'true') {
    findings.push({ level: 'bad', tag: 'CORS CRITICAL', text: 'Access-Control-Allow-Origin: * paired with Allow-Credentials: true — dangerous CORS misconfiguration.' });
  } else if (acao === '*') {
    findings.push({ level: 'warn', tag: 'CORS', text: 'Access-Control-Allow-Origin: * allows any origin to read unauthenticated responses.' });
  }

  // Cookie Security Checks
  cookies.forEach((cookie, idx) => {
    const lower = cookie.toLowerCase();
    const missing = [];
    if (!lower.includes('httponly')) missing.push('HttpOnly');
    if (!lower.includes('secure')) missing.push('Secure');
    if (!lower.includes('samesite=')) missing.push('SameSite');
    if (missing.length > 0) {
      const cname = cookie.split('=')[0] || `#${idx + 1}`;
      findings.push({ level: 'bad', tag: 'COOKIE', text: `Set-Cookie "${cname}" is missing flags: ${missing.join(', ')}.` });
    } else {
      findings.push({ level: 'ok', tag: 'COOKIE', text: `Set-Cookie "${cookie.split('=')[0]}" enforces HttpOnly, Secure, and SameSite.` });
    }
  });

  // Fingerprinting headers
  for (const fp of ['server', 'x-powered-by', 'x-aspnet-version']) {
    if (headerMap.has(fp)) {
      findings.push({ level: 'warn', tag: 'LEAK', text: `Fingerprinting header exposed (${fp}: ${headerMap.get(fp)}) — strip version banners in production.` });
    }
  }

  const snippet = [
    '# Nginx Security Headers Hardening',
    'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;',
    'add_header Content-Security-Policy "default-src \'self\'; object-src \'none\'; frame-ancestors \'none\';" always;',
    'add_header X-Frame-Options "DENY" always;',
    'add_header X-Content-Type-Options "nosniff" always;',
    'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
    'add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;',
    'server_tokens off;',
  ].join('\n');

  return { corePresent, totalCore: CORE_HEADERS.length, findings, snippet };
}

/**
 * Scans JS/HTML source code line-by-line for DOM XSS sinks and untrusted sources.
 */
export function scanDomXss(sourceCode) {
  const lines = sourceCode.split(/\r?\n/);
  const matches = [];

  lines.forEach((line, index) => {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('//')) return;
    for (const pat of XSS_PATTERNS) {
      if (pat.regex.test(line)) {
        matches.push({
          line: index + 1,
          level: pat.severity,
          name: pat.name,
          code: trimmed.slice(0, 120),
          fix: pat.fix,
        });
      }
    }
  });

  return matches;
}

/**
 * Computes Web Crypto SRI hash (SHA-384 & SHA-256) for external asset integrity.
 */
export async function computeSriIntegrity(content, algorithm = 'SHA-384') {
  const data = new TextEncoder().encode(content);
  const digest = await globalThis.crypto.subtle.digest(algorithm, data);
  const bytes = new Uint8Array(digest);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  const prefix = algorithm.toLowerCase().replace('-', '');
  return `${prefix}-${btoa(bin)}`;
}

/**
 * Generates an RFC 9116 compliant security.txt file.
 */
export function generateSecurityTxt({ email, canonical, policy }) {
  const exp = new Date(Date.now() + 365 * 86400 * 1000).toISOString().split('.')[0] + 'Z';
  return [
    `Contact: mailto:${email.trim() || 'security@example.com'}`,
    `Expires: ${exp}`,
    'Preferred-Languages: en',
    canonical.trim() ? `Canonical: ${canonical.trim()}` : null,
    policy.trim() ? `Policy: ${policy.trim()}` : null,
  ].filter(Boolean).join('\n');
}

/**
 * Normalizes a user-entered website link or domain into { url, hostname }.
 */
export function normalizeTargetUrl(raw) {
  const cleaned = String(raw || '').trim();
  if (!cleaned) throw new Error('Please enter a website URL or domain (e.g. https://github.com).');
  const withScheme = /^https?:\/\//i.test(cleaned) ? cleaned : `https://${cleaned}`;
  let parsed;
  try {
    parsed = new URL(withScheme);
  } catch {
    throw new Error('Invalid website URL format.');
  }
  if (!['http:', 'https:'].includes(parsed.protocol) || !parsed.hostname.includes('.')) {
    throw new Error('Please enter a valid http/https domain (e.g. https://example.com).');
  }
  return { url: parsed.toString(), hostname: parsed.hostname.toLowerCase() };
}

/**
 * Extracts the Content-Security-Policy header value from raw HTTP response headers.
 */
export function extractCspFromHeaders(rawText) {
  for (const line of String(rawText || '').split(/\r?\n/)) {
    const idx = line.indexOf(':');
    if (idx <= 0) continue;
    if (line.slice(0, idx).trim().toLowerCase() === 'content-security-policy') {
      return line.slice(idx + 1).trim();
    }
  }
  return '';
}

