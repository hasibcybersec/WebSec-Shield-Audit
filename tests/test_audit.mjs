import assert from 'node:assert/strict';
import {
  analyzeCsp,
  analyzeHttpHeaders,
  computeSriIntegrity,
  extractCspFromHeaders,
  generateSecurityTxt,
  normalizeTargetUrl,
  scanDomXss,
} from '../js/security-engine.js';

// 1. Weak CSP must be flagged with critical bypass findings and low grade
const weakCsp = analyzeCsp("default-src 'self' *; script-src 'self' 'unsafe-inline' 'unsafe-eval';");
assert.ok(['D', 'F'].includes(weakCsp.grade));
assert.ok(weakCsp.highRisks >= 2);

// 2. Strict CSP must achieve Grade A
const strictCsp = analyzeCsp("default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';");
assert.equal(strictCsp.grade, 'A');
assert.equal(strictCsp.score, 100);

// 3. HTTP Headers auditor must detect CORS * + Credentials and missing cookie flags
const hdr = analyzeHttpHeaders([
  'HTTP/1.1 200 OK',
  'Server: Apache/2.4.49',
  'Access-Control-Allow-Origin: *',
  'Access-Control-Allow-Credentials: true',
  'Set-Cookie: sid=abc; Path=/',
].join('\n'));
assert.ok(hdr.findings.some((f) => f.tag === 'CORS CRITICAL'));
assert.ok(hdr.findings.some((f) => f.tag === 'COOKIE' && f.text.includes('HttpOnly')));
assert.ok(hdr.findings.some((f) => f.tag === 'LEAK'));

// 4. DOM XSS scanner detects innerHTML & eval with line numbers
const xss = scanDomXss("const x = window.location.search;\ndiv.innerHTML = x;\neval(x);");
assert.ok(xss.some((m) => m.line === 2 && m.name.includes('innerHTML')));
assert.ok(xss.some((m) => m.line === 3 && m.name.includes('eval()')));

// 5. SRI integrity hash uses Web Crypto SHA-384 prefix
const sri = await computeSriIntegrity('alert(1);', 'SHA-384');
assert.ok(sri.startsWith('sha384-'));

// 6. RFC 9116 security.txt output contains Contact and Expires
const st = generateSecurityTxt({
  email: 'hasib.cyber.etarnity@gmail.com',
  canonical: 'https://example.com/.well-known/security.txt',
  policy: 'https://example.com/security',
});
assert.ok(st.includes('Contact: mailto:hasib.cyber.etarnity@gmail.com'));
assert.ok(st.includes('Expires: '));

// 7. URL normalizer & CSP extractor from raw HTTP headers
assert.deepEqual(normalizeTargetUrl('github.com'), { url: 'https://github.com/', hostname: 'github.com' });
assert.throws(() => normalizeTargetUrl('ftp://invalid'));
assert.equal(
  extractCspFromHeaders("HTTP/2 200\nServer: nginx\nContent-Security-Policy: default-src 'self'; object-src 'none';"),
  "default-src 'self'; object-src 'none';"
);

console.log('All WebSec Shield Audit tests passed!');
