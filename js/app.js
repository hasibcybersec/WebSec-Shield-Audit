import {
  analyzeCsp,
  analyzeHttpHeaders,
  computeSriIntegrity,
  generateSecurityTxt,
  scanDomXss,
} from './security-engine.js';

// Tab Switching
document.querySelectorAll('.tab').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach((b) => {
      b.classList.remove('active');
      b.setAttribute('aria-selected', 'false');
    });
    document.querySelectorAll('.panel').forEach((p) => p.classList.remove('active'));
    btn.classList.add('active');
    btn.setAttribute('aria-selected', 'true');
    document.getElementById(`tab-${btn.dataset.tab}`).classList.add('active');
  });
});

function renderFindings(container, list) {
  container.innerHTML = '';
  for (const item of list) {
    const div = document.createElement('div');
    div.className = `finding ${item.level}`;
    const tag = document.createElement('span');
    tag.className = 'finding-tag';
    tag.textContent = `[${item.tag}]`;
    const msg = document.createTextNode(item.text);
    div.append(tag, msg);
    container.appendChild(div);
  }
}

// 1. CSP Analyzer
const cspInput = document.getElementById('csp-input');
const cspGradeBox = document.getElementById('csp-grade-box');
const cspGrade = document.getElementById('csp-grade');
const cspScore = document.getElementById('csp-score');
const cspDirCount = document.getElementById('csp-dir-count');
const cspRiskCount = document.getElementById('csp-risk-count');
const cspFindings = document.getElementById('csp-findings');
const cspHardened = document.getElementById('csp-hardened');

function runCsp() {
  const res = analyzeCsp(cspInput.value);
  cspGrade.textContent = res.grade;
  cspGradeBox.className = `grade-box grade-${res.grade}`;
  cspScore.textContent = `${res.score} / 100`;
  cspDirCount.textContent = String(res.directiveCount);
  cspRiskCount.textContent = String(res.highRisks);
  cspHardened.textContent = res.hardened;
  renderFindings(cspFindings, res.findings);
}
cspInput.addEventListener('input', runCsp);

document.querySelectorAll('[data-csp-preset]').forEach((btn) => {
  btn.addEventListener('click', () => {
    cspInput.value = btn.dataset.cspPreset === 'strict'
      ? "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests;"
      : "default-src 'self' *; script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdn.example.com; style-src 'self' 'unsafe-inline'; img-src * data:;";
    runCsp();
  });
});

// 2. HTTP Headers, CORS & Cookies
const hdrInput = document.getElementById('hdr-input');
const hdrScore = document.getElementById('hdr-score');
const hdrFindings = document.getElementById('hdr-findings');
const hdrSnippet = document.getElementById('hdr-snippet');

function runHeaders() {
  const res = analyzeHttpHeaders(hdrInput.value);
  hdrScore.textContent = `${res.corePresent}/${res.totalCore}`;
  hdrSnippet.textContent = res.snippet;
  renderFindings(hdrFindings, res.findings);
}
hdrInput.addEventListener('input', runHeaders);

document.querySelectorAll('[data-hdr-preset]').forEach((btn) => {
  btn.addEventListener('click', () => {
    hdrInput.value = btn.dataset.hdrPreset === 'hardened'
      ? `HTTP/2 200\nStrict-Transport-Security: max-age=31536000; includeSubDomains; preload\nContent-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none';\nX-Frame-Options: DENY\nX-Content-Type-Options: nosniff\nReferrer-Policy: strict-origin-when-cross-origin\nPermissions-Policy: camera=(), microphone=(), geolocation=()\nSet-Cookie: __Host-sid=9f8a7b; Path=/; Secure; HttpOnly; SameSite=Strict`
      : `HTTP/1.1 200 OK\nServer: Apache/2.4.49 (Ubuntu)\nX-Powered-By: PHP/8.1.2\nAccess-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true\nSet-Cookie: session_id=eyJ1c2VyIjoiaGFzaWIifQ; Path=/\nX-Content-Type-Options: nosniff`;
    runHeaders();
  });
});

// 3. DOM XSS Sink Scanner
const xssInput = document.getElementById('xss-input');
const xssCount = document.getElementById('xss-count');
const xssFindings = document.getElementById('xss-findings');

function runXssScan() {
  const matches = scanDomXss(xssInput.value);
  xssCount.textContent = String(matches.length);
  if (matches.length === 0) {
    renderFindings(xssFindings, [{ level: 'ok', tag: 'CLEAN', text: 'No dangerous DOM XSS sinks or untrusted sources detected.' }]);
    return;
  }
  renderFindings(
    xssFindings,
    matches.map((m) => ({
      level: m.level,
      tag: `LINE ${m.line}`,
      text: `${m.name}: "${m.code}" — Fix: ${m.fix}`,
    }))
  );
}
xssInput.addEventListener('input', runXssScan);

document.querySelectorAll('[data-xss-preset]').forEach((btn) => {
  btn.addEventListener('click', () => {
    xssInput.value = btn.dataset.xssPreset === 'safe'
      ? `const params = new URLSearchParams(window.location.search);\nconst user = params.get('user') || 'Guest';\ndocument.getElementById('welcome').textContent = 'Hello ' + user;`
      : `const params = new URLSearchParams(window.location.search);\nconst username = params.get('user');\ndocument.getElementById('welcome').innerHTML = 'Hello ' + username;\n\nconst redirectUrl = window.location.hash.slice(1);\nif (redirectUrl) {\n  window.location.href = redirectUrl;\n}\n\nconst rawExpr = params.get('calc');\neval('result = ' + rawExpr);`;
    runXssScan();
  });
});

// 4. SRI & security.txt
const sriUrl = document.getElementById('sri-url');
const sriBody = document.getElementById('sri-body');
const sriOutput = document.getElementById('sri-output');

async function runSri() {
  const sha384 = await computeSriIntegrity(sriBody.value, 'SHA-384');
  const sha256 = await computeSriIntegrity(sriBody.value, 'SHA-256');
  sriOutput.textContent = `<script src="${sriUrl.value.trim()}"\n  integrity="${sha384}"\n  crossorigin="anonymous"><\/script>\n\n# SHA-256 Alternative:\n${sha256}`;
}
sriUrl.addEventListener('input', runSri);
sriBody.addEventListener('input', runSri);

const stEmail = document.getElementById('st-email');
const stCanonical = document.getElementById('st-canonical');
const stPolicy = document.getElementById('st-policy');
const stOutput = document.getElementById('st-output');

function runSecTxt() {
  stOutput.textContent = generateSecurityTxt({
    email: stEmail.value,
    canonical: stCanonical.value,
    policy: stPolicy.value,
  });
}
[stEmail, stCanonical, stPolicy].forEach((el) => el.addEventListener('input', runSecTxt));

// Query parameter tab activation (useful for screenshots / deep links)
const initTab = new URLSearchParams(window.location.search).get('tab');
if (initTab) {
  const btn = document.querySelector(`.tab[data-tab="${initTab}"]`);
  if (btn) btn.click();
}

// Initial audits
runCsp();
runHeaders();
runXssScan();
runSri();
runSecTxt();
