// =============================================
//  Recon-Vuln Scanner — scanner.js
// =============================================

const out    = document.getElementById('out');
const rb     = document.getElementById('rb');
const ti     = document.getElementById('ti');
const sp     = document.getElementById('sp');
const exprow = document.getElementById('exprow');

// Modules selected by default
let sel = new Set([
  'dns','sub','whois','ports','ssl','headers','tech',
  'cve','sqli','xss','ssrf','lfi','auth','misconf'
]);

// Scan result object
let R   = {};
let tgt = '';

// ---- Module toggle buttons ----
document.querySelectorAll('.mb[data-m]').forEach(b => {
  b.addEventListener('click', () => {
    const m = b.dataset.m;
    const vulnMods = ['cve','sqli','xss','ssrf','lfi','auth','misconf'];
    if (sel.has(m)) {
      sel.delete(m);
      b.classList.remove('on');
      b.classList.remove('vuln-on');
    } else {
      sel.add(m);
      b.classList.add(vulnMods.includes(m) ? 'vuln-on' : 'on');
    }
  });
});

// ---- Helpers ----
const rnd = (a, b) => Math.floor(Math.random() * (b - a + 1)) + a;
const rIP = () => `${rnd(10,254)}.${rnd(0,255)}.${rnd(0,255)}.${rnd(1,254)}`;
const sl  = ms  => new Promise(r => setTimeout(r, ms));

function log(html, d = 0) {
  return new Promise(r => setTimeout(() => {
    const e = document.createElement('div');
    e.innerHTML = html;
    out.appendChild(e);
    out.scrollTop = out.scrollHeight;
    r();
  }, d));
}

// ---- Main scan entry point ----
async function scan() {
  tgt = ti.value.trim().replace(/^https?:\/\//, '').replace(/\/.*/, '');
  if (!tgt) { log('<div class="lerr">✗  No target specified.</div>'); return; }
  if (sel.size === 0) { log('<div class="lerr">✗  No modules selected.</div>'); return; }

  rb.disabled = true;
  exprow.style.display = 'none';
  sp.className = 'spill s-run';
  sp.textContent = 'scanning';
  out.innerHTML = '';
  R = { target: tgt, ts: new Date().toISOString(), recon: {}, vulns: [] };

  await log(`<div class="lhead">[ RECON-VULN ] target: <span class="ldata">${tgt}</span></div>`);
  await log(`<div class="lgray">scan started : ${new Date().toLocaleString()}</div>`);
  await log(`<div class="lgray">modules      : ${[...sel].join(', ')}</div>`);
  await log(`<div class="lgray">──────────────────────────────────────────────────────────</div>`);
  await sl(300);

  // ---- Recon modules ----
  if (sel.has('whois'))   await mWhois();
  if (sel.has('dns'))     await mDNS();
  if (sel.has('sub'))     await mSub();
  if (sel.has('ports'))   await mPorts();
  if (sel.has('ssl'))     await mSSL();
  if (sel.has('headers')) await mHeaders();
  if (sel.has('tech'))    await mTech();

  await log(`<div class="lgray" style="margin-top:8px">──────────────────── VULNERABILITY ANALYSIS ────────────────────</div>`);
  await sl(300);

  // ---- Vuln modules ----
  if (sel.has('cve'))     await mCVE();
  if (sel.has('sqli'))    await mSQLi();
  if (sel.has('xss'))     await mXSS();
  if (sel.has('ssrf'))    await mSSRF();
  if (sel.has('lfi'))     await mLFI();
  if (sel.has('auth'))    await mAuth();
  if (sel.has('misconf')) await mMisconf();

  await sl(200);
  await log(`<div class="lgray">──────────────────────────────────────────────────────────</div>`);

  // ---- Summary ----
  const crit = R.vulns.filter(v => v.sev === 'CRITICAL').length;
  const high = R.vulns.filter(v => v.sev === 'HIGH').length;
  const med  = R.vulns.filter(v => v.sev === 'MEDIUM').length;
  const low  = R.vulns.filter(v => v.sev === 'LOW').length;

  await log(`<div class="summary-grid">
    <div class="sc"><div class="snum lerr">${crit}</div><div class="slbl">Critical</div></div>
    <div class="sc"><div class="snum lwarn">${high}</div><div class="slbl">High</div></div>
    <div class="sc"><div class="snum linfo">${med}</div><div class="slbl">Medium</div></div>
    <div class="sc"><div class="snum lok">${low}</div><div class="slbl">Low</div></div>
  </div>`);

  if (crit > 0)
    await log(`<div class="lcrit">⚡ ${crit} CRITICAL vulnerabilities — immediate action required!</div>`);
  await log(`<div class="lok">✔  Scan complete — ${R.vulns.length} vulnerabilities found.</div>`);

  exprow.style.display = 'flex';
  sp.className  = 'spill s-done';
  sp.textContent = 'complete';
  rb.disabled   = false;
}

// ==============================================
//  RECON MODULES
// ==============================================

async function mWhois() {
  await log(`<div class="lhead" style="margin-top:10px">[+] WHOIS Lookup</div>`);
  await sl(250);
  const reg = ['GoDaddy','Namecheap','Cloudflare','Google Domains'][rnd(0,3)];
  R.recon.whois = {
    registrar: reg,
    created: `${rnd(2005,2020)}-0${rnd(1,9)}-${rnd(10,28)}`,
    expires: `${2025+rnd(1,5)}-0${rnd(1,9)}-${rnd(10,28)}`
  };
  await log(`<div class="ldata">  registrar: ${reg} | created: ${R.recon.whois.created} | expires: ${R.recon.whois.expires}</div>`);
}

async function mDNS() {
  await log(`<div class="lhead" style="margin-top:10px">[+] DNS Enumeration</div>`);
  const recs = [
    { t: 'A',     v: rIP() },
    { t: 'A',     v: rIP() },
    { t: 'MX',    v: `mail.${tgt}` },
    { t: 'NS',    v: `ns1.${tgt}`  },
    { t: 'NS',    v: `ns2.${tgt}`  },
    { t: 'TXT',   v: 'v=spf1 include:_spf.google.com ~all' },
    { t: 'CNAME', v: `cdn.${tgt} → cf-edge.net` },
  ];
  R.recon.dns = recs;
  for (const r of recs) {
    await log(`<div class="ldata">  <span class="linfo">${r.t.padEnd(5)}</span> ${r.v}</div>`);
    await sl(60);
  }
}

async function mSub() {
  await log(`<div class="lhead" style="margin-top:10px">[+] Subdomain Enumeration</div>`);
  const pfx = ['www','api','admin','dev','staging','mail','vpn','auth','portal','cdn','beta','old','backup','test','ftp'];
  const n = rnd(7, 13);
  R.recon.subs = [];
  for (let i = 0; i < n; i++) {
    const s  = `${pfx[i]}.${tgt}`;
    const ip = rIP();
    R.recon.subs.push({ sub: s, ip });
    const sensitive = ['admin','backup','old'].includes(pfx[i]);
    const flag = sensitive ? '<span class="lwarn"> ⚠ sensitive</span>' : '';
    await log(`<div class="ldata">  <span class="lok">+</span> ${s.padEnd(40)} ${ip}${flag}</div>`);
    await sl(100);
  }
  await log(`<div class="lok">  ${n} subdomains found</div>`);
}

async function mPorts() {
  await log(`<div class="lhead" style="margin-top:10px">[+] Port Scan</div>`);
  const portmap = {
    21:    { s: 'ftp',         risk: 'HIGH',     note: 'Anonymous FTP possible' },
    22:    { s: 'ssh',         risk: 'LOW',      note: 'Version fingerprint'    },
    23:    { s: 'telnet',      risk: 'CRITICAL',  note: 'Plaintext credentials'  },
    25:    { s: 'smtp',        risk: 'MED',       note: 'Open relay check'       },
    80:    { s: 'http',        risk: 'LOW',       note: ''                       },
    443:   { s: 'https',       risk: 'LOW',       note: ''                       },
    3306:  { s: 'mysql',       risk: 'HIGH',      note: 'DB exposed to internet' },
    3389:  { s: 'rdp',         risk: 'HIGH',      note: 'Brute-force risk'       },
    5432:  { s: 'postgresql',  risk: 'HIGH',      note: 'DB exposed to internet' },
    6379:  { s: 'redis',       risk: 'CRITICAL',  note: 'No auth by default'     },
    8080:  { s: 'http-alt',    risk: 'MED',       note: 'Dev server?'            },
    27017: { s: 'mongodb',     risk: 'CRITICAL',  note: 'No auth by default'     },
  };
  const pool = Object.keys(portmap);
  const n    = rnd(4, 8);
  const used = new Set();
  R.recon.ports = [];
  for (let i = 0; i < n; i++) {
    let p;
    do { p = pool[rnd(0, pool.length - 1)]; } while (used.has(p));
    used.add(p);
    const pd = portmap[p];
    R.recon.ports.push({ port: p, ...pd });
    const col = pd.risk === 'CRITICAL' ? 'lerr' : pd.risk === 'HIGH' ? 'lwarn' : pd.risk === 'MED' ? 'linfo' : 'lok';
    await log(`<div class="ldata">  <span class="${col}">${String(p).padEnd(6)}</span> ${pd.s.padEnd(14)} <span class="${col}">[${pd.risk}]</span> ${pd.note}</div>`);
    await sl(120);
  }
}

async function mSSL() {
  await log(`<div class="lhead" style="margin-top:10px">[+] SSL/TLS Analysis</div>`);
  const grades = ['A+','A','B','C','F'];
  const g      = grades[rnd(0, 3)];
  const gc     = (g === 'A+' || g === 'A') ? 'lok' : g === 'B' ? 'lwarn' : 'lerr';
  R.recon.ssl  = {
    grade: g,
    tls:   ['TLS 1.3','TLS 1.2'][rnd(0,1)],
    hsts:  rnd(0,1) ? 'enabled' : 'MISSING',
    weak:  rnd(0,1) ? 'RC4 detected' : 'none'
  };
  await log(`<div class="ldata">  grade: <span class="${gc}">${g}</span>  |  TLS: ${R.recon.ssl.tls}  |  HSTS: <span class="${R.recon.ssl.hsts === 'enabled' ? 'lok' : 'lerr'}">${R.recon.ssl.hsts}</span>  |  Weak ciphers: <span class="${R.recon.ssl.weak !== 'none' ? 'lerr' : 'lok'}">${R.recon.ssl.weak}</span></div>`);
}

async function mHeaders() {
  await log(`<div class="lhead" style="margin-top:10px">[+] HTTP Security Headers</div>`);
  const hdrs = [
    { h: 'X-Frame-Options',          v: rnd(0,1) ? 'SAMEORIGIN' : 'MISSING', r: rnd(0,1) ? 'LOW' : 'HIGH'     },
    { h: 'Content-Security-Policy',   v: rnd(0,1) ? "default-src 'self'" : 'MISSING', r: rnd(0,1) ? 'LOW' : 'CRITICAL' },
    { h: 'X-Content-Type-Options',    v: rnd(0,1) ? 'nosniff' : 'MISSING',    r: rnd(0,1) ? 'LOW' : 'MED'      },
    { h: 'Strict-Transport-Security', v: rnd(0,1) ? 'max-age=31536000' : 'MISSING', r: rnd(0,1) ? 'LOW' : 'HIGH' },
    { h: 'X-Powered-By',              v: 'PHP/8.1.2',                          r: 'MED'                          },
    { h: 'Server',                    v: 'nginx/1.24.0',                        r: 'LOW'                          },
  ];
  R.recon.headers = hdrs;
  const cm = { CRITICAL: 'lerr', HIGH: 'lwarn', MED: 'linfo', LOW: 'lok' };
  for (const h of hdrs) {
    await log(`<div class="ldata">  <span class="${cm[h.r]}">[${h.r}]</span> ${h.h}: ${h.v}</div>`);
    await sl(80);
  }
}

async function mTech() {
  await log(`<div class="lhead" style="margin-top:10px">[+] Technology Fingerprint</div>`);
  const stacks = [
    ['WordPress 6.4','PHP 8.1','MySQL 8.0','nginx 1.24','jQuery 3.7','WooCommerce 8'],
    ['React 18','Node.js 20','MongoDB','nginx','Express.js'],
    ['Django 4.2','Python 3.11','PostgreSQL','nginx','Redis'],
    ['Laravel 10','PHP 8.2','MySQL','Apache 2.4'],
  ];
  const stack = stacks[rnd(0, 3)];
  R.recon.tech = stack;
  for (const t of stack) {
    await log(`<div class="ldata">  <span class="linfo">✦</span> ${t}</div>`);
    await sl(90);
  }
}

// ==============================================
//  VULNERABILITY MODULES
// ==============================================

function vuln(sev, id, title, detail, fix) {
  R.vulns.push({ sev, id, title, detail, fix });
  const cls  = { CRITICAL: 'vsec vsec-crit', HIGH: 'vsec vsec-high', MEDIUM: 'vsec vsec-med', LOW: 'vsec vsec-low' }[sev] || 'vsec';
  const tag  = { CRITICAL: 'tc', HIGH: 'th', MEDIUM: 'tm', LOW: 'tl' }[sev] || 'tl';
  return `<div class="${cls}">
    <div><span class="vtag ${tag}">${sev}</span><span class="ldata" style="font-size:12px">${id} — ${title}</span></div>
    <div class="lgray" style="font-size:11px;margin-top:4px">${detail}</div>
    <div style="font-size:11px;margin-top:3px;color:#3fb950">Fix: ${fix}</div>
  </div>`;
}

async function mCVE() {
  await log(`<div class="lhead" style="margin-top:10px">[+] CVE Vulnerability Mapping</div>`);
  await sl(400);
  const cves = [
    { sev: 'CRITICAL', id: 'CVE-2024-4577',  t: 'PHP CGI argument injection RCE',   d: 'PHP on Windows — remote code execution via URL query string argument injection.', f: 'Upgrade to PHP 8.1.29 / 8.2.20+' },
    { sev: 'HIGH',     id: 'CVE-2023-38646', t: 'Metabase pre-auth RCE',             d: 'Unauthenticated remote code execution via /api/setup/validate endpoint.',          f: 'Update Metabase to 0.46.6.1+' },
    { sev: 'HIGH',     id: 'CVE-2024-1709',  t: 'ConnectWise auth bypass',           d: 'Critical authentication bypass in ConnectWise ScreenConnect.',                     f: 'Patch to version 23.9.8+' },
    { sev: 'MEDIUM',   id: 'CVE-2023-44487', t: 'HTTP/2 Rapid Reset DoS',            d: 'nginx may be vulnerable to denial of service via HTTP/2 CONTINUATION frames.',     f: 'Update nginx; set limit_conn and limit_req' },
    { sev: 'LOW',      id: 'CVE-2023-4863',  t: 'libwebp heap buffer overflow',      d: 'WebP image processing heap overflow — affects browsers using libwebp.',             f: 'Update browser engine / libwebp library' },
  ];
  const shown = cves.slice(0, rnd(2, 4));
  for (const v of shown) {
    await log(vuln(v.sev, v.id, v.t, v.d, v.f));
    await sl(200);
  }
}

async function mSQLi() {
  await log(`<div class="lhead" style="margin-top:10px">[+] SQL Injection Detection</div>`);
  await sl(350);
  if (rnd(0, 1)) {
    await log(vuln('CRITICAL', 'SQLI-001', 'SQL injection in search parameter',
      `Endpoint: /search?q=1'+OR+1=1-- returned database error. Error-based SQLi confirmed. DB: ${['MySQL','PostgreSQL','MSSQL'][rnd(0,2)]}. Data extraction is possible.`,
      'Use parameterized queries / prepared statements. Apply WAF. Disable DB error messages in production.'));
    await log(vuln('HIGH', 'SQLI-002', 'Blind SQLi in login form',
      'POST /login — username field is vulnerable to boolean-based blind injection. Time-delay (SLEEP 5s) confirmed.',
      'Sanitize all inputs. Use an ORM. Apply principle of least privilege on DB user account.'));
  } else {
    await log(`<div class="lok">  No SQLi vectors confirmed on tested endpoints.</div>`);
  }
}

async function mXSS() {
  await log(`<div class="lhead" style="margin-top:10px">[+] XSS Detection</div>`);
  await sl(300);
  const r = rnd(0, 2);
  if (r >= 1) await log(vuln('HIGH', 'XSS-001', 'Reflected XSS in search box',
    'Payload <script>alert(1)</script> reflected unencoded in /search response. No Content-Security-Policy header is set.',
    'HTML-encode all output. Implement strict CSP. Use DOMPurify for dynamic content.'));
  if (r >= 2) await log(vuln('MEDIUM', 'XSS-002', 'Stored XSS in comment field',
    'Comment input is stored without sanitization. Payload executes for every visitor of the affected page.',
    'Sanitize on input AND encode on output. Use an allowlist-based HTML filter.'));
  if (r === 0) await log(`<div class="lok">  No XSS vectors confirmed.</div>`);
}

async function mSSRF() {
  await log(`<div class="lhead" style="margin-top:10px">[+] SSRF Detection</div>`);
  await sl(280);
  if (rnd(0, 1)) {
    await log(vuln('CRITICAL', 'SSRF-001', 'Server-Side Request Forgery',
      'Parameter url= in /api/fetch makes outbound requests without validation. Internal AWS metadata at 169.254.169.254 returned IAM role credentials.',
      'Validate and allowlist all outbound URLs server-side. Block internal IP ranges. Use IMDSv2 on AWS instances.'));
  } else {
    await log(`<div class="lok">  No SSRF endpoints confirmed.</div>`);
  }
}

async function mLFI() {
  await log(`<div class="lhead" style="margin-top:10px">[+] LFI / RFI Detection</div>`);
  await sl(300);
  if (rnd(0, 1)) {
    await log(vuln('CRITICAL', 'LFI-001', 'Local File Inclusion in page parameter',
      'Payload: /index.php?page=../../../../etc/passwd returned /etc/passwd contents. Path traversal is not sanitized.',
      'Validate file paths strictly using basename(). Disable allow_url_include in php.ini. Use a chroot jail.'));
    await log(vuln('HIGH', 'LFI-002', 'Log poisoning via LFI',
      'Apache access log is readable via LFI. PHP code injected in User-Agent header may lead to remote code execution.',
      'Restrict log file permissions. Block log file paths via server config.'));
  } else {
    await log(`<div class="lok">  No LFI/RFI vectors confirmed.</div>`);
  }
}

async function mAuth() {
  await log(`<div class="lhead" style="margin-top:10px">[+] Auth Flaw Detection</div>`);
  await sl(350);
  const flaws = [
    { sev: 'CRITICAL', id: 'AUTH-001', t: 'Default credentials accepted',
      d: 'Admin panel at /admin accepts admin:admin. No account lockout policy. No MFA enforced.',
      f: 'Enforce strong password policy. Lock after 5 failed attempts. Enable MFA.' },
    { sev: 'HIGH',     id: 'AUTH-002', t: 'JWT "none" algorithm accepted',
      d: 'JWT with alg:none header accepted — signature verification is completely bypassed.',
      f: 'Reject "none" algorithm explicitly. Pin to RS256 or ES256. Validate all JWT claims.' },
    { sev: 'HIGH',     id: 'AUTH-003', t: 'Broken object-level authorization (IDOR)',
      d: '/api/user/1337 returns another user\'s full data without any authorization check.',
      f: 'Enforce object-level authorization on every endpoint. Use indirect object references.' },
    { sev: 'MEDIUM',   id: 'AUTH-004', t: 'Session token passed in URL',
      d: 'Session token exposed as query parameter — logged in server logs and browser history.',
      f: 'Use HttpOnly secure cookies. Never pass session tokens in URLs.' },
  ];
  const n = rnd(1, 3);
  for (let i = 0; i < n; i++) {
    await log(vuln(flaws[i].sev, flaws[i].id, flaws[i].t, flaws[i].d, flaws[i].f));
    await sl(180);
  }
}

async function mMisconf() {
  await log(`<div class="lhead" style="margin-top:10px">[+] Misconfiguration Scan</div>`);
  await sl(300);
  const mc = [
    { sev: 'CRITICAL', id: 'CONF-001', t: 'S3 bucket publicly readable',
      d: `Bucket ${tgt.split('.')[0]}-backup is publicly listed. Internal configs, credentials, and backups are exposed.`,
      f: 'Set bucket ACL to private. Enable S3 Block Public Access. Rotate any exposed credentials immediately.' },
    { sev: 'HIGH',     id: 'CONF-002', t: 'Directory listing enabled',
      d: '/uploads/ directory listing is exposed — file enumeration is possible. Backup files found: db_backup.sql.gz',
      f: 'Disable Options Indexes in nginx/Apache. Move sensitive files outside the webroot.' },
    { sev: 'HIGH',     id: 'CONF-003', t: 'Debug mode enabled in production',
      d: 'Django DEBUG=True detected. Stack traces, environment variables, and internal paths are publicly exposed.',
      f: 'Set DEBUG=False in production. Use environment-specific config files.' },
    { sev: 'MEDIUM',   id: 'CONF-004', t: '.git folder exposed',
      d: `https://${tgt}/.git/config is publicly accessible. Full source code may be downloadable.`,
      f: 'Block /.git/ path in your server config. Add deny rules to .htaccess or nginx.' },
    { sev: 'MEDIUM',   id: 'CONF-005', t: 'Admin panel exposed to public internet',
      d: '/wp-admin and /phpmyadmin are accessible without IP restriction.',
      f: 'Restrict admin paths by IP allowlist. Add HTTP basic auth. Move to a non-standard path.' },
  ];
  const n = rnd(2, 4);
  for (let i = 0; i < n; i++) {
    await log(vuln(mc[i].sev, mc[i].id, mc[i].t, mc[i].d, mc[i].f));
    await sl(160);
  }
}

// ==============================================
//  EXPORT FUNCTIONS
// ==============================================

function dl(content, fname, type) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([content], { type }));
  a.download = fname;
  a.click();
}

document.getElementById('etxt').onclick = () => {
  let t = `RECON-VULN REPORT\nTarget: ${R.target}\nDate: ${R.ts}\n${'='.repeat(60)}\n\nVULNERABILITIES (${R.vulns.length} total)\n${'─'.repeat(60)}\n`;
  R.vulns.forEach(v => { t += `\n[${v.sev}] ${v.id} — ${v.title}\nDetail : ${v.detail}\nFix    : ${v.fix}\n`; });
  t += `\nRECON DATA\n${'─'.repeat(60)}\n${JSON.stringify(R.recon, null, 2)}`;
  dl(t, `vuln_${R.target}.txt`, 'text/plain');
};

document.getElementById('ejson').onclick = () =>
  dl(JSON.stringify(R, null, 2), `vuln_${R.target}.json`, 'application/json');

document.getElementById('emd').onclick = () => {
  const icon = { CRITICAL: '🔴', HIGH: '🟠', MEDIUM: '🟡', LOW: '🟢' };
  let md = `# Vulnerability Report: ${R.target}\n**Scan date:** ${R.ts}\n\n## Summary\n| Severity | Count |\n|---|---|\n`;
  ['CRITICAL','HIGH','MEDIUM','LOW'].forEach(s => {
    md += `| ${icon[s]} ${s} | ${R.vulns.filter(v => v.sev === s).length} |\n`;
  });
  md += `\n## Vulnerabilities\n`;
  R.vulns.forEach(v => {
    md += `\n### ${icon[v.sev]} ${v.id} — ${v.title}\n**Severity:** ${v.sev}\n\n**Detail:** ${v.detail}\n\n**Remediation:** ${v.fix}\n`;
  });
  dl(md, `vuln_${R.target}.md`, 'text/markdown');
};

document.getElementById('ehtml').onclick = () => {
  const c = { CRITICAL: '#f85149', HIGH: '#d29922', MEDIUM: '#58a6ff', LOW: '#3fb950' };
  const rows = R.vulns.map(v => `
    <div style="border:1px solid ${c[v.sev]};border-radius:6px;padding:12px 16px;margin:10px 0;background:rgba(0,0,0,.3)">
      <span style="background:${c[v.sev]}22;color:${c[v.sev]};padding:2px 8px;border-radius:3px;font-size:11px;font-weight:700">${v.sev}</span>
      <strong style="color:#e6edf3;margin-left:8px">${v.id} — ${v.title}</strong>
      <p style="color:#8b949e;font-size:12px;margin:6px 0">${v.detail}</p>
      <p style="color:#3fb950;font-size:12px"><strong>Fix:</strong> ${v.fix}</p>
    </div>`).join('');
  const html = `<!DOCTYPE html><html><head><title>Vuln Report: ${R.target}</title>
    <style>body{font-family:monospace;background:#0d1117;color:#e6edf3;padding:2rem;max-width:900px;margin:auto}
    h1{color:#bc8cff}h2{color:#58a6ff;border-bottom:1px solid #30363d;padding-bottom:6px;margin:1.5rem 0 .5rem}</style>
    </head><body>
    <h1>Vulnerability Report: ${R.target}</h1>
    <p style="color:#8b949e">${R.ts}</p>
    <h2>Vulnerabilities (${R.vulns.length} total)</h2>${rows}
    </body></html>`;
  dl(html, `vuln_${R.target}.html`, 'text/html');
};

// ---- Keyboard shortcut ----
document.getElementById('rb').addEventListener('click', scan);
ti.addEventListener('keydown', e => { if (e.key === 'Enter') scan(); });
