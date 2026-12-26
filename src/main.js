import './style.css';

// --- Theme Toggle ---
const themeToggle = document.getElementById('theme-toggle');
const themeIcon = document.getElementById('theme-icon');
const themeLabel = document.getElementById('theme-label');

function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  localStorage.setItem('ch_web_theme', theme);
  if (themeIcon && themeLabel) {
    themeIcon.textContent = theme === 'light' ? '🌙' : '☀️';
    themeLabel.textContent = theme === 'light' ? 'Black' : 'White';
  }
}
applyTheme(localStorage.getItem('ch_web_theme') || 'dark');
themeToggle?.addEventListener('click', () => {
  const cur = document.documentElement.getAttribute('data-theme') || 'dark';
  applyTheme(cur === 'dark' ? 'light' : 'dark');
});

// --- Tab Switching ---
document.querySelectorAll('.tab-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
    document.querySelectorAll('.panel').forEach((p) => p.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById(`panel-${btn.dataset.tab}`)?.classList.add('active');
  });
});

function esc(str) {
  return String(str)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

// --- 1. Live DNS & Email Recon (Cloudflare DoH) ---
async function dohQuery(domain, type) {
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=${type}`;
  const res = await fetch(url, { headers: { Accept: 'application/dns-json' } });
  if (!res.ok) throw new Error(`DoH HTTP ${res.status}`);
  const data = await res.json();
  return (data.Answer || []).map((a) => String(a.data).replace(/^"|"$/g, ''));
}

document.getElementById('dns-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const domain = document.getElementById('dns-input').value.trim().replace(/^https?:\/\//, '').split('/')[0];
  const out = document.getElementById('dns-results');
  out.innerHTML = `<div class="res-box">Querying Cloudflare DoH for <strong>${esc(domain)}</strong>...</div>`;

  try {
    const types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CAA'];
    const results = await Promise.all(types.map((t) => dohQuery(domain, t)));
    const dmarc = await dohQuery(`_dmarc.${domain}`, 'TXT');

    const map = {};
    types.forEach((t, i) => (map[t] = results[i]));
    const spf = map.TXT.filter((t) => t.toLowerCase().startsWith('v=spf1'));

    const findings = [];
    if (!spf.length) findings.push(`<span class="badge-warn">[MEDIUM]</span> Missing SPF record`);
    else if (spf.some((s) => s.includes('+all'))) findings.push(`<span class="badge-bad">[HIGH]</span> SPF uses '+all'`);
    else findings.push(`<span class="badge-ok">[OK]</span> SPF configured`);

    if (!dmarc.length) findings.push(`<span class="badge-warn">[MEDIUM]</span> Missing DMARC record`);
    else if (dmarc.some((d) => d.toLowerCase().includes('p=none'))) findings.push(`<span class="badge-warn">[LOW]</span> DMARC policy is p=none`);
    else findings.push(`<span class="badge-ok">[OK]</span> DMARC enforced`);

    if (!map.CAA.length) findings.push(`<span class="badge-warn">[INFO]</span> No CAA record found`);

    let html = `<div class="res-box"><div class="res-title">Email &amp; CA Posture</div><ul class="res-list">${findings.map((f) => `<li>${f}</li>`).join('')}</ul></div>`;
    for (const t of types) {
      if (map[t].length) {
        html += `<div class="res-box"><div class="res-title">${t} Records (${map[t].length})</div><ul class="res-list">${map[t].slice(0, 8).map((v) => `<li>${esc(v)}</li>`).join('')}</ul></div>`;
      }
    }
    if (dmarc.length) {
      html += `<div class="res-box"><div class="res-title">DMARC (_dmarc.${esc(domain)})</div><ul class="res-list">${dmarc.map((v) => `<li>${esc(v)}</li>`).join('')}</ul></div>`;
    }
    out.innerHTML = html;
  } catch (err) {
    out.innerHTML = `<div class="res-box"><span class="badge-bad">Error:</span> ${esc(err.message)}</div>`;
  }
});

// --- 2. RDAP & Subdomain Hunter ---
document.getElementById('rdap-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const domain = document.getElementById('rdap-input').value.trim().replace(/^https?:\/\//, '').split('/')[0];
  const out = document.getElementById('rdap-results');
  out.innerHTML = `<div class="res-box">Querying RDAP &amp; crt.sh for <strong>${esc(domain)}</strong>...</div>`;

  const blocks = [];
  try {
    const r = await fetch(`https://rdap.org/domain/${encodeURIComponent(domain)}`);
    if (r.ok) {
      const data = await r.json();
      const events = {};
      (data.events || []).forEach((ev) => (events[ev.eventAction] = ev.eventDate));
      const ns = (data.nameservers || []).map((n) => n.ldhName).filter(Boolean);
      blocks.push(`
        <div class="res-box">
          <div class="res-title">RDAP Registration Info</div>
          <ul class="res-list">
            <li>Domain: <strong>${esc(data.ldhName || domain)}</strong></li>
            <li>Registered: ${esc(events.registration || 'N/A')}</li>
            <li>Expires: ${esc(events.expiration || 'N/A')}</li>
            <li>Status: ${esc((data.status || []).join(', ') || 'N/A')}</li>
            <li>Nameservers: ${esc(ns.slice(0, 4).join(', ') || 'N/A')}</li>
          </ul>
        </div>`);
    } else {
      blocks.push(`<div class="res-box"><span class="badge-warn">RDAP returned HTTP ${r.status}</span></div>`);
    }
  } catch (err) {
    blocks.push(`<div class="res-box"><span class="badge-warn">RDAP unavailable:</span> ${esc(err.message)}</div>`);
  }

  try {
    const c = await fetch(`https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`);
    if (c.ok) {
      const entries = await c.json();
      const subs = new Set();
      entries.forEach((row) => {
        (row.name_value || '').split('\n').forEach((n) => {
          const clean = n.trim().toLowerCase().replace(/^\*\./, '');
          if (clean.endsWith(domain.toLowerCase()) && !clean.includes(' ')) subs.add(clean);
        });
      });
      const list = Array.from(subs).sort().slice(0, 40);
      blocks.push(`
        <div class="res-box">
          <div class="res-title">Subdomains via crt.sh (Showing ${list.length} of ${subs.size})</div>
          <ul class="res-list">${list.length ? list.map((s) => `<li>${esc(s)}</li>`).join('') : '<li>No subdomains found.</li>'}</ul>
        </div>`);
    } else {
      blocks.push(`<div class="res-box"><span class="badge-warn">crt.sh rate-limited or returned HTTP ${c.status}.</span></div>`);
    }
  } catch {
    blocks.push(`<div class="res-box"><span class="badge-warn">crt.sh request blocked or timed out (use CyberHunter CLI for reliable crt.sh queries).</span></div>`);
  }

  out.innerHTML = blocks.join('');
});

// --- 3. CVE Hunter (OSV.dev) ---
document.getElementById('cve-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const ecosystem = document.getElementById('cve-eco').value;
  const name = document.getElementById('cve-pkg').value.trim();
  const version = document.getElementById('cve-ver').value.trim();
  const out = document.getElementById('cve-results');
  out.innerHTML = `<div class="res-box">Searching OSV.dev for <strong>${esc(ecosystem)}/${esc(name)}</strong>...</div>`;

  const payload = { package: { name, ecosystem } };
  if (version) payload.version = version;

  try {
    const res = await fetch('https://api.osv.dev/v1/query', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    const vulns = data.vulns || [];
    if (!vulns.length) {
      out.innerHTML = `<div class="res-box"><span class="badge-ok">No known vulnerabilities found</span> for ${esc(name)} ${esc(version)} in OSV.dev.</div>`;
      return;
    }
    out.innerHTML = vulns
      .slice(0, 12)
      .map(
        (v) => `
      <div class="res-box">
        <div class="res-title">${esc(v.id)} ${(v.aliases || []).slice(0, 2).map(esc).join(' · ')}</div>
        <ul class="res-list">
          <li>${esc(v.summary || 'No summary provided')}</li>
          <li>Published: ${esc((v.published || '').slice(0, 10))}</li>
        </ul>
      </div>`
      )
      .join('');
  } catch (err) {
    out.innerHTML = `<div class="res-box"><span class="badge-bad">Error:</span> ${esc(err.message)}</div>`;
  }
});

// --- 4. JWT & Secret Auditor ---
function b64UrlDecode(str) {
  const pad = str.replace(/-/g, '+').replace(/_/g, '/');
  return decodeURIComponent(
    atob(pad)
      .split('')
      .map((c) => '%' + ('00' + c.charCodeAt(0).toString(16)).slice(-2))
      .join('')
  );
}

document.getElementById('jwt-sample-btn').addEventListener('click', () => {
  document.getElementById('jwt-input').value =
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IklzaGFudCIsInJvbGUiOiJhZG1pbiIsImV4cCI6MTcwMDAwMDAwMH0.signature';
});

document.getElementById('jwt-audit-btn').addEventListener('click', () => {
  const token = document.getElementById('jwt-input').value.trim();
  const out = document.getElementById('jwt-results');
  const parts = token.split('.');
  if (parts.length !== 3) {
    out.innerHTML = `<div class="res-box"><span class="badge-bad">Invalid JWT format</span> (expected 3 dot-separated parts).</div>`;
    return;
  }
  try {
    const header = JSON.parse(b64UrlDecode(parts[0]));
    const payload = JSON.parse(b64UrlDecode(parts[1]));
    const findings = [];

    if (!header.alg || String(header.alg).toLowerCase() === 'none') {
      findings.push(`<span class="badge-bad">[CRITICAL]</span> Algorithm is 'none' (unsigned token)!`);
    } else if (header.alg === 'HS256') {
      findings.push(`<span class="badge-warn">[INFO]</span> Uses symmetric HS256 — ensure strong secret key.`);
    } else {
      findings.push(`<span class="badge-ok">[OK]</span> Algorithm: ${esc(header.alg)}`);
    }

    if (!payload.exp) {
      findings.push(`<span class="badge-warn">[MEDIUM]</span> Missing 'exp' (expiration) claim.`);
    } else if (payload.exp * 1000 < Date.now()) {
      findings.push(`<span class="badge-bad">[EXPIRED]</span> Token expired on ${new Date(payload.exp * 1000).toISOString()}`);
    } else {
      findings.push(`<span class="badge-ok">[OK]</span> Valid until ${new Date(payload.exp * 1000).toISOString()}`);
    }

    out.innerHTML = `
      <div class="res-box"><div class="res-title">Audit Findings</div><ul class="res-list">${findings.map((f) => `<li>${f}</li>`).join('')}</ul></div>
      <div class="res-box"><div class="res-title">Decoded Header &amp; Payload</div><pre class="res-list">${esc(JSON.stringify({ header, payload }, null, 2))}</pre></div>`;
  } catch (err) {
    out.innerHTML = `<div class="res-box"><span class="badge-bad">Decode error:</span> ${esc(err.message)}</div>`;
  }
});

// Secret & Entropy Scanner
function shannonEntropy(str) {
  if (!str) return 0;
  const freq = {};
  for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;
  return Object.values(freq).reduce((acc, c) => {
    const p = c / str.length;
    return acc - p * Math.log2(p);
  }, 0);
}

document.getElementById('secret-sample-btn').addEventListener('click', () => {
  document.getElementById('secret-input').value =
    'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nGITHUB_TOKEN=ghp_1234567890abcdef1234567890abcdef1234';
});

document.getElementById('secret-scan-btn').addEventListener('click', () => {
  const text = document.getElementById('secret-input').value;
  const out = document.getElementById('secret-results');
  if (!text.trim()) {
    out.innerHTML = `<div class="res-box">Paste text to scan.</div>`;
    return;
  }
  const rules = [
    { name: 'AWS Access Key', re: /AKIA[0-9A-Z]{16}/g },
    { name: 'GitHub PAT', re: /gh[pousr]_[A-Za-z0-9_]{20,}/g },
    { name: 'Stripe Secret Key', re: /sk_live_[0-9a-zA-Z]{16,}/g },
    { name: 'Private Key Block', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
    { name: 'Slack Token', re: /xox[baprs]-[0-9A-Za-z-]{10,}/g },
  ];
  const hits = [];
  for (const r of rules) {
    const m = text.match(r.re);
    if (m) hits.push(`<span class="badge-bad">[SECRET]</span> ${r.name}: ${esc(m[0].slice(0, 12))}...`);
  }
  const entropy = shannonEntropy(text.trim()).toFixed(2);
  out.innerHTML = `
    <div class="res-box">
      <div class="res-title">Secret Scan Results (Shannon Entropy: ${entropy})</div>
      <ul class="res-list">
        ${hits.length ? hits.map((h) => `<li>${h}</li>`).join('') : '<li><span class="badge-ok">[CLEAN]</span> No known secret patterns matched.</li>'}
      </ul>
    </div>`;
});

// --- 5. Header Grader & Bug Bounty Dorks ---
document.getElementById('hdr-sample-btn').addEventListener('click', () => {
  document.getElementById('hdr-input').value =
    "Strict-Transport-Security: max-age=31536000; includeSubDomains\nContent-Security-Policy: default-src 'self' 'unsafe-inline'\nX-Content-Type-Options: nosniff\nServer: nginx/1.24.0";
});

document.getElementById('hdr-grade-btn').addEventListener('click', () => {
  const raw = document.getElementById('hdr-input').value;
  const out = document.getElementById('hdr-results');
  const map = {};
  raw.split('\n').forEach((line) => {
    const idx = line.indexOf(':');
    if (idx > 0) map[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim();
  });

  const checks = [
    ['strict-transport-security', 'Strict-Transport-Security', 20],
    ['content-security-policy', 'Content-Security-Policy', 25],
    ['x-frame-options', 'X-Frame-Options', 15],
    ['x-content-type-options', 'X-Content-Type-Options', 15],
    ['referrer-policy', 'Referrer-Policy', 15],
    ['permissions-policy', 'Permissions-Policy', 10],
  ];

  let score = 0;
  const missing = [];
  const warns = [];
  for (const [k, label, w] of checks) {
    if (map[k]) {
      score += w;
      if (k === 'content-security-policy' && /unsafe-inline|unsafe-eval/i.test(map[k])) {
        score = Math.max(0, score - 8);
        warns.push("CSP uses 'unsafe-inline' or 'unsafe-eval' (-8 pts)");
      }
    } else {
      missing.push(label);
    }
  }
  if (map.server || map['x-powered-by']) warns.push(`Server disclosure: ${map.server || map['x-powered-by']}`);

  const grade = score >= 90 ? 'A+' : score >= 80 ? 'A' : score >= 65 ? 'B' : score >= 50 ? 'C' : score >= 35 ? 'D' : 'F';
  out.innerHTML = `
    <div class="res-box">
      <div class="res-title">Security Grade</div>
      <div class="grade-pill">${grade} (${score}/100)</div>
      <ul class="res-list" style="margin-top:10px">
        ${missing.map((m) => `<li><span class="badge-bad">[MISSING]</span> ${esc(m)}</li>`).join('')}
        ${warns.map((w) => `<li><span class="badge-warn">[WARN]</span> ${esc(w)}</li>`).join('')}
      </ul>
    </div>`;
});

function renderDorks() {
  const dom = (document.getElementById('dork-domain').value.trim() || 'example.com').replace(/^https?:\/\//, '').split('/')[0];
  const dorks = [
    `site:${dom} ext:env OR ext:sql OR ext:bak`,
    `site:${dom} inurl:admin OR inurl:login OR inurl:api`,
    `"${dom}" password OR secret OR api_key (GitHub Search)`,
    `cyberhunter scan ${dom} --subdomains --rdap --paths`,
  ];
  const out = document.getElementById('dork-results');
  out.innerHTML = dorks
    .map(
      (d) => `
    <div class="dork-item">
      <span>${esc(d)}</span>
      <button class="copy-mini" data-copy="${esc(d)}">Copy</button>
    </div>`
    )
    .join('');
  out.querySelectorAll('.copy-mini').forEach((b) => {
    b.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(b.dataset.copy);
        b.textContent = 'Copied!';
        setTimeout(() => (b.textContent = 'Copy'), 1500);
      } catch {
        b.textContent = 'Done';
      }
    });
  });
}

document.getElementById('dork-gen-btn').addEventListener('click', renderDorks);
renderDorks();
