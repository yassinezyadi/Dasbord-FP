/**
 * script.js  —  False Positive Detection Dashboard  v2.5.0
 *
 * Features:
 *  1. Sidebar navigation with smooth section transitions
 *  2. File drop-zone scan with JSON validation
 *  3. Statistics with animated counters
 *  4. Chart.js charts (Bar, Horizontal Bar, Doughnut) — properly sized with canvas wrapper
 *  5. Vulnerabilities table with clickable fields → Field Detail Popup
 *  6. AI Confirmation column (default: Not Reviewed) + edit modal TP/FP selector
 *  7. Per-vulnerability AI chat (Anthropic API)
 *  8. Global AI Assistant (navbar brain icon)
 *  9. CSV export
 *
 * Security: all dynamic HTML uses esc() helper. No eval(). File input restricted to .json.
 */

'use strict';

/* ════════════════════════════════════════════════════════════════
   STATE
════════════════════════════════════════════════════════════════ */
const state = {
  appName: '',
  rawData: [],
  filtered: [],
  charts: {},
  currentAIIndex: null,
  aiMessages: [],
  globalAIMessages: [],
};

/* ════════════════════════════════════════════════════════════════
   XSS-SAFE ESCAPE  — use for all dynamic HTML insertion
════════════════════════════════════════════════════════════════ */
function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

/* ════════════════════════════════════════════════════════════════
   CLOCK
════════════════════════════════════════════════════════════════ */
(function clock() {
  const el = document.getElementById('topbarTime');
  function tick() { el.textContent = new Date().toLocaleTimeString([], { hour:'2-digit', minute:'2-digit', second:'2-digit' }); }
  tick(); setInterval(tick, 1000);
})();

/* ════════════════════════════════════════════════════════════════
   SIDEBAR NAVIGATION
════════════════════════════════════════════════════════════════ */
const navLinks   = document.querySelectorAll('.nav-link[data-section]');
const sections   = document.querySelectorAll('.dashboard-section');
const pageTitle  = document.getElementById('pageTitle');
const breadcrumb = document.getElementById('breadcrumb');

const sectionMeta = {
  home:            { title:'Home',              crumb:'Dashboard / Home' },
  scan:            { title:'Launch Scan',       crumb:'Dashboard / Launch Scan' },
  statistics:      { title:'Statistics',        crumb:'Dashboard / Statistics' },
  vulnerabilities: { title:'Vulnerabilities',   crumb:'Dashboard / Vulnerabilities' },
  export:          { title:'Export CSV',        crumb:'Dashboard / Export CSV' },
};

navLinks.forEach(link => {
  link.addEventListener('click', e => {
    e.preventDefault();
    switchSection(link.dataset.section);
    document.getElementById('sidebar').classList.remove('open');
  });
});

function switchSection(name) {
  navLinks.forEach(l => l.classList.toggle('active', l.dataset.section === name));
  sections.forEach(s => {
    const active = s.id === `section-${name}`;
    s.classList.toggle('active', active);
    if (active) { s.classList.remove('animate__fadeIn'); void s.offsetWidth; s.classList.add('animate__fadeIn'); }
  });
  const meta = sectionMeta[name] || { title:name, crumb:`Dashboard / ${name}` };
  pageTitle.textContent  = meta.title;
  breadcrumb.textContent = meta.crumb;
  // Defer chart rendering until the canvas is visible in the DOM
  if (name === 'statistics') { requestAnimationFrame(() => renderCharts()); }
  if (name === 'export')     updateExportPreview();
}

document.getElementById('sidebarToggle').addEventListener('click', () => {
  document.getElementById('sidebar').classList.toggle('open');
});

/* File upload removed — JSON loading option disabled per request */

/* ════════════════════════════════════════════════════════════════
   LAUNCH SCAN
════════════════════════════════════════════════════════════════ */
async function launchScan() {
  const appNameInput = document.getElementById('appName');
  const name = appNameInput.value.trim();
  if (!name) { showToast('warning', 'Please enter an application name.'); appNameInput.focus(); return; }
  if (name.length > 120) { showToast('warning', 'Application name too long (max 120 chars).'); return; }
  state.appName = name;
  // File upload removed — use demo data instead
  showToast('info', 'Loading demo data.');
  loadDemoData();
}
/* FileReader utility removed — JSON uploads disabled */
function setScanLoading(on) {
  const btn = document.getElementById('scanBtn');
  const inner = document.getElementById('scanBtnText').parentElement;
  const loader = document.getElementById('scanLoader');
  btn.disabled = on;
  inner.style.display  = on ? 'none' : 'flex';
  loader.style.display = on ? 'flex'  : 'none';
}
function showScanLog() { document.getElementById('scanLog').style.display='block'; document.getElementById('scanLogBody').innerHTML=''; }
function logLine(type, msg) {
  const body = document.getElementById('scanLogBody');
  const div  = document.createElement('div');
  div.className  = `log-line ${type}`;
  div.textContent = msg;
  body.appendChild(div);
  body.scrollTop = body.scrollHeight;
}
function delay(ms) { return new Promise(r => setTimeout(r, ms)); }
async function simulateScanLog(app, count) {
  const steps = [
    ['info',`[INFO]  Target: ${app}`],
    ['info','[INFO]  Connecting to Checkmarx engine…'],
    ['info','[INFO]  Authenticating session…'],
    ['info','[INFO]  Fetching SAST scan results…'],
    ['warn',`[WARN]  ${count} raw findings loaded`],
    ['info','[INFO]  Running false-positive classifier…'],
    ['info','[INFO]  Applying language heuristics…'],
    ['info','[INFO]  Analysing code paths…'],
    ['done','[DONE]  Analysis complete ✓'],
  ];
  for (const [t, m] of steps) { logLine(t, m); await delay(260); }
}

/* ════════════════════════════════════════════════════════════════
   PROCESS RESULTS
════════════════════════════════════════════════════════════════ */
function processResults(vulns) {
  state.rawData = vulns.map((v, i) => ({
    id:             i,
    name:           String(v.name           ?? v.vulnerability ?? `Finding #${i+1}`).slice(0,200),
    risk:           String(v.risk           ?? v.description   ?? '—').slice(0,800),
    cause:          String(v.cause          ?? v.category      ?? '—').slice(0,800),
    recommendation: String(v.recommendation ?? v.fix           ?? '—').slice(0,800),
    language:       String(v.language       ?? '—').slice(0,60),
    line:           parseInt(v.line ?? v.lineNumber ?? 0, 10) || 0,
    paths:          Array.isArray(v.paths) ? v.paths.slice(0,8).map(p => String(p).slice(0,160)) : [],
    status:         ['True Positive','False Positive','Under Review','Not Reviewed'].includes(v.status) ? v.status : 'Not Reviewed',
    severity:       ['Critical','High','Medium','Low'].includes(v.severity) ? v.severity : 'Medium',
    snippet:        String(v.snippet ?? v.code ?? '').slice(0,400),
    aiConfirm:      v.aiConfirm || 'Not Reviewed',  // default: Not Reviewed
  }));
  state.filtered = [...state.rawData];
  setScanLoading(false);
  updateAllStats();
  renderTable();
  updateExportPreview();
  showToast('success', `✓ ${state.rawData.length} vulnerabilities loaded for <b>${esc(state.appName)}</b>`);
  switchSection('statistics');
}

/* ════════════════════════════════════════════════════════════════
   DEMO DATA
════════════════════════════════════════════════════════════════ */
function loadDemoData() {
  const demo = [
    { name:'SQL Injection', severity:'Critical', status:'True Positive',
      risk:'Attacker can manipulate SQL queries to extract or modify database data. This is one of the most critical vulnerabilities as it can lead to complete database compromise, authentication bypass, data exfiltration, and in some configurations, remote command execution via xp_cmdshell.',
      cause:'User-supplied input concatenated directly into SQL query string without sanitisation, parameterisation, or prepared statements. The userId parameter flows directly from the HTTP request into the query.',
      recommendation:'Use parameterised queries or prepared statements. Never concatenate user input into SQL strings. Apply an ORM like Hibernate or JPA. Validate and whitelist all input before processing. Implement least-privilege database accounts.',
      language:'Java', line:142, paths:['UserController.java:142','UserService.java:89','DB.java:33'], snippet:'String q = "SELECT * FROM users WHERE id="+userId;', aiConfirm:'Not Reviewed' },
    { name:'Reflected XSS', severity:'High', status:'True Positive',
      risk:'Malicious scripts can be injected and executed in the victim\'s browser session. An attacker can steal cookies, session tokens, redirect users, deface pages, or perform actions on behalf of the user without their knowledge.',
      cause:'User input echoed back without HTML encoding in the HTTP response template. The search query parameter is reflected directly into the HTML response body.',
      recommendation:'Encode all output with context-aware encoding (HTML, JS, URL). Use a templating engine with auto-escaping enabled. Implement a strict Content-Security-Policy header to block inline script execution.',
      language:'JavaScript', line:77, paths:['SearchController.js:77','template.html:22'], snippet:'res.send("<h1>"+req.query.q+"</h1>");', aiConfirm:'Not Reviewed' },
    { name:'Hardcoded Credentials', severity:'Critical', status:'False Positive',
      risk:'Credentials found in source code can be extracted and abused by anyone with repository access, CI/CD pipeline access, or binary analysis, leading to unauthorised system access.',
      cause:'Developer left default test credentials in the configuration file during development phase. This is a test environment placeholder that should be replaced by CI/CD injection.',
      recommendation:'Use environment variables or a secrets manager (HashiCorp Vault, AWS SSM, Azure Key Vault). Rotate all exposed credentials immediately. Add pre-commit hooks to scan for secrets (git-secrets, truffleHog).',
      language:'Python', line:12, paths:['config.py:12'], snippet:'DB_PASS = "changeme123"  # TODO: replace', aiConfirm:'Not Reviewed' },
    { name:'Insecure Deserialization', severity:'High', status:'Under Review',
      risk:'Deserializing attacker-controlled data can lead to Remote Code Execution (RCE) allowing full server compromise, privilege escalation, or denial of service via deserialization gadget chains.',
      cause:'ObjectInputStream used with data from an untrusted network queue source without type checking, class whitelisting, or integrity verification.',
      recommendation:'Validate and whitelist classes before deserializing. Prefer JSON/Protobuf over Java serialisation. Use serialisation filters introduced in Java 9+. Sign and verify serialized data before processing.',
      language:'Java', line:218, paths:['JobProcessor.java:218','QueueConsumer.java:55'], snippet:'Object obj = ois.readObject();', aiConfirm:'Not Reviewed' },
    { name:'Path Traversal', severity:'High', status:'True Positive',
      risk:'Attackers can read arbitrary files from the server filesystem including /etc/passwd, private keys, application secrets, configuration files, and any readable file the server process has access to.',
      cause:'Filename from URL parameter used directly in file read operation without canonicalization, boundary checking, or input sanitisation.',
      recommendation:'Canonicalize the path using File.getCanonicalPath() and verify it stays within the intended base directory. Reject inputs containing ".." sequences or absolute path characters. Use an allowlist of permitted file names.',
      language:'PHP', line:34, paths:['download.php:34'], snippet:'file_get_contents("/var/data/".$_GET["file"]);', aiConfirm:'Not Reviewed' },
    { name:'Weak Cryptography (MD5)', severity:'Medium', status:'False Positive',
      risk:'MD5 is cryptographically broken and unsuitable for password hashing. Brute-force and rainbow table attacks can reverse MD5 hashes in seconds using commodity hardware or online lookup tables.',
      cause:'MD5 used to hash user passwords before storing in the database. While this was once standard practice, MD5 provides no resistance to modern password cracking attacks.',
      recommendation:'Replace with bcrypt (cost factor ≥12), scrypt, or Argon2id. Use PBKDF2 as minimum. Never use MD5/SHA1/SHA256 alone for password hashing as they lack the work factor needed to resist brute-force.',
      language:'Python', line:88, paths:['auth.py:88'], snippet:'hash = hashlib.md5(password).hexdigest()', aiConfirm:'Not Reviewed' },
    { name:'CSRF – Missing Token', severity:'Medium', status:'Not Reviewed',
      risk:'Cross-site request forgery can force authenticated users to perform unintended state-changing actions such as fund transfers, password changes, or account deletion from a malicious third-party website.',
      cause:'State-changing POST endpoint does not validate a CSRF synchroniser token. The middleware stack skips CSRF validation for this route.',
      recommendation:'Add SameSite=Strict cookies and server-side CSRF token validation. Use the Synchronizer Token Pattern or Double Submit Cookie Pattern. Verify the Origin/Referer headers as an additional defence layer.',
      language:'JavaScript', line:201, paths:['AccountRouter.js:201','middleware.js:14'], snippet:'app.post("/transfer", noCSRFCheck, handler);', aiConfirm:'Not Reviewed' },
    { name:'Open Redirect', severity:'Low', status:'False Positive',
      risk:'Attacker can redirect users to a malicious site after authentication, enabling phishing attacks, credential harvesting, and malware distribution under a trusted domain name.',
      cause:'Redirect URL taken from query parameter without validation against an allowlist of permitted destinations.',
      recommendation:'Whitelist allowed redirect destinations or use relative URLs only. Never trust user-supplied redirect URLs. If external redirects are required, show an interstitial warning page first.',
      language:'Go', line:56, paths:['auth_handler.go:56'], snippet:'http.Redirect(w, r, r.URL.Query().Get("next"), 302)', aiConfirm:'Not Reviewed' },
    { name:'XXE Injection', severity:'Critical', status:'True Positive',
      risk:'External Entity processing allows Server-Side Request Forgery (SSRF) and arbitrary file disclosure from the server. In some configurations, this can escalate to RCE via crafted DTD files.',
      cause:'XML parser configured with external entity resolution enabled, processing user-supplied XML documents without restriction.',
      recommendation:'Disable FEATURE_EXTERNAL_GENERAL_ENTITIES and FEATURE_EXTERNAL_PARAMETER_ENTITIES in the XML parser factory. Prefer JSON over XML where possible. Validate and sanitise all XML input before parsing.',
      language:'Java', line:315, paths:['XmlService.java:315','ParserFactory.java:22'], snippet:'factory.setFeature("http://xml.org/sax/features/external-general-entities", true);', aiConfirm:'Not Reviewed' },
    { name:'Missing HSTS Header', severity:'Low', status:'Not Reviewed',
      risk:'Without HSTS, SSL stripping attacks allow an attacker to intercept HTTPS traffic and downgrade connections to HTTP, enabling man-in-the-middle attacks.',
      cause:'Strict-Transport-Security header not set in HTTP responses. The helmet() middleware is not applied to this Express application.',
      recommendation:'Add "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload" header. Register in the HSTS preload list for maximum protection. Use helmet.js to set all security headers automatically.',
      language:'Node.js', line:9, paths:['server.js:9'], snippet:'// helmet() not called — HSTS missing', aiConfirm:'Not Reviewed' },
  ];
  document.getElementById('appName').value = 'DemoApp-v3';
  state.appName = 'DemoApp-v3';
  showScanLog(); setScanLoading(true);
  simulateScanLog('DemoApp-v3', demo.length).then(() => {
    processResults(demo);
    logLine('done', `[DONE]  ${demo.length} demo findings loaded ✓`);
  });
}

/* ════════════════════════════════════════════════════════════════
   STATISTICS COUNTERS
════════════════════════════════════════════════════════════════ */
function countSeverity(sev)    { return state.rawData.filter(v => v.severity === sev).length; }
function countStatus(status)   { return state.rawData.filter(v => v.status   === status).length; }

function updateAllStats() {
  const c = {
    critical: countSeverity('Critical'), high:  countSeverity('High'),
    medium:   countSeverity('Medium'),   low:   countSeverity('Low'),
    fp:       countStatus('False Positive'), total: state.rawData.length,
  };
  Object.entries(c).forEach(([k, v]) => {
    animateCounter(`stat-${k}`, v);
    if (document.getElementById(`qs-${k}`)) animateCounter(`qs-${k}`, v);
  });
}

function animateCounter(id, target) {
  const el = document.getElementById(id);
  if (!el) return;
  const start = parseInt(el.textContent, 10) || 0;
  const steps = 50; let frame = 0;
  const t = setInterval(() => {
    frame++;
    el.textContent = Math.round(start + (target - start) * (frame / steps));
    if (frame >= steps) { el.textContent = target; clearInterval(t); }
  }, 16);
}

/* ════════════════════════════════════════════════════════════════
   CHARTS  (Chart.js 4.4.3)
   KEY FIX: canvas lives inside .chart-canvas-wrap which has explicit
   height via CSS. We pass maintainAspectRatio:false so Chart.js fills
   the wrapper instead of trying to control its own height.
════════════════════════════════════════════════════════════════ */
function destroyChart(id) {
  if (state.charts[id]) { state.charts[id].destroy(); delete state.charts[id]; }
}

function renderCharts() {
  renderSeverityChart();
  renderFpRatioChart();
}

/* ── Severity Distribution — vertical BAR chart ── */
function renderSeverityChart() {
  destroyChart('chartSeverity');
  const canvas = document.getElementById('chartSeverity');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');

  state.charts['chartSeverity'] = new Chart(ctx, {
    type: 'bar',
    data: {
      labels: ['Critical', 'High', 'Medium', 'Low'],
      datasets: [{
        label: 'Findings',
        data: [countSeverity('Critical'), countSeverity('High'), countSeverity('Medium'), countSeverity('Low')],
        backgroundColor: ['rgba(231,76,60,.85)','rgba(230,126,34,.85)','rgba(241,196,15,.85)','rgba(46,204,113,.85)'],
        borderColor:     ['#e74c3c','#e67e22','#f1c40f','#2ecc71'],
        borderWidth: 2,
        borderRadius: 8,
        borderSkipped: false,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { display: false },
        tooltip: { callbacks: { label: c => ` ${c.parsed.y} finding${c.parsed.y !== 1 ? 's' : ''}` } },
      },
      scales: {
        y: { beginAtZero: true, ticks: { precision: 0, font: { size: 12 } }, grid: { color: '#f1f5f9' } },
        x: { grid: { display: false }, ticks: { font: { size: 12, weight: '600' } } },
      },
      animation: { duration: 900, easing: 'easeOutQuart' },
    },
  });
}

/* Findings by Category chart removed per request */

/* ── TP vs FP Ratio — DOUGHNUT chart ── */
function renderFpRatioChart() {
  destroyChart('chartFpRatio');
  const canvas = document.getElementById('chartFpRatio');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');

  const tp = countStatus('True Positive');
  const fp = countStatus('False Positive');
  const ur = countStatus('Under Review');
  const nr = countStatus('Not Reviewed');

  state.charts['chartFpRatio'] = new Chart(ctx, {
    type: 'doughnut',
    data: {
      labels: ['True Positive', 'False Positive', 'Under Review', 'Not Reviewed'],
      datasets: [{
        data: [tp, fp, ur, nr],
        backgroundColor: ['#e74c3c','#8e44ad','#3498db','#94a3b8'],
        borderColor: ['#fff','#fff','#fff','#fff'],
        borderWidth: 3,
        hoverOffset: 14,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          position: 'bottom',
          labels: { padding: 14, font: { size: 11 }, usePointStyle: true },
        },
        tooltip: { callbacks: { label: c => ` ${c.label}: ${c.parsed} (${((c.parsed / (tp+fp+ur+nr || 1))*100).toFixed(0)}%)` } },
      },
      cutout: '60%',
      animation: { animateScale: true, animateRotate: true, duration: 900 },
    },
  });
}

/* ════════════════════════════════════════════════════════════════
   FIELD DETAIL POPUP  — Risk / Cause / Recommendation / Paths
════════════════════════════════════════════════════════════════ */
const fieldDetailModal   = document.getElementById('fieldDetailModal');
const fieldModalBackdrop = document.getElementById('fieldModalBackdrop');

const FIELD_META = {
  risk:           { label:'Risk Description',      icon:'fa-solid fa-triangle-exclamation' },
  cause:          { label:'Cause & Root Analysis', icon:'fa-solid fa-magnifying-glass-chart' },
  recommendation: { label:'Recommendation',        icon:'fa-solid fa-lightbulb' },
  paths:          { label:'File Paths',            icon:'fa-solid fa-code-branch' },
};

function openFieldPopup(id, field) {
  const v = state.rawData.find(x => x.id === id);
  if (!v) return;

  const meta      = FIELD_META[field];
  const iconEl    = document.getElementById('fieldModalIconEl');
  const labelEl   = document.getElementById('fieldModalLabel');
  const body      = document.getElementById('fieldModalBody');

  // Set icon class safely
  iconEl.className  = meta.icon;
  iconEl.style.color = 'var(--accent)';
  labelEl.textContent = meta.label;

  // Clear and build body with textContent (XSS-safe)
  body.innerHTML = '';

  if (field === 'paths') {
    if (!v.paths.length) {
      const p = document.createElement('p');
      p.style.color = 'var(--gray-400)';
      p.textContent = 'No paths recorded for this finding.';
      body.appendChild(p);
    } else {
      const ul = document.createElement('ul');
      ul.className = 'popup-path-list';
      v.paths.forEach(path => {
        const li = document.createElement('li');
        li.className = 'popup-path-item';
        li.textContent = path;
        ul.appendChild(li);
      });
      body.appendChild(ul);
    }
  } else {
    const content = v[field] || '—';
    const p = document.createElement('p');
    p.textContent = content;
    body.appendChild(p);
  }

  fieldDetailModal.classList.add('active');
  fieldModalBackdrop.classList.add('active');
}

function closeFieldModal() {
  fieldDetailModal.classList.remove('active');
  fieldModalBackdrop.classList.remove('active');
}

/* ════════════════════════════════════════════════════════════════
   VULNERABILITIES TABLE
════════════════════════════════════════════════════════════════ */
function renderTable() {
  const tbody = document.getElementById('vulnTableBody');
  tbody.innerHTML = '';

  if (!state.filtered.length) {
    const tr = document.createElement('tr');
    tr.className = 'empty-state-row';
    tr.innerHTML = `<td colspan="13"><div class="empty-state"><i class="fa-solid fa-magnifying-glass-minus"></i><p>No results match your filters.</p></div></td>`;
    tbody.appendChild(tr);
    document.getElementById('tableCount').textContent = '0 findings';
    return;
  }

  document.getElementById('tableCount').textContent = `${state.filtered.length} findings`;

  state.filtered.forEach((v, idx) => {
    const tr = document.createElement('tr');

    // Severity badge
    const sevBadge = `<span class="badge-sev badge-${esc(v.severity)}">${esc(v.severity)}</span>`;

    // Status badge
    const stCls  = { 'False Positive':'fp', 'True Positive':'tp', 'Under Review':'ur', 'Not Reviewed':'nr' }[v.status] || 'nr';
    const stIcon = { 'False Positive':'fa-robot', 'True Positive':'fa-bug', 'Under Review':'fa-clock', 'Not Reviewed':'fa-circle-minus' }[v.status] || 'fa-circle-minus';
    const statusBadge = `<span class="badge-status ${stCls}"><i class="fa-solid ${esc(stIcon)}"></i>${esc(v.status)}</span>`;

    // AI Confirmation badge (default: Not Reviewed)
    const aiCls  = { 'False Positive':'fp', 'True Positive':'tp' }[v.aiConfirm] || 'nr';
    const aiIcon = { 'False Positive':'fa-robot', 'True Positive':'fa-bug' }[v.aiConfirm] || 'fa-clock';
    const aiBadge = `<span class="badge-ai-confirm ${aiCls}"><i class="fa-solid ${esc(aiIcon)}"></i>${esc(v.aiConfirm || 'Not Reviewed')}</span>`;

    // Clickable cells → field popup
    const preview = (str, max = 38) => esc(String(str).slice(0, max)) + (String(str).length > max ? '…' : '');

    const riskCell  = `<span class="cell-clickable" onclick="openFieldPopup(${v.id},'risk')">${preview(v.risk)}</span>`;
    const causeCell = `<span class="cell-clickable" onclick="openFieldPopup(${v.id},'cause')">${preview(v.cause)}</span>`;
    const recCell   = `<span class="cell-clickable" onclick="openFieldPopup(${v.id},'recommendation')">${preview(v.recommendation)}</span>`;
    const pathsCell = v.paths.length
      ? `<span class="cell-clickable" onclick="openFieldPopup(${v.id},'paths')"><i class="fa-solid fa-code-branch" style="font-size:.7rem;margin-right:3px"></i>${v.paths.length} path${v.paths.length > 1 ? 's' : ''}</span>`
      : `<span style="color:var(--gray-400);font-size:.8rem">—</span>`;

    // Snippet
    const snippet = v.snippet
      ? `<div class="snippet-wrap" title="View full snippet" onclick="showSnippet(${v.id})">${esc(v.snippet.slice(0, 52))}${v.snippet.length > 52 ? '…' : ''}</div>`
      : `<span style="color:var(--gray-400)">—</span>`;

    // Actions
    const actions = `
      <div class="action-btns">
        <button class="action-btn edit" title="Edit" onclick="openEditModal(${v.id})"><i class="fa-solid fa-pen"></i></button>
        <button class="action-btn del"  title="Delete" onclick="deleteVuln(${v.id})"><i class="fa-solid fa-trash"></i></button>
        <button class="action-btn ai"   title="Ask AI Analyst" onclick="openAIModal(${v.id})"><i class="fa-solid fa-robot"></i></button>
      </div>`;

    tr.innerHTML = `
      <td>${idx + 1}</td>
      <td><strong style="font-size:.83rem">${esc(v.name)}</strong></td>
      <td>${riskCell}</td>
      <td>${causeCell}</td>
      <td>${recCell}</td>
      <td>${esc(v.language)}</td>
      <td>${esc(String(v.line || '—'))}</td>
      <td>${pathsCell}</td>
      <td>${statusBadge}</td>
      <td>${aiBadge}</td>
      <td>${sevBadge}</td>
      <td>${snippet}</td>
      <td>${actions}</td>
    `;
    tbody.appendChild(tr);
  });
}

function filterTable() {
  const search = document.getElementById('tableSearch').value.trim().toLowerCase();
  const sevF   = document.getElementById('filterSeverity').value;
  const statF  = document.getElementById('filterStatus').value;
  state.filtered = state.rawData.filter(v => {
    const m = !search || [v.name, v.cause, v.language, v.risk].some(s => s.toLowerCase().includes(search));
    return m && (!sevF || v.severity === sevF) && (!statF || v.status === statF);
  });
  renderTable();
}

function showSnippet(id) {
  const v = state.rawData.find(x => x.id === id);
  if (!v) return;
  Swal.fire({
    title: 'Code Snippet',
    html: `<pre style="text-align:left;background:#1e293b;color:#a8d8a8;padding:16px;border-radius:8px;font-size:.82rem;overflow:auto;max-height:320px;white-space:pre-wrap;margin:0">${esc(v.snippet || 'No snippet available.')}</pre>`,
    showCloseButton: true, confirmButtonText: 'Close', width: 640,
  });
}

function deleteVuln(id) {
  Swal.fire({ title:'Delete finding?', text:'This cannot be undone.', icon:'warning', showCancelButton:true, confirmButtonText:'Yes, delete', confirmButtonColor:'#e74c3c', cancelButtonText:'Cancel' })
    .then(r => {
      if (r.isConfirmed) {
        state.rawData = state.rawData.filter(v => v.id !== id);
        filterTable(); updateAllStats();
        requestAnimationFrame(renderCharts);
        showToast('success', 'Finding removed.');
      }
    });
}

/* ════════════════════════════════════════════════════════════════
   EDIT MODAL  +  AI CONFIRMATION SELECTOR
════════════════════════════════════════════════════════════════ */
function openEditModal(id) {
  const v = state.rawData.find(x => x.id === id);
  if (!v) return;
  document.getElementById('editIndex').value     = id;
  document.getElementById('editName').value      = v.name;
  document.getElementById('editRisk').value      = v.risk;
  document.getElementById('editSeverity').value  = v.severity;
  document.getElementById('editStatus').value    = v.status;
  document.getElementById('editRec').value       = v.recommendation;
  setAIConfirm(v.aiConfirm || 'Not Reviewed');
  document.getElementById('editModal').classList.add('active');
  document.getElementById('editModalBackdrop').classList.add('active');
}
function closeEditModal() {
  document.getElementById('editModal').classList.remove('active');
  document.getElementById('editModalBackdrop').classList.remove('active');
}

/** Toggle AI Confirmation button group — TP / FP / Not Reviewed */
function setAIConfirm(val) {
  document.getElementById('editAIConfirm').value = val;
  document.querySelectorAll('#aiConfirmSelector .ai-confirm-btn').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.val === val);
  });
}

function saveEdit() {
  const id  = parseInt(document.getElementById('editIndex').value, 10);
  const idx = state.rawData.findIndex(v => v.id === id);
  if (idx === -1) return;
  const name      = document.getElementById('editName').value.trim().slice(0, 200);
  const risk      = document.getElementById('editRisk').value.trim().slice(0, 600);
  const rec       = document.getElementById('editRec').value.trim().slice(0, 800);
  const sev       = document.getElementById('editSeverity').value;
  const stat      = document.getElementById('editStatus').value;
  const aiConfirm = document.getElementById('editAIConfirm').value;
  if (!name) { showToast('warning', 'Name cannot be empty.'); return; }
  state.rawData[idx] = { ...state.rawData[idx], name, risk, recommendation: rec, severity: sev, status: stat, aiConfirm };
  filterTable(); updateAllStats();
  requestAnimationFrame(renderCharts);
  closeEditModal();
  showToast('success', 'Vulnerability updated.');
}

document.getElementById('editModalBackdrop').addEventListener('click', closeEditModal);

/* ════════════════════════════════════════════════════════════════
   GLOBAL AI ASSISTANT  (Navbar brain icon)
════════════════════════════════════════════════════════════════ */
const globalAIModal    = document.getElementById('globalAIModal');
const globalAIBackdrop = document.getElementById('globalAIBackdrop');
const globalAIMessages = document.getElementById('globalAIMessages');
const globalAIWelcome  = document.getElementById('globalAIWelcome');

function openGlobalAI() {
  globalAIModal.classList.add('active');
  globalAIBackdrop.classList.add('active');
  document.getElementById('globalAIInput').focus();
}
function closeGlobalAI() {
  globalAIModal.classList.remove('active');
  globalAIBackdrop.classList.remove('active');
}
function injectGlobalSuggestion(text) {
  document.getElementById('globalAIInput').value = text;
  sendGlobalAIMessage();
}
async function sendGlobalAIMessage() {
  const inputEl = document.getElementById('globalAIInput');
  const text    = inputEl.value.trim();
  if (!text) return;
  if (text.length > 2000) { showToast('warning', 'Message too long (max 2000 chars).'); return; }
  inputEl.value = '';

  // Switch welcome screen → chat
  if (globalAIWelcome.style.display !== 'none') {
    globalAIWelcome.style.display = 'none';
    globalAIMessages.style.display = 'flex';
  }
  appendChatMsg(globalAIMessages, 'user', text);
  state.globalAIMessages.push({ role:'user', content:text });
  appendChatMsg(globalAIMessages, 'ai', 'typing');

  const sys = `You are a highly knowledgeable cybersecurity assistant embedded in the FPDetect security dashboard.
You help security engineers understand vulnerabilities, SAST findings, OWASP issues, and best practices.
Current context: App "${state.appName || 'none'}", ${state.rawData.length} findings loaded.
Be concise, practical, and reference OWASP/CWE identifiers where relevant.`;

  try {
    const reply = await callClaude(state.globalAIMessages, sys);
    removeTyping(globalAIMessages);
    appendChatMsg(globalAIMessages, 'ai', reply);
    state.globalAIMessages.push({ role:'assistant', content:reply });
  } catch {
    removeTyping(globalAIMessages);
    appendChatMsg(globalAIMessages, 'ai', '⚠️ AI service unavailable. Please try again.');
  }
}
function handleGlobalAIKey(e) { if (e.key==='Enter'&&!e.shiftKey){e.preventDefault();sendGlobalAIMessage();} }

/* ════════════════════════════════════════════════════════════════
   PER-VULNERABILITY AI CHAT
════════════════════════════════════════════════════════════════ */
function openAIModal(id) {
  const v = state.rawData.find(x => x.id === id);
  if (!v) return;
  state.currentAIIndex = id;
  state.aiMessages     = [];
  document.getElementById('aiVulnName').textContent = v.name;

  // Context pill — safe escaping
  const ctx = document.getElementById('aiVulnContext');
  ctx.innerHTML = `<strong>${esc(v.name)}</strong> &nbsp;·&nbsp;
    <span class="badge-sev badge-${esc(v.severity)}" style="font-size:.7rem">${esc(v.severity)}</span> &nbsp;·&nbsp;
    ${esc(v.language)} &nbsp;·&nbsp; Line&nbsp;${esc(String(v.line||'—'))} &nbsp;·&nbsp; <em>${esc(v.status)}</em>`;

  const msgs = document.getElementById('aiMessages');
  msgs.innerHTML = '';
  appendChatMsg(msgs, 'ai', 'typing');

  const opening = `You are an expert application security analyst. Analyse this Checkmarx finding:

Vulnerability: ${v.name}
Severity:      ${v.severity}
Language:      ${v.language}
Line:          ${v.line}
Cause:         ${v.cause}
Risk:          ${v.risk}
Snippet:
${v.snippet || '(none)'}
Paths: ${v.paths.join(', ') || '—'}
Current status: ${v.status}

Provide:
1. Verdict: TRUE POSITIVE or FALSE POSITIVE (with confidence %)
2. Reasoning (2-3 sentences)
3. Recommended fix for the developer
4. Estimated CVSS score

Be concise and actionable.`;

  callClaude(
    [{ role:'user', content:opening }],
    'You are an expert cybersecurity analyst specialised in triaging Checkmarx SAST/SCA findings. Be precise, reference specific code context, and always clearly state TP or FP in your verdict.'
  ).then(reply => {
    removeTyping(msgs);
    appendChatMsg(msgs, 'ai', reply);
    state.aiMessages.push({ role:'user', content:opening }, { role:'assistant', content:reply });
  }).catch(() => {
    removeTyping(msgs);
    appendChatMsg(msgs, 'ai', '⚠️ Unable to reach the AI service. Check your network and try again.');
  });

  document.getElementById('aiModalBackdrop').classList.add('active');
  document.getElementById('aiChatModal').classList.add('active');
  document.getElementById('aiUserInput').value = '';
  document.getElementById('aiUserInput').focus();
}
function closeAIModal() {
  document.getElementById('aiChatModal').classList.remove('active');
  document.getElementById('aiModalBackdrop').classList.remove('active');
}
document.getElementById('aiModalBackdrop').addEventListener('click', closeAIModal);

async function sendAIMessage() {
  const inputEl = document.getElementById('aiUserInput');
  const text    = inputEl.value.trim();
  if (!text) return;
  if (text.length > 2000) { showToast('warning', 'Message too long.'); return; }
  inputEl.value = '';
  const msgs = document.getElementById('aiMessages');
  appendChatMsg(msgs, 'user', text);
  state.aiMessages.push({ role:'user', content:text });
  appendChatMsg(msgs, 'ai', 'typing');
  try {
    const reply = await callClaude(state.aiMessages, 'You are an expert cybersecurity analyst. Be precise and reference specific code context. Always state TP or FP when giving a verdict.');
    removeTyping(msgs);
    appendChatMsg(msgs, 'ai', reply);
    state.aiMessages.push({ role:'assistant', content:reply });
  } catch {
    removeTyping(msgs);
    appendChatMsg(msgs, 'ai', '⚠️ AI service unavailable. Please try again.');
  }
}
function handleAIChatKey(e) { if (e.key==='Enter'&&!e.shiftKey){e.preventDefault();sendAIMessage();} }

/* ════════════════════════════════════════════════════════════════
   ANTHROPIC API  (shared by both chats)
════════════════════════════════════════════════════════════════ */
async function callClaude(messages, system) {
  const res = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ model:'claude-sonnet-4-20250514', max_tokens:1000, system, messages }),
  });
  if (!res.ok) { const e = await res.json().catch(()=>({})); throw new Error(e.error?.message || `HTTP ${res.status}`); }
  const data = await res.json();
  return (data.content||[]).filter(b=>b.type==='text').map(b=>b.text).join('\n').trim() || '(no response)';
}

/* ════════════════════════════════════════════════════════════════
   CHAT UI HELPERS
════════════════════════════════════════════════════════════════ */
function appendChatMsg(container, role, content) {
  const isAI = role === 'ai';
  const wrap = document.createElement('div');
  wrap.className = `chat-msg ${role}`;
  wrap.dataset.typing = content === 'typing' ? '1' : '0';

  const av = document.createElement('div');
  av.className = `msg-avatar ${isAI ? 'ai-avatar' : 'user-avatar'}`;
  av.innerHTML = isAI ? '<i class="fa-solid fa-robot"></i>' : '<i class="fa-solid fa-user"></i>';

  const bub = document.createElement('div');
  bub.className = 'msg-bubble';
  bub.innerHTML = content === 'typing'
    ? '<div class="typing-dots"><span class="typing-dot"></span><span class="typing-dot"></span><span class="typing-dot"></span></div>'
    : renderAIText(content);

  wrap.appendChild(av);
  wrap.appendChild(bub);
  container.appendChild(wrap);
  container.scrollTop = container.scrollHeight;
}

function removeTyping(container) {
  const t = container.querySelector('[data-typing="1"]');
  if (t) t.remove();
}

function renderAIText(text) {
  let s = esc(text);
  s = s.replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>');
  s = s.replace(/`([^`]+)`/g, '<code>$1</code>');
  s = s.replace(/\b(TRUE POSITIVE)\b/g, '<span class="verdict-chip verdict-tp"><i class="fa-solid fa-bug"></i> TRUE POSITIVE</span>');
  s = s.replace(/\b(FALSE POSITIVE)\b/g, '<span class="verdict-chip verdict-fp"><i class="fa-solid fa-robot"></i> FALSE POSITIVE</span>');
  s = s.replace(/\n/g, '<br>');
  return s;
}

/* ════════════════════════════════════════════════════════════════
   EXPORT CSV
════════════════════════════════════════════════════════════════ */
const CSV_HEADERS = ['ID','Name','Severity','Status','AI Confirmation','Language','Line','Risk','Cause','Recommendation','Snippet','Paths'];

function getExportData() {
  const all = document.getElementById('expAll').checked;
  const fp  = document.getElementById('expFP').checked;
  const tp  = document.getElementById('expTP').checked;
  if (all) return state.rawData;
  return state.rawData.filter(v => (fp && v.status==='False Positive') || (tp && v.status==='True Positive'));
}
function buildCSV(data) {
  const e = v => `"${String(v??'').replace(/"/g,'""')}"`;
  return [CSV_HEADERS.join(','),
    ...data.map((v,i) => [i+1,e(v.name),e(v.severity),e(v.status),e(v.aiConfirm||'Not Reviewed'),
      e(v.language),v.line,e(v.risk),e(v.cause),e(v.recommendation),e(v.snippet),e(v.paths.join(' | '))].join(','))
  ].join('\r\n');
}
function exportCSV() {
  const data = getExportData();
  if (!data.length) { showToast('info','No findings to export with selected filters.'); return; }
  const blob = new Blob([buildCSV(data)], { type:'text/csv;charset=utf-8;' });
  const url  = URL.createObjectURL(blob);
  const a    = document.createElement('a');
  const fn   = `fp_report_${(state.appName||'results').replace(/[^a-z0-9]/gi,'_')}_${Date.now()}.csv`;
  a.href = url; a.download = fn; a.style.display = 'none';
  document.body.appendChild(a); a.click(); document.body.removeChild(a);
  URL.revokeObjectURL(url);
  showToast('success', `Exported ${data.length} findings as <b>${esc(fn)}</b>`);
}
function updateExportPreview() {
  const preview = document.getElementById('exportPreviewContent');
  const data    = getExportData().slice(0, 3);
  preview.textContent = data.length ? buildCSV(data) : 'No data loaded.';
}
['expAll','expFP','expTP'].forEach(id => document.getElementById(id)?.addEventListener('change', updateExportPreview));

/* ════════════════════════════════════════════════════════════════
   TOASTS
════════════════════════════════════════════════════════════════ */
const Toast = Swal.mixin({
  toast:true, position:'top-end', showConfirmButton:false, timer:3500, timerProgressBar:true,
  didOpen: t => { t.addEventListener('mouseenter',Swal.stopTimer); t.addEventListener('mouseleave',Swal.resumeTimer); },
});
function showToast(icon, html) { Toast.fire({ icon, html }); }

/* ════════════════════════════════════════════════════════════════
   KEYBOARD SHORTCUTS
════════════════════════════════════════════════════════════════ */
document.addEventListener('keydown', e => {
  if (e.key === 'Escape') {
    closeAIModal();
    closeEditModal();
    closeFieldModal();
    closeGlobalAI();
  }
});
