/* VulnScan IP front-end. Vanilla JS, no dependencies.
   SECURITY: everything that comes from logs is attacker-controlled. It is only ever
   inserted with textContent / createTextNode (never innerHTML). */
'use strict';
(() => {
  // ================================================================ helpers
  const nativeReplace = Element.prototype.replaceChildren;
  Element.prototype.replaceChildren = function (...kids) {
    return nativeReplace.apply(this, kids.flat(Infinity).filter(k => k != null && k !== false));
  };
  const $ = (q, el = document) => el.querySelector(q);
  const $$ = (q, el = document) => [...el.querySelectorAll(q)];
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    if (attrs) for (const [k, v] of Object.entries(attrs)) {
      if (v == null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = v;
      else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
      else if (k === 'dataset') Object.assign(el.dataset, v);
      else el.setAttribute(k, v === true ? '' : String(v));
    }
    for (const kid of kids.flat(Infinity)) {
      if (kid == null || kid === false) continue;
      el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }
  const NS = 'http://www.w3.org/2000/svg';
  function s(tag, attrs, ...kids) {
    const el = document.createElementNS(NS, tag);
    if (attrs) for (const [k, v] of Object.entries(attrs)) {
      if (v == null || v === false) continue;
      if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
      else if (k === 'text') el.textContent = v;
      else el.setAttribute(k, String(v));
    }
    for (const kid of kids.flat(Infinity)) {
      if (kid == null || kid === false) continue;
      el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }
  const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  const pad = n => String(n).padStart(2, '0');
  const fmtN = n => (n ?? 0).toLocaleString('en-US');
  const cap = t => t ? t[0].toUpperCase() + t.slice(1) : '';
  function fmtT(ts, date) {
    if (ts == null) return '?';
    const d = new Date(ts * 1000);
    const t = `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`;
    return date ? `${MON[d.getUTCMonth()]} ${d.getUTCDate()} ${t}` : t;
  }
  const fmtTs = ts => fmtT(ts, S.result?.stats?.multi_day);
  function fmtDate(ts) { const d = new Date(ts * 1000); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`; }
  function fmtDur(sec) {
    if (sec == null || isNaN(sec)) return '?';
    sec = Math.max(0, Math.round(sec));
    if (sec < 60) return `${sec} s`;
    if (sec < 3600) { const m = Math.floor(sec / 60), r = sec % 60; return r ? `${m} min ${r} s` : `${m} min`; }
    const hh = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60);
    return sec < 86400 ? `${hh} h ${m} min` : `${Math.floor(sec / 86400)} d ${hh % 24} h`;
  }
  function fmtDurShort(sec) {
    sec = Math.max(0, Math.round(sec));
    if (sec < 60) return `${sec}s`;
    if (sec < 3600) return `${Math.floor(sec / 60)}m ${pad(sec % 60)}s`;
    if (sec < 86400) return `${Math.floor(sec / 3600)}h ${pad(Math.floor((sec % 3600) / 60))}m`;
    return `${Math.floor(sec / 86400)}d ${Math.floor((sec % 86400) / 3600)}h`;
  }
  function fmtBytes(b) {
    if (b == null) return '?';
    const u = ['B', 'KB', 'MB', 'GB']; let i = 0;
    while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
    return `${b.toFixed(i && b < 10 ? 1 : 0)} ${u[i]}`;
  }
  const SEV_RANK = { normal: -1, info: 0, low: 1, medium: 2, high: 3, critical: 4 };
  const sevChip = (sev, label) => h('span', { class: `sev ${sev || 'info'}` }, h('i'), label || cap(sev || 'info'));
  const cssVar = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
  const sevColor = sev => cssVar(`--sev-${sev === 'info' ? 'info' : sev}`) || '#888';
  const isTestNet = ip => /^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)/.test(ip) || ip.toLowerCase().startsWith('2001:db8:');
  function debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }
  function toast(msg, err) {
    $$('.toast').forEach(t => t.remove());
    const t = h('div', { class: 'toast' + (err ? ' err' : ''), role: 'status' }, msg);
    document.body.append(t);
    setTimeout(() => t.remove(), err ? 6000 : 2600);
  }
  async function copy(text) {
    try { await navigator.clipboard.writeText(text); toast('Copied to clipboard'); }
    catch { const ta = h('textarea', {}, text); document.body.append(ta); ta.select(); document.execCommand('copy'); ta.remove(); toast('Copied'); }
  }
  const copyBtn = (text, label = 'Copy') => h('button', { class: 'copy', type: 'button', onclick: e => { e.stopPropagation(); copy(text); } }, label);
  async function api(path, opts = {}) {
    const r = await fetch(path, opts);
    const ct = r.headers.get('content-type') || '';
    const data = ct.includes('json') ? await r.json() : await r.text();
    if (!r.ok) {
      const d = data && data.detail;
      throw new Error(typeof d === 'string' ? d : (d ? JSON.stringify(d) : `HTTP ${r.status}`));
    }
    return data;
  }
  const store = {
    get(k, d) { try { const v = localStorage.getItem(k); return v == null ? d : JSON.parse(v); } catch { return d; } },
    set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch { /* private mode */ } },
  };

  // ================================================================ state
  const S = {
    result: null, files: [], filters: { t0: null, t1: null, minSev: 'all', q: '', stage: null },
    evPage: 0, ipSort: 'score', detSort: 'time', aiStatus: null, aiCtl: null, askCtl: null, library: null,
    aiText: '', activeCol: null,
  };

  // ================================================================ theme + tabs
  function setTheme(t) {
    document.documentElement.dataset.theme = t;
    store.set('vs.theme', t);
    if (S.result) redrawCharts();
  }
  setTheme(store.get('vs.theme', 'dark'));
  $('#themeBtn').addEventListener('click', () => setTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'));

  function showView(name) {
    $$('[data-view-panel]').forEach(p => { p.hidden = p.dataset.viewPanel !== name; });
    $$('.tab').forEach(t => t.setAttribute('aria-selected', String(t.dataset.view === name)));
    if (name === 'library') renderLibrary();
    if (name === 'history') renderHistory();
    if (name === 'api') renderApiDocs();
    if (name === 'analyze' && S.result) requestAnimationFrame(redrawCharts);
  }
  $$('.tab').forEach(t => t.addEventListener('click', () => {
    const v = t.dataset.view;
    if (v === 'analyze') { location.hash = S.result ? `#/scan/${S.result.meta.scan_id}` : '#/'; }
    else location.hash = `#/${v}`;
  }));
  function route() {
    const m = location.hash.match(/^#\/(scan)\/([A-Za-z0-9_-]{8,40})$/);
    if (m) {
      showView('analyze');
      if (!S.result || S.result.meta.scan_id !== m[2]) loadScan(m[2]);
      return;
    }
    const v = (location.hash.match(/^#\/(library|history|api)$/) || [])[1];
    showView(v || 'analyze');
  }
  window.addEventListener('hashchange', route);

  // ================================================================ status pills
  async function pollSystem() {
    if (document.hidden) return;
    try {
      const d = await api('/api/system');
      const used = d.mem_total ? Math.round(100 * (1 - d.mem_available / d.mem_total)) : null;
      const parts = [];
      if (d.temp_c != null) parts.push(`${d.temp_c.toFixed(0)}°C`);
      if (d.cpu_percent != null) parts.push(`CPU ${Math.round(d.cpu_percent)}%`);
      if (used != null) parts.push(`RAM ${used}%`);
      $('#piText').textContent = `Pi 5 · ${parts.join(' · ')}`;
      const dot = $('#piPill .dot');
      dot.className = 'dot ' + (d.temp_c >= 80 ? 'bad' : d.temp_c >= 70 ? 'warn' : 'good');
      $('#piPill').title = `${d.model}\nLoad ${d.load.join(' / ')} · ${d.cores} cores · up ${fmtDur(d.uptime_s)}\n` +
        `Performance mode: ${d.perf_mode ? 'ON (camera + extra services off)' : 'off'}`;
    } catch { $('#piText').textContent = 'Pi 5 · offline'; }
  }
  async function pollAI() {
    try {
      const a = await api('/api/ai/status');
      S.aiStatus = a;
      $('#aiName').textContent = a.model;
      const dot = $('#aiPill .dot');
      dot.className = 'dot ' + (!a.online || !a.installed ? 'bad' : a.busy ? 'warn pulse' : 'good');
      $('#aiPill').title = a.cloud
        ? `${a.model} (${a.model_id}) · ${a.parameters || ''}\n${a.device}` + (a.fallback?.enabled ? `\nFalls back to ${a.fallback.model} on the Pi (${a.fallback.online ? 'ready' : 'offline'})` : '')
        : a.online
        ? `${a.model} · ${a.parameters || ''} ${a.quantization || ''} · ${a.size_mb || '?'} MB\n${a.loaded ? 'Loaded in RAM' : 'Loads on first use (~10 s)'} · ${a.device}`
        : 'Local AI engine offline';
      const note = $('#privacyNote');
      if (note) note.textContent = a.cloud
        ? `Logs are analysed on this Raspberry Pi. Only the detection facts (IPs, times, accounts, attack names) are sent to ${a.model} on Groq's cloud to write the AI summary; raw logs never leave the Pi. Results are kept for 30 days and listed only in your browser.`
        : 'Logs are analysed on this Raspberry Pi and never sent to a third party. The AI model runs locally. Results are kept for 30 days and listed only in your browser.';
      renderAIModelBox();
    } catch { $('#aiName').textContent = 'offline'; }
  }
  setInterval(pollSystem, 5000);
  setInterval(pollAI, 20000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) { pollSystem(); pollAI(); } });

  // ================================================================ upload
  const drop = $('#drop'), fileInput = $('#fileInput'), paste = $('#pasteBox');
  $('#autoAi').checked = store.get('vs.autoAi', true);
  $('#autoAi').addEventListener('change', e => store.set('vs.autoAi', e.target.checked));
  drop.addEventListener('click', () => fileInput.click());
  drop.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fileInput.click(); } });
  ['dragenter', 'dragover'].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add('over'); }));
  ['dragleave', 'drop'].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove('over'); }));
  drop.addEventListener('drop', e => addFiles(e.dataTransfer.files));
  fileInput.addEventListener('change', () => { addFiles(fileInput.files); fileInput.value = ''; });
  $('#pasteBtn').addEventListener('click', () => { paste.hidden = !paste.hidden; if (!paste.hidden) paste.focus(); updateScanBtn(); });
  paste.addEventListener('input', updateScanBtn);
  $('#scanBtn').addEventListener('click', startScan);
  function addFiles(list) {
    for (const f of list) if (!S.files.some(x => x.name === f.name && x.size === f.size)) S.files.push(f);
    renderFileList(); updateScanBtn();
  }
  function renderFileList() {
    const total = S.files.reduce((a, f) => a + f.size, 0);
    $('#fileList').replaceChildren(...S.files.map((f, i) => h('div', { class: 'file' },
      h('span', { class: 'nm', title: f.name }, f.name), h('span', { class: 'sz' }, fmtBytes(f.size)),
      h('button', { class: 'copy', type: 'button', 'aria-label': `Remove ${f.name}`, onclick: () => { S.files.splice(i, 1); renderFileList(); updateScanBtn(); } }, 'Remove'))),
      S.files.length > 1 ? h('div', { class: 'small muted' }, `${S.files.length} files · ${fmtBytes(total)}`) : null);
    if (total > 100 * 2 ** 20) toast('Over 100 MB: compress the logs (gzip/zip) - compressed size is what counts.', true);
  }
  function updateScanBtn() { $('#scanBtn').disabled = !S.files.length && !(paste.value.trim() && !paste.hidden); }

  function setProgress(stage, pct, stat) {
    $('#progress').hidden = false;
    $('#pStage').textContent = stage;
    const bar = $('#pBar');
    bar.classList.toggle('indet', pct == null);
    bar.firstElementChild.style.width = pct == null ? '' : `${Math.max(2, Math.min(100, pct))}%`;
    $('#pStat').textContent = stat || '';
  }
  function busy(on) { $('#scanBtn').disabled = on; if (!on) updateScanBtn(); }

  function startScan() {
    const fd = new FormData();
    S.files.forEach(f => fd.append('files', f, f.name));
    if (!paste.hidden && paste.value.trim()) fd.append('text', paste.value);
    busy(true);
    setProgress('Uploading...', 0);
    const xhr = new XMLHttpRequest();
    xhr.open('POST', `/api/scan?wait=false&warmup=${$('#autoAi').checked ? 1 : 0}`);
    xhr.upload.onprogress = e => { if (e.lengthComputable) setProgress('Uploading...', 100 * e.loaded / e.total, `${fmtBytes(e.loaded)} of ${fmtBytes(e.total)}`); };
    xhr.onload = () => {
      let d = {};
      try { d = JSON.parse(xhr.responseText); } catch { /* not json */ }
      if (xhr.status === 200 || xhr.status === 202) pollScan(d.scan_id);
      else { busy(false); $('#progress').hidden = true; toast(d.detail || `Upload failed (HTTP ${xhr.status})`, true); }
    };
    xhr.onerror = () => { busy(false); $('#progress').hidden = true; toast('Network error while uploading', true); };
    xhr.send(fd);
  }
  async function pollScan(id) {
    const labels = { queued: 'Waiting for the Pi...', parsing: 'Parsing & normalizing logs...', correlating: 'Correlating attacks...', saving: 'Saving results...', done: 'Done' };
    for (;;) {
      let st;
      try { st = await api(`/api/scans/${id}/status`); } catch (e) { busy(false); toast(e.message, true); return; }
      if (st.status === 'error') { busy(false); $('#progress').hidden = true; toast(st.error || 'Analysis failed', true); return; }
      if (st.status === 'done') break;
      const p = st.progress || {};
      setProgress(labels[p.stage] || 'Analyzing...', p.percent,
        `${fmtN(p.lines)} lines · ${fmtN(p.events)} events · ${fmtBytes(p.bytes)}${p.total_bytes ? ' of ' + fmtBytes(p.total_bytes) : ''} · ${p.elapsed}s`);
      await new Promise(r => setTimeout(r, 450));
    }
    setProgress('Done', 100);
    await loadScan(id, true);
    busy(false);
    $('#progress').hidden = true;
    S.files = []; renderFileList(); paste.value = ''; updateScanBtn();
  }

  // ================================================================ load + history
  async function loadScan(id, fresh) {
    try {
      const r = await api(`/api/scans/${id}`);
      S.result = r;
      S.filters = { t0: null, t1: null, minSev: 'all', q: '', stage: null };
      S.evPage = 0; S.aiText = r.ai?.summary || '';
      remember(r);
      if (location.hash !== `#/scan/${id}`) history.replaceState(null, '', `#/scan/${id}`);
      renderResults();
      if (fresh && $('#autoAi').checked && !r.ai && S.aiStatus?.online && S.aiStatus?.installed && !S.aiStatus?.busy) generateSummary();
    } catch (e) {
      toast(`Could not load scan: ${e.message}`, true);
      if (!S.result) history.replaceState(null, '', '#/');
    }
  }
  function remember(r) {
    const list = store.get('vs.history', []).filter(x => x.id !== r.meta.scan_id);
    list.unshift({ id: r.meta.scan_id, name: r.meta.name, created: r.meta.created, score: r.risk.score, level: r.risk.level,
      verdict: r.risk.verdict, detections: r.detections.length });
    store.set('vs.history', list.slice(0, 60));
  }

  // ================================================================ filtering
  function overlaps(a, b) {
    const f = S.filters;
    if (f.t0 == null) return true;
    if (a == null) return false;
    return (b ?? a) >= f.t0 && a <= f.t1;
  }
  const qmatch = (...vals) => {
    const q = S.filters.q.trim().toLowerCase();
    if (!q) return true;
    return vals.some(v => v != null && String(Array.isArray(v) ? v.join(' ') : v).toLowerCase().includes(q));
  };
  const sevOk = sev => S.filters.minSev === 'all' || SEV_RANK[sev] >= SEV_RANK[S.filters.minSev];
  const detOk = d => sevOk(d.severity) && (!S.filters.stage || d.stage === S.filters.stage) && overlaps(d.first_seen, d.last_seen)
    && qmatch(d.name, d.summary, d.attackers, d.victims, d.users, d.id, d.type);
  const ipOk = i => (S.filters.minSev === 'all' || SEV_RANK[i.level] >= SEV_RANK[S.filters.minSev])
    && overlaps(i.first_seen, i.last_seen) && qmatch(i.ip, i.verdict, i.attacks, i.roles, i.hostname, i.users)
    && (!S.filters.stage || i.detections.some(id => S.result.detections.find(d => d.id === id)?.stage === S.filters.stage));
  const evOk = e => sevOk(e.sev) && (S.filters.t0 == null || (e.ts != null && e.ts >= S.filters.t0 && e.ts <= S.filters.t1))
    && qmatch(e.raw, e.src, e.dst, e.user, e.sig);

  // ================================================================ results
  function renderResults() {
    const r = S.result;
    $('#uploader').hidden = true;
    const root = $('#results');
    root.hidden = false;
    const st = r.stats;
    const head = h('div', { class: 'rhead' },
      h('div', { style: 'min-width:0' }, h('h1', { title: r.meta.name }, r.meta.name),
        h('div', { class: 'meta' }, `Analysed ${fmtDate(r.meta.created)} · ${fmtN(st.lines)} lines in ${(r.duration_ms / 1000).toFixed(1)} s · scan ${r.meta.scan_id}`)),
      h('div', { class: 'right' },
        h('button', { class: 'btn sm', onclick: () => { location.hash = '#/'; S.result = null; $('#results').hidden = true; $('#uploader').hidden = false; window.scrollTo({ top: 0 }); } }, '+ New scan'),
        h('a', { class: 'btn sm primary', href: `/api/scans/${r.meta.scan_id}/report.html`, target: '_blank', rel: 'noopener' }, 'Report (print / PDF)'),
        h('a', { class: 'btn sm', href: `/api/scans/${r.meta.scan_id}/report.md?download=1` }, 'Markdown'),
        h('a', { class: 'btn sm', href: `/api/scans/${r.meta.scan_id}/iocs.csv` }, 'IOCs CSV'),
        h('a', { class: 'btn sm', href: `/api/scans/${r.meta.scan_id}/ips.csv` }, 'IPs CSV'),
        h('a', { class: 'btn sm ghost', href: `/api/scans/${r.meta.scan_id}/result.json` }, 'JSON'),
        h('button', { class: 'btn sm ghost', title: 'Copy a shareable link to this result', onclick: () => copy(location.href) }, 'Share link')));
    const filters = buildFilters();
    const warn = r.warnings?.length ? h('div', { class: 'warnbox' }, ...r.warnings.map(w => h('div', {}, '⚠ ', w))) : null;
    root.replaceChildren(...[head, filters, warn,
      buildKpis(),
      h('div', { class: 'sec-title' }, 'Kill chain'), h('div', { class: 'card' }, h('div', { class: 'chain', id: 'chain' })),
      h('div', { class: 'sec-title' }, 'Timeline'),
      buildTimelineCard(), h('div', { style: 'height:16px' }), buildSwimCard(),
      h('div', { class: 'sec-title' }, 'What happened'),
      h('div', { class: 'grid g2 top' }, buildStoryCard(), buildAICard()),
      h('div', { class: 'sec-title' }, 'Detected attacks'), buildDetCard(),
      h('div', { class: 'sec-title' }, 'IP intelligence'),
      h('div', { class: 'grid g2b top' }, buildTopIPsCard(), buildIOCCard()), h('div', { style: 'height:16px' }), buildIPTableCard(),
      h('div', { class: 'sec-title' }, 'Response'), buildRecsCard(),
      h('div', { class: 'sec-title' }, 'Evidence'), buildEvidenceCard(),
      h('div', { class: 'sec-title' }, 'Inputs'), buildInputsCard()].filter(Boolean));
    renderFiltered();
    renderAIModelBox();
    paintAI(S.aiText, false);
    const st0 = r.ai?.stats;
    if (st0) $('#aiStats').textContent = `Saved summary · ${r.ai.model}${st0.engine ? ' · ' + st0.engine : ''}`
      + (st0.thinking ? (st0.reasoning_effort ? ` · reasoning: ${st0.reasoning_effort}` : ' · deep thinking') : '')
      + ` · ${st0.tokens} tokens` + (st0.tokens_per_s != null ? ` at ${st0.tokens_per_s} tok/s` : '')
      + (st0.reasoning_tokens ? ` (incl. ${st0.reasoning_tokens} reasoning)` : '')
      + (st0.draft_accept_pct != null ? ` · MTP drafts accepted ${st0.draft_accept_pct}%` : '') + ` · total ${st0.total_s} s`;
    requestAnimationFrame(redrawCharts);
  }

  function buildFilters() {
    const sel = h('select', { id: 'fSev', 'aria-label': 'Minimum severity' },
      ...[['all', 'All severities'], ['low', 'Low and above'], ['medium', 'Medium and above'], ['high', 'High and above'], ['critical', 'Critical only']]
        .map(([v, t]) => h('option', { value: v }, t)));
    sel.value = S.filters.minSev;
    sel.addEventListener('change', () => { S.filters.minSev = sel.value; renderFiltered(); });
    const q = h('input', { id: 'fQ', type: 'search', placeholder: 'Filter: IP, user, attack, text...', value: S.filters.q, 'aria-label': 'Search' });
    q.addEventListener('input', debounce(() => { S.filters.q = q.value; renderFiltered(); }, 160));
    return h('div', { class: 'filters', id: 'filters' },
      h('label', { for: 'fSev' }, 'Severity'), sel, q,
      h('span', { id: 'fRange' }), h('span', { id: 'fStage' }),
      h('span', { class: 'count', id: 'fCount' }));
  }
  function renderFilterChips() {
    const f = S.filters;
    $('#fRange').replaceChildren(f.t0 != null ? h('span', { class: 'range-chip' }, `Time ${fmtTs(f.t0)} – ${fmtTs(f.t1)} UTC`,
      h('button', { 'aria-label': 'Clear time range', onclick: () => { f.t0 = f.t1 = null; renderFiltered(); } }, '×')) : h('span', { class: 'small muted' }, 'Drag on the timeline to zoom'));
    const stg = S.result.kill_chain.find(c => c.stage === f.stage);
    $('#fStage').replaceChildren(stg ? h('span', { class: 'range-chip' }, `Stage: ${stg.label}`,
      h('button', { 'aria-label': 'Clear stage', onclick: () => { f.stage = null; renderFiltered(); } }, '×')) : '');
  }
  function renderFiltered() {
    renderFilterChips();
    renderChain(); renderStory(); renderDets(); renderIPTable(); renderEvidence(); drawSwim(); drawTimeline(); drawTopIPs();
    const n = S.result.detections.filter(detOk).length;
    $('#fCount').textContent = `${n} of ${S.result.detections.length} detections shown`;
  }
  function redrawCharts() { if (!S.result || $('#results').hidden) return; drawTimeline(); drawSwim(); drawTopIPs(); }
  window.addEventListener('resize', debounce(redrawCharts, 150));

  // ---------------------------------------------------------------- KPIs
  function buildKpis() {
    const r = S.result, st = r.stats, sc = r.severity_counts;
    const risk = r.risk;
    const col = `var(--sev-${risk.level === 'info' ? 'info' : risk.level})`;
    const malicious = r.ips.filter(i => i.verdict.startsWith('Malicious'));
    const susp = r.ips.filter(i => i.verdict === 'Suspicious');
    const ext = r.ips.filter(i => i.class === 'external').length;
    const span = st.time_start ? st.time_end - st.time_start : null;
    const segs = ['critical', 'high', 'medium', 'low'].filter(k => sc[k]);
    const total = segs.reduce((a, k) => a + sc[k], 0) || 1;
    const riskTile = h('div', { class: 'tile risk', style: `--risk-color:${col}` },
      h('div', {}, h('div', { class: 'lbl' }, 'Risk score'), h('div', { class: 'hero-num' }, String(risk.score), h('small', {}, '/100'))),
      h('div', { style: 'min-width:0' }, sevChip(risk.level === 'info' ? 'info' : risk.level), h('div', { class: 'verdict' }, risk.verdict),
        h('div', { class: 'meter', role: 'meter', 'aria-valuenow': risk.score, 'aria-valuemin': 0, 'aria-valuemax': 100, 'aria-label': 'Risk score' },
          h('i', { style: `width:${risk.score}%` })),
        h('div', { class: 'hint' }, `${risk.stages_observed || 0}/11 kill-chain stages`)));
    const tile = (lbl, val, hint, extra) => h('div', { class: 'tile' }, h('div', { class: 'lbl' }, lbl), h('div', { class: 'val' }, val), extra || null, hint ? h('div', { class: 'hint', title: hint }, hint) : null);
    const detTile = tile('Detections', String(r.detections.length),
      segs.map(k => `${sc[k]} ${k}`).join(' · ') || 'none',
      segs.length ? h('div', { class: 'segbar', 'aria-hidden': 'true' }, ...segs.map(k => h('i', { style: `flex:${sc[k] / total};background:var(--sev-${k})` }))) : null);
    return h('div', {},
      h('div', { class: 'kpis' }, riskTile, detTile,
        tile('Malicious IPs', String(malicious.length), malicious[0] ? `top: ${malicious[0].ip}` + (susp.length ? ` · +${susp.length} suspicious` : '') : (susp.length ? `${susp.length} suspicious` : 'none')),
        tile('Unique IPs', fmtN(st.ip_total ?? r.ips.length), `${ext} external · ${r.ips.filter(i => i.class === 'internal').length} internal`),
        tile('Events analysed', fmtN(st.events), `${fmtN(st.suspicious_events)} suspicious · ${Object.keys(st.formats || {}).length} formats`),
        tile('Time span', span != null ? fmtDurShort(span) : 'n/a', st.time_start ? `${fmtT(st.time_start, true)} → ${fmtT(st.time_end, st.multi_day)} UTC` : 'no timestamps')),
      h('div', { class: 'headline' }, h('b', {}, 'Attack story: '), r.headline));
  }

  // ---------------------------------------------------------------- kill chain
  function renderChain() {
    const el = $('#chain'); if (!el) return;
    el.replaceChildren(...S.result.kill_chain.map((c, i) => {
      const on = c.observed;
      const st = h('div', {
        class: `stage ${on ? 'on' : 'off'}${S.filters.stage === c.stage ? ' active' : ''}`, style: on ? `--c:${sevColor(c.severity)}` : '',
        tabindex: on ? 0 : -1, role: on ? 'button' : null, title: on ? `${c.label} (${c.tactic}) · ${c.detections.join(', ')} · click to filter` : `${c.label}: not observed`,
      },
      h('div', { class: 'n' }, `${pad(i + 1)} · ${c.tactic}`), h('div', { class: 't' }, c.label.replace('Reconnaissance', 'Reconnais\u00ADsance')),
      h('div', { class: 's' }, on ? [h('i'), `${cap(c.severity)} · ${c.detections.length}`] : 'not seen'));
      if (on) {
        const act = () => { S.filters.stage = S.filters.stage === c.stage ? null : c.stage; renderFiltered(); };
        st.addEventListener('click', act);
        st.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); act(); } });
      }
      return st;
    }));
  }

  // ---------------------------------------------------------------- tooltip
  const tip = $('#tooltip');
  function showTip(x, y, ...content) {
    tip.replaceChildren(...content);
    tip.hidden = false;
    const r = tip.getBoundingClientRect();
    let left = x + 14, top = y + 14;
    if (left + r.width > innerWidth - 8) left = x - r.width - 14;
    if (top + r.height > innerHeight - 8) top = y - r.height - 14;
    tip.style.left = `${Math.max(8, left)}px`; tip.style.top = `${Math.max(8, top)}px`;
  }
  const hideTip = () => { tip.hidden = true; };
  const ttRow = (color, value, label) => h('div', { class: 'tt-r' }, h('i', { style: `background:${color}` }), h('b', {}, value), h('span', {}, label));

  // ---------------------------------------------------------------- timeline chart
  const SERIES = [['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low'], ['normal', 'Normal']];
  function niceMax(v) { const p = 10 ** Math.floor(Math.log10(v)); const n = v / p; return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 2.5 ? 2.5 : n <= 5 ? 5 : 10) * p; }
  function tickFmt(v) { return v >= 10000 ? `${Math.round(v / 1000)}K` : fmtN(Math.round(v)); }
  function timeTicks(start, step, n, x, maxTicks) {
    const out = []; const every = Math.max(1, Math.ceil(n / maxTicks));
    for (let i = 0; i < n; i += every) out.push(i);
    return out.map(i => ({ i, x: x(i), label: fmtT(start + i * step, step >= 3600 * 6 || (S.result.stats.multi_day && step >= 600)) }));
  }
  function buildTimelineCard() {
    const legend = h('div', { class: 'legend', 'aria-label': 'Legend' }, ...SERIES.map(([k, l]) => h('span', {}, h('i', { style: `background:var(--sev-${k})` }), l)));
    const tbl = h('div', { id: 'tlTable', hidden: true });
    const btn = h('button', { class: 'btn sm ghost', onclick: () => { tbl.hidden = !tbl.hidden; $('#tl').hidden = !tbl.hidden; btn.textContent = tbl.hidden ? 'Table' : 'Chart'; if (!tbl.hidden) renderTlTable(tbl); } }, 'Table');
    return h('div', { class: 'card' },
      h('div', { class: 'card-h' }, h('h3', {}, 'Events over time by severity'),
        h('span', { class: 'sub', id: 'tlSub' }), h('div', { class: 'right' }, legend, btn)),
      h('div', { class: 'chart-wrap', id: 'tl' }), tbl,
      h('div', { class: 'chart-help' }, 'Each column is one time bucket; colors show the severity events were tied to. Drag across the chart to zoom every panel to that window; double-click or Esc to reset. Arrow keys move between buckets.'));
  }
  function renderTlTable(el) {
    const tl = S.result.timeline; if (!tl) return;
    const rows = [];
    for (let i = 0; i < tl.n; i++) {
      const v = SERIES.map(([k]) => tl.series[k][i]); const tot = v.reduce((a, b) => a + b, 0);
      if (tot) rows.push(h('tr', {}, h('td', { class: 'mono' }, `${fmtTs(tl.start + i * tl.step)}`), ...v.map(x => h('td', { class: 'num' }, x ? fmtN(x) : '')), h('td', { class: 'num' }, fmtN(tot))));
    }
    el.replaceChildren(h('div', { class: 'table-scroll' }, h('table', { class: 'dt' },
      h('thead', {}, h('tr', {}, h('th', {}, `Bucket start (UTC, ${tl.step} s)`), ...SERIES.map(([, l]) => h('th', { class: 'num' }, l)), h('th', { class: 'num' }, 'Total'))),
      h('tbody', {}, rows))));
  }
  const ANN = { account_compromise: 'Account compromised', priv_esc: 'Root shell', malware_download: 'Payload download', c2_beacon: 'C2 beacon',
    reverse_shell: 'Reverse shell', webshell: 'Web shell', sensitive_data_exposure: 'Secrets exposed', credential_dumping: 'Credential dump',
    data_exfil: 'Exfiltration', lateral_movement: 'Lateral movement', persistence: 'Persistence', sqli: 'SQL injection' };
  function drawTimeline() {
    const wrap = $('#tl'); if (!wrap || wrap.hidden) return;
    const r = S.result, tl = r.timeline;
    if (!tl) { wrap.replaceChildren(h('div', { class: 'empty' }, 'No timestamps were recognised, so there is no timeline.')); return; }
    $('#tlSub').textContent = `${tl.step >= 60 ? tl.step / 60 + ' min' : tl.step + ' s'} buckets · UTC`;
    const W = Math.max(320, wrap.clientWidth), H = 248, m = { l: 46, r: 12, t: 30, b: 26 };
    const pw = W - m.l - m.r, ph = H - m.t - m.b, n = tl.n, slot = pw / n;
    const keys = SERIES.map(x => x[0]);
    const totals = Array.from({ length: n }, (_, i) => keys.reduce((a, k) => a + tl.series[k][i], 0));
    const ymax = niceMax(Math.max(1, ...totals));
    const Y = v => m.t + ph - (v / ymax) * ph, X = i => m.l + i * slot;
    const svg = s('svg', { class: 'chart', viewBox: `0 0 ${W} ${H}`, height: H, role: 'img', tabindex: 0,
      'aria-label': `Stacked column chart of ${fmtN(totals.reduce((a, b) => a + b, 0))} events over time by severity. Use arrow keys to read buckets.` });
    const grid = s('g', { class: 'grid' });
    for (let k = 0; k <= 4; k++) {
      const v = ymax * k / 4, y = Y(v);
      grid.append(s('line', { x1: m.l, x2: W - m.r, y1: y, y2: y }), s('text', { x: m.l - 8, y: y + 4, 'text-anchor': 'end', text: tickFmt(v) }));
    }
    svg.append(grid);
    const bw = Math.max(2, Math.min(24, slot - 2));
    const bars = s('g');
    const base = Y(0);
    for (let i = 0; i < n; i++) {
      let yb = base, first = true;
      const present = keys.filter(k => tl.series[k][i]);
      present.forEach((k, j) => {
        const v = tl.series[k][i];
        let hgt = Math.max(2, (v / ymax) * ph);
        const gap = first ? 0 : 2;
        const top = yb - hgt;
        const x0 = X(i) + (slot - bw) / 2;
        const hh = Math.max(1, hgt - gap);
        const isTop = j === present.length - 1;
        bars.append(isTop ? s('path', { d: roundTop(x0, top, bw, hh, Math.min(4, bw / 2, hh)), fill: sevColor(k) })
          : s('rect', { x: x0, y: top, width: bw, height: hh, fill: sevColor(k) }));
        yb = top; first = false;
      });
    }
    svg.append(bars);
    // annotations: label the critical turning points (selective direct labels)
    const ann = s('g', { class: 'ann' });
    let lastX = -1e9;
    const marks = r.detections.filter(d => ANN[d.type] && SEV_RANK[d.severity] >= 3 && d.first_seen != null && d.confidence !== 'low')
      .sort((a, b) => a.first_seen - b.first_seen);
    for (const d of marks) {
      const x = m.l + ((d.first_seen - tl.start) / tl.step) * slot;
      if (x - lastX < 96 || x > W - m.r - 10) continue;
      lastX = x;
      ann.append(s('line', { x1: x, x2: x, y1: m.t - 8, y2: base }), s('text', { x: Math.min(x + 4, W - m.r - 70), y: m.t - 12, text: ANN[d.type] }));
    }
    svg.append(ann);
    // x axis
    const ax = s('g', { class: 'axis' });
    ax.append(s('line', { x1: m.l, x2: W - m.r, y1: base + 0.5, y2: base + 0.5 }));
    for (const t of timeTicks(tl.start, tl.step, n, i => X(i) + slot / 2, Math.max(3, Math.floor(pw / 90)))) ax.append(s('text', { x: t.x, y: H - 8, 'text-anchor': 'middle', text: t.label }));
    svg.append(ax);
    // selection dim
    const f = S.filters;
    if (f.t0 != null) {
      const xa = Math.max(m.l, m.l + ((f.t0 - tl.start) / tl.step) * slot), xb = Math.min(W - m.r, m.l + ((f.t1 - tl.start) / tl.step) * slot);
      if (xa > m.l) svg.append(s('rect', { class: 'dim', x: m.l, y: m.t, width: xa - m.l, height: ph }));
      if (xb < W - m.r) svg.append(s('rect', { class: 'dim', x: xb, y: m.t, width: W - m.r - xb, height: ph }));
    }
    const hl = s('rect', { class: 'colhl', x: 0, y: m.t, width: slot, height: ph, visibility: 'hidden' });
    const brush = s('rect', { class: 'brush', x: 0, y: m.t, width: 0, height: ph, visibility: 'hidden' });
    const hit = s('rect', { class: 'hit', x: m.l, y: m.t, width: pw, height: ph });
    svg.append(hl, brush, hit);
    const idxAt = cx => { const pt = svg.getBoundingClientRect(); const sx = (cx - pt.left) * (W / pt.width); return Math.max(0, Math.min(n - 1, Math.floor((sx - m.l) / slot))); };
    const showCol = (i, cx, cy) => {
      hl.setAttribute('x', X(i)); hl.setAttribute('visibility', 'visible');
      const t0 = tl.start + i * tl.step;
      showTip(cx, cy, h('div', { class: 'tt-h' }, `${fmtTs(t0)} – ${fmtTs(t0 + tl.step)} UTC`),
        ...SERIES.map(([k, l]) => ttRow(sevColor(k), fmtN(tl.series[k][i]), l)),
        h('div', { class: 'tt-r' }, h('span'), h('b', {}, fmtN(totals[i])), h('span', {}, 'Total')));
    };
    let dragFrom = null;
    hit.addEventListener('pointerdown', e => { dragFrom = idxAt(e.clientX); hit.setPointerCapture(e.pointerId); });
    hit.addEventListener('pointermove', e => {
      const i = idxAt(e.clientX);
      if (dragFrom != null && i !== dragFrom) {
        hideTip();
        const a = Math.min(i, dragFrom), b = Math.max(i, dragFrom);
        brush.setAttribute('x', X(a)); brush.setAttribute('width', (b - a + 1) * slot); brush.setAttribute('visibility', 'visible');
      } else if (dragFrom == null) showCol(i, e.clientX, e.clientY);
    });
    hit.addEventListener('pointerup', e => {
      const i = idxAt(e.clientX);
      if (dragFrom != null && i !== dragFrom) {
        const a = Math.min(i, dragFrom), b = Math.max(i, dragFrom);
        S.filters.t0 = tl.start + a * tl.step; S.filters.t1 = tl.start + (b + 1) * tl.step - 0.001;
        dragFrom = null; renderFiltered(); return;
      }
      dragFrom = null;
    });
    hit.addEventListener('pointerleave', () => { if (dragFrom == null) { hideTip(); hl.setAttribute('visibility', 'hidden'); } });
    hit.addEventListener('dblclick', () => { S.filters.t0 = S.filters.t1 = null; renderFiltered(); });
    svg.addEventListener('keydown', e => {
      if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
        e.preventDefault();
        S.activeCol = Math.max(0, Math.min(n - 1, (S.activeCol ?? -1) + (e.key === 'ArrowRight' ? 1 : -1)));
        const b = svg.getBoundingClientRect();
        showCol(S.activeCol, b.left + (X(S.activeCol) + slot / 2) * b.width / W, b.top + 20);
      } else if (e.key === 'Escape') { hideTip(); S.filters.t0 = S.filters.t1 = null; renderFiltered(); }
      else if (e.key === 'Enter' && S.activeCol != null) {
        S.filters.t0 = tl.start + S.activeCol * tl.step; S.filters.t1 = S.filters.t0 + tl.step - 0.001; renderFiltered();
      }
    });
    svg.addEventListener('blur', () => { hideTip(); hl.setAttribute('visibility', 'hidden'); });
    wrap.replaceChildren(svg);
  }
  function roundTop(x, y, w, hgt, r) {
    r = Math.max(0, Math.min(r, w / 2, hgt));
    return `M${x},${y + hgt}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + hgt}Z`;
  }

  // ---------------------------------------------------------------- swimlane
  function buildSwimCard() {
    const tbl = h('div', { id: 'swTable', hidden: true });
    const btn = h('button', { class: 'btn sm ghost', onclick: () => { tbl.hidden = !tbl.hidden; $('#sw').hidden = !tbl.hidden; btn.textContent = tbl.hidden ? 'Table' : 'Chart'; if (!tbl.hidden) renderSwimTable(tbl); else drawSwim(); } }, 'Table');
    return h('div', { class: 'card' },
      h('div', { class: 'card-h' }, h('h3', {}, 'Attack timeline: each detection over time'),
        h('span', { class: 'sub' }, 'dot size = events in that bucket · click a row for evidence'),
        h('div', { class: 'right' }, h('div', { class: 'legend' }, ...['critical', 'high', 'medium', 'low'].map(k => h('span', {}, h('i', { class: 'dotk', style: `background:var(--sev-${k})` }), cap(k)))), btn)),
      h('div', { class: 'chart-wrap', id: 'sw' }), tbl);
  }
  function renderSwimTable(el) {
    const ds = S.result.detections.filter(detOk);
    el.replaceChildren(h('div', { class: 'table-scroll' }, h('table', { class: 'dt' },
      h('thead', {}, h('tr', {}, ...['ID', 'Detection', 'Severity', 'Start (UTC)', 'End', 'Duration', 'Events'].map((t, i) => h('th', { class: i >= 5 ? 'num' : '' }, t)))),
      h('tbody', {}, ds.map(d => h('tr', { onclick: () => openDet(d.id) }, h('td', { class: 'mono' }, d.id), h('td', {}, d.name), h('td', {}, sevChip(d.severity)),
        h('td', { class: 'mono' }, fmtTs(d.first_seen)), h('td', { class: 'mono' }, fmtTs(d.last_seen)),
        h('td', { class: 'num' }, fmtDur(d.last_seen - d.first_seen)), h('td', { class: 'num' }, fmtN(d.count))))))));
  }
  function drawSwim() {
    const wrap = $('#sw'); if (!wrap || wrap.hidden) return;
    const r = S.result, tl = r.timeline;
    const ds = r.detections.filter(d => detOk(d) && d.bins && d.bins.length);
    if (!tl || !ds.length) { wrap.replaceChildren(h('div', { class: 'empty' }, tl ? 'No detections match the current filters.' : 'No timeline available.')); return; }
    const W = Math.max(320, wrap.clientWidth), m = { l: 46, r: 12, t: 6, b: 26 }, rowH = 38;
    const H = m.t + ds.length * rowH + m.b, pw = W - m.l - m.r, slot = pw / tl.n;
    const X = b => m.l + b * slot + slot / 2;
    const svg = s('svg', { class: 'chart', viewBox: `0 0 ${W} ${H}`, height: H, role: 'img', 'aria-label': `${ds.length} detections plotted over time` });
    const grid = s('g', { class: 'grid' });
    for (const t of timeTicks(tl.start, tl.step, tl.n, X, Math.max(3, Math.floor(pw / 90)))) grid.append(s('line', { x1: t.x, x2: t.x, y1: m.t, y2: H - m.b }));
    svg.append(grid);
    const surface = cssVar('--surface-1');
    ds.forEach((d, j) => {
      const y0 = m.t + j * rowH, ty = y0 + 26;
      const col = sevColor(d.severity);
      const g = s('g', { style: 'cursor:pointer', onclick: () => openDet(d.id) });
      const who = d.attackers.length ? ` · ${d.attackers.slice(0, 2).join(', ')}` : (d.victims.length ? ` · on ${d.victims[0]}` : '');
      g.append(s('rect', { x: 0, y: y0, width: W, height: rowH, fill: 'transparent' }));
      g.append(s('text', { x: m.l, y: y0 + 12, class: 'swim-row-label', text: `${d.id}  ${d.name}${who}` }));
      const b0 = d.bins[0][0], b1 = d.bins[d.bins.length - 1][0];
      g.append(s('line', { x1: X(b0), x2: X(b1), y1: ty, y2: ty, stroke: col, 'stroke-opacity': 0.25, 'stroke-width': 8, 'stroke-linecap': 'round' }));
      const mx = Math.max(...d.bins.map(b => b[1]));
      for (const [b, c] of d.bins) {
        const rad = 4 + 3.5 * Math.sqrt(c / mx);
        const dot = s('circle', { cx: X(b), cy: ty, r: rad, fill: col, stroke: surface, 'stroke-width': 2 });
        const hitc = s('circle', { cx: X(b), cy: ty, r: 12, fill: 'transparent' });
        const t0 = tl.start + b * tl.step;
        const show = e => showTip(e.clientX, e.clientY, h('div', { class: 'tt-t' }, `${d.id} · ${d.name}`),
          h('div', { class: 'tt-h' }, `${fmtTs(t0)} – ${fmtTs(t0 + tl.step)} UTC`), ttRow(col, fmtN(c), `event${c === 1 ? '' : 's'} · ${cap(d.severity)}`));
        hitc.addEventListener('pointermove', show); hitc.addEventListener('pointerleave', hideTip);
        g.append(dot, hitc);
      }
      svg.append(g);
    });
    const ax = s('g', { class: 'axis' });
    for (const t of timeTicks(tl.start, tl.step, tl.n, X, Math.max(3, Math.floor(pw / 90)))) ax.append(s('text', { x: t.x, y: H - 8, 'text-anchor': 'middle', text: t.label }));
    svg.append(ax);
    const f = S.filters;
    if (f.t0 != null) {
      const xa = Math.max(m.l, m.l + ((f.t0 - tl.start) / tl.step) * slot), xb = Math.min(W - m.r, m.l + ((f.t1 - tl.start) / tl.step) * slot);
      if (xa > m.l) svg.append(s('rect', { class: 'dim', x: m.l, y: m.t, width: xa - m.l, height: H - m.t - m.b }));
      if (xb < W - m.r) svg.append(s('rect', { class: 'dim', x: xb, y: m.t, width: W - m.r - xb, height: H - m.t - m.b }));
    }
    wrap.replaceChildren(svg);
  }

  // ---------------------------------------------------------------- story
  function buildStoryCard() {
    return h('div', { class: 'card' }, h('div', { class: 'card-h' }, h('h3', {}, 'Attack narrative'), h('span', { class: 'sub' }, 'reconstructed step by step · UTC')),
      h('ol', { class: 'story', id: 'story' }));
  }
  function renderStory() {
    const el = $('#story'); if (!el) return;
    const items = S.result.story.filter(x => { const d = S.result.detections.find(z => z.id === x.id); return d && detOk(d); });
    if (!items.length) { el.replaceChildren(h('li', { class: 'muted' }, S.result.story.length ? 'No steps match the current filters.' : 'No attack activity was found.')); return; }
    el.replaceChildren(...items.map(x => h('li', { style: `--c:${sevColor(x.severity)}` }, h('span', { class: 'pt' }),
      h('div', { class: 'when' }, x.end && x.end - x.ts >= 1 ? `${fmtTs(x.ts)} → ${fmtTs(x.end)}` : fmtTs(x.ts), '  ', h('span', { class: 'tag' }, x.stage_label), ' ', sevChip(x.severity)),
      h('div', { class: 'ttl', tabindex: 0, role: 'button', onclick: () => openDet(x.id), onkeydown: e => { if (e.key === 'Enter') openDet(x.id); } }, `${x.id} · ${x.title}`),
      h('div', { class: 'txt' }, x.text))));
  }

  // ---------------------------------------------------------------- AI
  function buildAICard() {
    const ipSel = h('select', { id: 'askIp', 'aria-label': 'Focus IP' }, h('option', { value: '' }, 'Whole incident'),
      ...S.result.ips.filter(i => i.score > 0).slice(0, 15).map(i => h('option', { value: i.ip }, `${i.ip} (${i.verdict})`)));
    const q = h('input', { id: 'askQ', placeholder: 'Ask the AI: "How did the attacker get in?"', maxlength: 600 });
    q.addEventListener('keydown', e => { if (e.key === 'Enter') askAI(); });
    return h('div', { class: 'card', id: 'aiCard' },
      h('div', { class: 'card-h' }, h('h3', {}, 'AI analyst'), h('span', { class: 'sub', id: 'aiSub' }, S.aiStatus?.cloud ? 'Groq cloud · raw logs stay on the Pi' : 'local LLM · no cloud'),
        h('div', { class: 'right' },
          h('label', { class: 'think-toggle', title: 'The model reasons step by step before answering: more accurate, about 2x slower' },
            h('input', { type: 'checkbox', id: 'aiThinkToggle', checked: store.get('vs.think', true),
              onchange: e => store.set('vs.think', e.target.checked) }), 'Deep thinking'),
          h('button', { class: 'btn sm primary', id: 'aiGen', onclick: () => generateSummary() }, S.result.ai ? 'Regenerate' : 'Write summary'),
          h('button', { class: 'btn sm', id: 'aiStop', hidden: true, onclick: () => S.aiCtl?.abort() }, 'Stop'),
          h('button', { class: 'btn sm ghost', id: 'aiCopy', onclick: () => copy(S.aiText || '') }, 'Copy'))),
      h('div', { id: 'aiModel' }),
      h('details', { class: 'ai-think', id: 'aiThink', hidden: true }, h('summary', { id: 'aiThinkSum' }, 'Model reasoning'), h('div', { class: 'ai-think-body', id: 'aiThinkBody' })),
      h('div', { class: 'ai-out', id: 'aiOut', 'aria-live': 'polite' }),
      h('div', { class: 'ai-stats', id: 'aiStats' }),
      h('div', { class: 'ask' }, q, ipSel, h('button', { class: 'btn sm', id: 'askBtn', onclick: askAI }, 'Ask')),
      h('div', { id: 'askOut' }),
      h('div', { class: 'disclaimer', id: 'aiDisclaimer' }, aiDisclaimer()));
  }
  function aiDisclaimer() {
    const a = S.aiStatus;
    return a?.cloud
      ? `Written by ${a.model} on Groq's cloud from the detections above - only these facts are sent, never the raw logs. It can make mistakes: verify before acting.`
      : 'Written by a small language model running on the Pi from the detections above (not from raw logs). It can make mistakes: verify before acting.';
  }
  function renderAIModelBox() {
    const el = $('#aiModel'); if (!el) return;
    const a = S.aiStatus;
    if (!a) { el.replaceChildren(); return; }
    el.replaceChildren(h('div', { class: 'ai-model' },
      h('div', { class: 'ico', 'aria-hidden': 'true' }, aiIcon()),
      h('div', { style: 'min-width:0' }, h('b', {}, a.model),
        h('div', { class: 'muted' }, a.cloud
          ? `${a.parameters || ''} · ${a.device} · reasons before answering`
            + (a.fallback?.enabled ? ` · falls back to ${a.fallback.model} on the Pi${a.fallback.online ? '' : ' (offline)'}` : '')
            + (a.last_error ? ` · last Groq error: ${a.last_error}` : '')
          : a.online ? `${a.parameters || '?'} parameters · ${a.quantization || ''} · ${a.size_mb ? fmtN(a.size_mb) + ' MB' : ''} · ${a.engine} ${a.engine_version || ''} · CPU on Raspberry Pi 5`
          + (a.thinking ? ' · thinks before answering' : '') + (a.speculative ? ` · ${a.speculative} speculative decoding` : '')
          : 'AI engine offline: the rules-based analysis still works')),
      h('span', { class: 'pill', style: 'margin-left:auto' }, h('span', { class: `dot ${a.online && a.installed ? (a.busy ? 'warn pulse' : 'good') : 'bad'}` }),
        !a.online ? 'offline' : a.busy ? 'busy' : a.cloud ? 'cloud' : a.loaded ? 'loaded' : 'ready')));
    if ($('#aiSub')) $('#aiSub').textContent = a.cloud ? 'Groq cloud · raw logs stay on the Pi' : 'local LLM · no cloud';
    if ($('#aiDisclaimer')) $('#aiDisclaimer').textContent = aiDisclaimer();
    const out = $('#aiOut');
    if (out && !out.childNodes.length && !S.aiCtl) paintAI(S.aiText, false);
  }
  function aiIcon() {
    return s('svg', { viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': 2 },
      s('rect', { x: 5, y: 7, width: 14, height: 11, rx: 3 }), s('path', { d: 'M12 3v4M9 12h.01M15 12h.01M9.5 15.5h5M3 11v3M21 11v3' }));
  }
  function mdFragment(text, streaming) {
    const frag = document.createDocumentFragment();
    let list = null, listType = null;
    const inline = (str) => {
      const span = document.createDocumentFragment();
      const re = /(\*\*[^*]{1,300}\*\*|`[^`]{1,300}`)/g;
      let last = 0, mm;
      while ((mm = re.exec(str))) {
        if (mm.index > last) span.append(document.createTextNode(str.slice(last, mm.index)));
        const tok = mm[0];
        span.append(tok.startsWith('**') ? h('strong', {}, tok.slice(2, -2)) : h('code', {}, tok.slice(1, -1)));
        last = mm.index + tok.length;
      }
      if (last < str.length) span.append(document.createTextNode(str.slice(last)));
      return span;
    };
    for (const raw of text.split('\n')) {
      const line = raw.trimEnd();
      const mh = line.match(/^(#{1,4})\s+(.*)$/), mu = line.match(/^\s*[-*•]\s+(.*)$/), mo = line.match(/^\s*\d+[.)]\s+(.*)$/);
      const want = mu ? 'ul' : mo ? 'ol' : null;
      if (list && listType !== want) { list = null; listType = null; }
      if (mh) frag.append(h(`h${Math.min(4, mh[1].length + 1)}`, {}, inline(mh[2])));
      else if (want) {
        if (!list) { list = h(want); listType = want; frag.append(list); }
        list.append(h('li', {}, inline((mu || mo)[1])));
      } else if (line.trim()) frag.append(h('p', {}, inline(line)));
    }
    if (streaming) {
      const lastEl = frag.lastChild;
      const cur = h('span', { class: 'cursor', 'aria-hidden': 'true' });
      if (lastEl && lastEl.nodeType === 1) (lastEl.tagName === 'UL' || lastEl.tagName === 'OL' ? lastEl.lastChild : lastEl).append(cur); else frag.append(cur);
    }
    return frag;
  }
  function paintAI(text, streaming) {
    const out = $('#aiOut'); if (!out) return;
    if (!text) {
      const a = S.aiStatus;
      out.replaceChildren(h('div', { class: 'ai-empty' }, a && (!a.online || !a.installed)
        ? 'The local AI engine is offline. All detections, the timeline and the report still work.'
        : a?.cloud
        ? `Click "Write summary" and ${a.model} (Groq cloud) writes an executive summary, timeline, impact and action plan from these detections in about 10-30 seconds. Only the detection facts are sent, never the raw logs.`
        : 'Click "Write summary" and the local model writes an executive summary, timeline, impact and action plan from these detections. On the Pi 5 this takes ~2-3 minutes, or ~6-8 minutes with Deep thinking (more accurate). The dashboard is fully usable meanwhile.'));
      return;
    }
    out.replaceChildren(mdFragment(text, streaming));
  }
  async function streamSSE(url, body, onEvent, signal) {
    const resp = await fetch(url, { method: 'POST', headers: body ? { 'Content-Type': 'application/json' } : {}, body: body ? JSON.stringify(body) : null, signal });
    if (!resp.ok) { let msg; try { msg = (await resp.json()).detail; } catch { /* ignore */ } throw new Error(typeof msg === 'string' ? msg : `HTTP ${resp.status}`); }
    const reader = resp.body.getReader(), dec = new TextDecoder();
    let buf = '';
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let i;
      while ((i = buf.indexOf('\n\n')) >= 0) {
        const chunk = buf.slice(0, i); buf = buf.slice(i + 2);
        for (const line of chunk.split('\n')) if (line.startsWith('data: ')) { try { onEvent(JSON.parse(line.slice(6))); } catch { /* partial */ } }
      }
    }
  }
  async function generateSummary() {
    if (!S.result || S.aiCtl) return;
    const id = S.result.meta.scan_id;
    S.aiCtl = new AbortController();
    S.aiText = '';
    $('#aiGen').hidden = true; $('#aiStop').hidden = false;
    const stats = $('#aiStats');
    const t0 = performance.now();
    stats.textContent = 'Starting the model...';
    let paintQueued = false, finished = false;
    const out = $('#aiOut');
    const thinkOn = !!$('#aiThinkToggle')?.checked;
    out.replaceChildren(h('div', { class: 'ai-empty' }, thinkOn
      ? 'The model is reading the facts, then thinking them through. The report appears here as soon as it starts writing.'
      : 'The model is reading the facts. The report appears here as soon as it starts writing.'));
    const paint = () => {
      if (paintQueued) return;
      paintQueued = true;
      setTimeout(() => {
        paintQueued = false;
        if (finished) return;   // the final, cursor-free paint already happened
        const follow = out.scrollHeight - out.scrollTop - out.clientHeight < 40;
        paintAI(S.aiText, true);
        if (follow) out.scrollTop = out.scrollHeight;
      }, 160);
    };
    let tokens = 0, rtok = 0, reason = '';
    const think = $('#aiThink'), thinkBody = $('#aiThinkBody'), thinkSum = $('#aiThinkSum');
    think.hidden = true; thinkBody.textContent = '';
    try {
      await streamSSE(`/api/scans/${id}/ai/summary?think=${thinkOn ? 'true' : 'false'}`, null, ev => {
        if (ev.status) stats.textContent = ev.message;
        else if (ev.r) {
          reason += ev.r; rtok++;
          if (think.hidden) { think.hidden = false; think.open = true; }
          if (rtok % 4 === 0 || rtok < 4) { thinkBody.textContent = reason; thinkBody.scrollTop = thinkBody.scrollHeight; }
          thinkSum.textContent = `Model reasoning · ${rtok} tokens`;
          stats.textContent = `Thinking... ${rtok} tokens · ${((performance.now() - t0) / 1000).toFixed(0)} s`;
        } else if (ev.t) {
          if (think.open && tokens === 0) { thinkBody.textContent = reason; think.open = false; }
          S.aiText += ev.t; tokens++; paint();
          const sec = (performance.now() - t0) / 1000;
          stats.textContent = `Writing... ${tokens} tokens · ${sec.toFixed(0)} s`;
        } else if (ev.done) {
          const st = ev.stats || {};
          stats.textContent = `${st.model}${st.engine ? ' · ' + st.engine : ''} · ${st.tokens} tokens`
            + (st.tokens_per_s != null ? ` at ${st.tokens_per_s} tok/s` : '')
            + (st.reasoning_tokens ? ` (incl. ${st.reasoning_tokens} reasoning)` : '')
            + (st.draft_accept_pct != null ? ` · MTP drafts accepted ${st.draft_accept_pct}%` : '')
            + ` · prompt ${st.prompt_tokens} tok` + (st.prompt_per_s != null ? ` at ${st.prompt_per_s} tok/s` : '')
            + (st.first_token_s != null ? ` · first word after ${st.first_token_s} s` : '') + ` · total ${st.total_s} s`;
          if (S.result && S.result.meta.scan_id === id) S.result.ai = { model: st.model, summary: S.aiText.trim(), stats: st };
        } else if (ev.error) throw new Error(ev.error);
      }, S.aiCtl.signal);
    } catch (e) {
      if (e.name === 'AbortError') stats.textContent = 'Stopped.';
      else { stats.textContent = ''; toast(`AI: ${e.message}`, true); }
    } finally {
      S.aiCtl = null;
      finished = true;
      paintAI(S.aiText, false);
      if ($('#aiGen')) { $('#aiGen').hidden = false; $('#aiGen').textContent = 'Regenerate'; $('#aiStop').hidden = true; }
      pollAI();
    }
  }
  async function askAI(prefill) {
    const qEl = $('#askQ');
    if (typeof prefill === 'string') qEl.value = prefill;
    const question = qEl.value.trim();
    if (question.length < 2 || S.askCtl) return;
    const ip = $('#askIp').value || null;
    const out = h('div', { class: 'ai-answer' }, h('div', { class: 'small muted' }, `Q: ${question}${ip ? ` (about ${ip})` : ''}`), h('div', { class: 'ai-out', style: 'min-height:0' }));
    $('#askOut').prepend(out);
    const body = out.lastChild;
    let text = '', rt = 0;
    S.askCtl = new AbortController();
    $('#askBtn').disabled = true;
    body.replaceChildren(h('span', { class: 'muted small' }, S.aiStatus?.cloud ? 'Thinking...' : 'Thinking on the Pi...'));
    try {
      await streamSSE(`/api/scans/${S.result.meta.scan_id}/ai/ask`, { question, ip, think: !!$('#aiThinkToggle')?.checked }, ev => {
        if (ev.status) body.replaceChildren(h('span', { class: 'muted small' }, ev.message));
        else if (ev.r) { rt++; if (rt % 5 === 1) body.replaceChildren(h('span', { class: 'muted small' }, `Thinking... ${rt} tokens`)); }
        else if (ev.t) { text += ev.t; body.replaceChildren(mdFragment(text, true)); }
        else if (ev.done) body.replaceChildren(mdFragment(text, false), h('div', { class: 'ai-stats' }, `${ev.stats.model} · ${ev.stats.tokens} tokens`
          + (ev.stats.tokens_per_s != null ? ` · ${ev.stats.tokens_per_s} tok/s` : '') + ` · ${ev.stats.total_s} s`));
        else if (ev.error) throw new Error(ev.error);
      }, S.askCtl.signal);
    } catch (e) { body.replaceChildren(h('span', { class: 'muted' }, `Error: ${e.message}`)); }
    finally { S.askCtl = null; $('#askBtn').disabled = false; qEl.value = ''; }
  }

  // ---------------------------------------------------------------- detections
  function buildDetCard() {
    const sort = h('select', { class: 'input', 'aria-label': 'Sort detections' }, h('option', { value: 'time' }, 'Sort: time'), h('option', { value: 'sev' }, 'Sort: severity'));
    sort.value = S.detSort;
    sort.addEventListener('change', () => { S.detSort = sort.value; renderDets(); });
    return h('div', { class: 'card' }, h('div', { class: 'card-h' }, h('h3', {}, 'Detections'), h('span', { class: 'sub', id: 'detSub' }), h('div', { class: 'right' }, sort)),
      h('div', { class: 'dets', id: 'dets' }));
  }
  function renderDets() {
    const el = $('#dets'); if (!el) return;
    let ds = S.result.detections.filter(detOk);
    if (S.detSort === 'sev') ds = [...ds].sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity] || (a.first_seen ?? 0) - (b.first_seen ?? 0));
    $('#detSub').textContent = `${ds.length} shown · click a card for evidence, MITRE mapping and response`;
    if (!ds.length) { el.replaceChildren(h('div', { class: 'empty' }, S.result.detections.length ? 'No detections match the filters.' : 'No attacks detected in these logs. 🎉')); return; }
    el.replaceChildren(...ds.map(d => {
      const card = h('div', { class: `det${d.confidence === 'low' ? ' lowconf' : ''}`, style: `--c:${sevColor(d.severity)}`, tabindex: 0, role: 'button', 'aria-label': `${d.name}, ${d.severity}` },
        h('div', { class: 'top' }, sevChip(d.severity), h('span', { class: 'tag' }, d.stage_label), h('span', { class: 'tag' }, `confidence: ${d.confidence}`), h('span', { class: 'id', style: 'margin-left:auto' }, d.id)),
        h('h4', {}, d.name),
        h('div', { class: 'when' }, d.first_seen != null ? `${fmtTs(d.first_seen)} → ${fmtTs(d.last_seen)} UTC · ${fmtDur(d.last_seen - d.first_seen)} · ` : '', `${fmtN(d.count)} events`),
        h('div', { class: 'sum' }, d.summary),
        h('div', { class: 'who' }, d.attackers.length ? h('span', {}, d.attackers.slice(0, 3).join(', ')) : h('span', { class: 'muted' }, 'n/a'), h('span', { class: 'arr' }, '→'),
          h('span', {}, (d.victims.length ? d.victims.slice(0, 3) : ['?']).join(', '))),
        h('div', { class: 'tags', style: 'margin-top:8px' }, ...d.mitre.slice(0, 3).map(mm => h('span', { class: 'tag mitre', title: mm.name }, mm.id))));
      card.addEventListener('click', () => openDet(d.id));
      card.addEventListener('keydown', e => { if (e.key === 'Enter') openDet(d.id); });
      return card;
    }));
  }

  // ---------------------------------------------------------------- IP table + top IPs
  function buildIPTableCard() {
    return h('div', { class: 'card' }, h('div', { class: 'card-h' }, h('h3', {}, 'All IP addresses'), h('span', { class: 'sub', id: 'ipSub' })),
      h('div', { class: 'table-scroll', id: 'ipTable' }));
  }
  function renderIPTable() {
    const el = $('#ipTable'); if (!el) return;
    let ips = S.result.ips.filter(ipOk);
    const key = S.ipSort;
    ips = [...ips].sort((a, b) => key === 'events' ? b.events - a.events : key === 'first' ? (a.first_seen ?? 9e12) - (b.first_seen ?? 9e12) : b.score - a.score || b.events - a.events);
    $('#ipSub').textContent = `${ips.length} of ${fmtN(S.result.stats.ip_total ?? S.result.ips.length)} · click a row for the full profile`;
    const th = (label, k, cls) => {
      const t = h('th', { class: `sortable ${cls || ''}`, 'aria-sort': S.ipSort === k ? 'descending' : 'none', tabindex: 0 }, label + (S.ipSort === k ? ' ↓' : ''));
      const act = () => { S.ipSort = k; renderIPTable(); };
      t.addEventListener('click', act); t.addEventListener('keydown', e => { if (e.key === 'Enter') act(); });
      return t;
    };
    el.replaceChildren(h('table', { class: 'dt' },
      h('thead', {}, h('tr', {}, h('th', {}, 'IP'), h('th', {}, 'Verdict'), th('Risk', 'score', 'num'), th('Events', 'events', 'num'), th('First seen', 'first'), h('th', {}, 'Attacks / role'))),
      h('tbody', {}, ips.slice(0, 200).map(i => h('tr', { onclick: () => openIP(i.ip) },
        h('td', {}, h('div', { class: 'ipcell' }, i.ip, h('small', {}, (i.hostname ? i.hostname + ' · ' : '') + i.class_label))),
        h('td', {}, sevChip(i.level, i.verdict)),
        h('td', { class: 'num' }, h('div', { class: 'rmeter', style: `--c:${sevColor(i.level === 'info' ? 'info' : i.level)}` }, h('div', { class: 'm' }, h('i', { style: `width:${i.score}%` })), String(i.score))),
        h('td', { class: 'num' }, fmtN(i.events)),
        h('td', { class: 'mono small' }, fmtTs(i.first_seen)),
        h('td', { class: 'small' }, (i.attacks.length ? i.attacks.slice(0, 3).join(', ') + (i.attacks.length > 3 ? ` +${i.attacks.length - 3}` : '') : (i.roles.join(', ') || 'normal traffic'))))))));
  }
  function buildTopIPsCard() {
    return h('div', { class: 'card' }, h('div', { class: 'card-h' }, h('h3', {}, 'Riskiest IPs'), h('span', { class: 'sub' }, 'risk score 0-100')), h('div', { class: 'bars', id: 'topIPs' }));
  }
  function drawTopIPs() {
    const el = $('#topIPs'); if (!el) return;
    const ips = S.result.ips.filter(i => i.score > 0 && ipOk(i)).sort((a, b) => b.score - a.score).slice(0, 8);
    if (!ips.length) { el.replaceChildren(h('div', { class: 'empty' }, 'No risky IPs.')); return; }
    const accent = cssVar('--accent');
    el.replaceChildren(...ips.map(i => {
      const svg = s('svg', { viewBox: '0 0 300 20', preserveAspectRatio: 'none', 'aria-hidden': 'true' });
      const w = Math.max(3, i.score / 100 * 262);
      svg.append(s('path', { d: roundRight(0, 3, w, 14, 4), fill: accent }), s('text', { x: w + 6, y: 14.5, fill: 'currentColor', class: 'v', text: String(i.score) }));
      const row = h('div', { class: 'hbar', tabindex: 0, role: 'button', 'aria-label': `${i.ip} risk ${i.score}, ${i.verdict}` },
        h('div', { class: 'l' }, i.ip, h('small', {}, i.verdict)), h('div', { style: 'color:var(--text-2)' }, svg));
      row.addEventListener('click', () => openIP(i.ip));
      row.addEventListener('keydown', e => { if (e.key === 'Enter') openIP(i.ip); });
      row.addEventListener('pointermove', e => showTip(e.clientX, e.clientY, h('div', { class: 'tt-t' }, i.ip), h('div', { class: 'tt-h' }, `${i.verdict} · ${i.roles.join(', ') || 'no role'}`),
        ...(i.attacks.length ? i.attacks : i.attacked_by).slice(0, 6).map(a => h('div', { class: 'small' }, `• ${a}`))));
      row.addEventListener('pointerleave', hideTip);
      return row;
    }));
    $$('#topIPs svg text').forEach(t => t.setAttribute('font-size', '11'));
  }
  function roundRight(x, y, w, hgt, r) { r = Math.min(r, w, hgt / 2); return `M${x},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + hgt - r}Q${x + w},${y + hgt} ${x + w - r},${y + hgt}H${x}Z`; }

  // ---------------------------------------------------------------- recommendations + IOCs
  function buildRecsCard() {
    const recs = S.result.recommendations;
    return h('div', { class: 'card' }, h('div', { class: 'card-h' }, h('h3', {}, 'Recommended actions'), h('span', { class: 'sub' }, 'P1 = do now · ordered: contain → eradicate → harden')),
      recs.length ? h('div', { class: 'recs two' }, ...recs.map(rc => h('div', { class: 'rec' }, h('div', { class: `p p${rc.priority}` }, `P${rc.priority}`),
        h('div', { style: 'min-width:0' }, h('b', {}, rc.title), h('div', { class: 'd' }, rc.detail),
          rc.command ? h('div', { class: 'cmd' }, h('code', {}, rc.command), copyBtn(rc.command)) : null,
          rc.detection ? h('button', { class: 'linkbtn small', onclick: () => openDet(rc.detection) }, `see ${rc.detection}`) : null))))
        : h('div', { class: 'empty' }, 'Nothing to do - no threats found.'));
  }
  function buildIOCCard() {
    const io = S.result.iocs;
    const groups = [['Attacker IPs', io.ips.map(x => [x.value, x.context])], ['URLs', io.urls.map(v => [v])], ['Domains', io.domains.map(v => [v])],
      ['Files', io.files.map(v => [v])], ['Compromised accounts', io.users.map(v => [v])], ['Attack tools', io.tools.map(v => [v])], ['IDS signatures', io.signatures.map(v => [v])]]
      .filter(g => g[1].length);
    return h('div', { class: 'card' }, h('div', { class: 'card-h' }, h('h3', {}, 'Indicators of compromise'),
      h('div', { class: 'right' }, h('a', { class: 'btn sm ghost', href: `/api/scans/${S.result.meta.scan_id}/iocs.csv` }, 'CSV'))),
    groups.length ? groups.map(([title, vals]) => h('div', { class: 'ioc-group' },
      h('h4', {}, title, copyBtn(vals.map(v => v[0]).join('\n'), 'Copy all')),
      ...vals.map(([v, ctx]) => h('div', { class: 'ioc' }, h('code', { title: v }, v), ctx ? h('span', { title: ctx }, ctx) : null, copyBtn(v)))))
      : h('div', { class: 'empty' }, 'No indicators of compromise.'));
  }

  // ---------------------------------------------------------------- evidence explorer
  function buildEvidenceCard() {
    return h('div', { class: 'card' }, h('div', { class: 'card-h' }, h('h3', {}, 'Suspicious events'), h('span', { class: 'sub', id: 'evSub' })),
      h('div', { class: 'table-scroll', id: 'evTable' }), h('div', { class: 'pager', id: 'evPager' }));
  }
  function evText(e) {
    if (e.kind === 'web') return `${e.method || ''} ${e.path || ''} → ${e.status ?? ''}${e.ua ? '  [' + e.ua.slice(0, 40) + ']' : ''}`;
    if (e.kind === 'ids') return e.sig || e.raw;
    if (e.cmd) return `${e.user ? e.user + ': ' : ''}${e.cmd}`;
    if (e.kind === 'auth') return `${e.outcome || ''} ${e.service || ''} login${e.user ? ' for ' + e.user : ''}`;
    if (e.kind === 'firewall') return `${(e.action || '').toUpperCase()} ${e.proto || ''} → port ${e.dport ?? '?'}`;
    return e.raw;
  }
  function renderEvidence() {
    const el = $('#evTable'); if (!el) return;
    const evs = S.result.notable_events.filter(evOk);
    const per = 100, pages = Math.max(1, Math.ceil(evs.length / per));
    S.evPage = Math.min(S.evPage, pages - 1);
    const slice = evs.slice(S.evPage * per, S.evPage * per + per);
    $('#evSub').textContent = `${fmtN(evs.length)} events tied to detections or suspicious on their own · click to see the raw line`;
    const rows = [];
    for (const e of slice) {
      const tr = h('tr', {}, h('td', { class: 'mono small' }, fmtTs(e.ts)), h('td', {}, sevChip(e.sev)), h('td', { class: 'small' }, e.fmt),
        h('td', { class: 'mono small' }, e.src || '', e.dst ? ` → ${e.dst}${e.dport != null ? ':' + e.dport : ''}` : ''),
        h('td', { class: 'small', style: 'max-width:520px;overflow-wrap:anywhere' }, evText(e)), h('td', { class: 'mono small muted' }, `${e.file}:${e.line}`));
      tr.addEventListener('click', () => {
        const nx = tr.nextElementSibling;
        if (nx && nx.classList.contains('rawrow')) { nx.remove(); return; }
        tr.after(h('tr', { class: 'rawrow' }, h('td', { colspan: 6 }, h('div', { class: 'raw' }, e.raw), e.tags ? h('div', { class: 'tags', style: 'margin-top:6px' }, ...e.tags.map(t => h('span', { class: 'tag' }, t))) : null)));
      });
      rows.push(tr);
    }
    el.replaceChildren(h('table', { class: 'dt' }, h('thead', {}, h('tr', {}, ...['Time', 'Severity', 'Format', 'From → to', 'Event', 'Source line'].map(t => h('th', {}, t)))), h('tbody', {}, rows)));
    $('#evPager').replaceChildren(pages > 1 ? [
      h('button', { class: 'btn sm', disabled: S.evPage === 0, onclick: () => { S.evPage--; renderEvidence(); } }, '‹ Prev'),
      `Page ${S.evPage + 1} of ${pages}`,
      h('button', { class: 'btn sm', disabled: S.evPage >= pages - 1, onclick: () => { S.evPage++; renderEvidence(); } }, 'Next ›')] : []);
  }

  function buildInputsCard() {
    const r = S.result, st = r.stats;
    return h('div', { class: 'card' }, h('div', { class: 'card-h' }, h('h3', {}, 'Parsed inputs'), h('span', { class: 'sub' }, `${fmtN(st.lines)} lines · ${fmtBytes(st.bytes)} · ${(r.duration_ms / 1000).toFixed(2)} s on the Pi`)),
      h('table', { class: 'dt' }, h('thead', {}, h('tr', {}, h('th', {}, 'File'), h('th', { class: 'num' }, 'Lines'), h('th', {}, 'Formats recognised'))),
        h('tbody', {}, r.files.map(f => h('tr', { style: 'cursor:default' }, h('td', { class: 'mono small' }, f.name), h('td', { class: 'num' }, fmtN(f.lines)),
          h('td', {}, h('div', { class: 'tags' }, ...Object.entries(f.formats_named || {}).map(([k, v]) => h('span', { class: 'tag' }, `${k}: ${fmtN(v)}`)))))))),
      h('div', { class: 'small muted', style: 'margin-top:8px' }, `${fmtN(st.events)} events · ${fmtN(st.suspicious_events)} suspicious · ${fmtN(st.no_timestamp)} without timestamp`
        + (st.not_retained ? ` · ${fmtN(st.not_retained)} counted but not kept` : '') + ' · times shown in UTC'));
  }

  // ================================================================ drawer
  function openDrawer(build) {
    closeDrawer();
    const bg = h('div', { class: 'drawer-bg', onclick: closeDrawer });
    const dr = h('aside', { class: 'drawer', role: 'dialog', 'aria-modal': 'true' });
    const close = h('button', { class: 'icon-btn close', 'aria-label': 'Close', onclick: closeDrawer }, '✕');
    build(dr, close);
    document.body.append(bg, dr);
    close.focus();
    document.addEventListener('keydown', escClose);
  }
  function closeDrawer() { $$('.drawer, .drawer-bg').forEach(x => x.remove()); document.removeEventListener('keydown', escClose); }
  function escClose(e) { if (e.key === 'Escape') closeDrawer(); }
  const kv = pairs => h('dl', { class: 'kv' }, ...pairs.filter(p => p[1] != null && p[1] !== '' && !(Array.isArray(p[1]) && !p[1].length)).flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)]));
  const mitreUrl = id => `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`;
  const DETAIL_LABEL = { guessing_time_s: 'Guessing time', beacon_period_s: 'Beacon period', jitter_pct: 'Beacon jitter',
    rate_per_min: 'Attempts per minute', ids_alerts: 'IDS alerts', port_count: 'Ports probed', same_as_payload_host: 'Same host as payload',
    likely_false_positive: 'Likely false positive', after_compromise: 'After the compromise', possible_success: 'Possible success',
    failures_before: 'Failed attempts before', invalid_users: 'Non-existent usernames tried', ids_signatures: 'IDS signatures',
    port_reputation: 'Port reputation', peak_per_min: 'Peak requests / min', unique_subdomains: 'Unique subdomains' };
  function prettyDetail(k, v) {
    if (v == null || v === '' || (Array.isArray(v) && !v.length)) return null;
    if (k.endsWith('_s') && typeof v === 'number') return fmtDur(v);
    if (k.endsWith('_pct') && typeof v === 'number') return `${v}%`;
    if (k === 'bytes' && typeof v === 'number') return fmtBytes(v);
    if (typeof v === 'boolean') return v ? 'yes' : 'no';
    if (Array.isArray(v)) return v.map(x => Array.isArray(x) ? `${x[0]} (${x[1]})` : String(x)).join(', ');
    if (typeof v === 'object') return Object.entries(v).map(([a, b]) => `${a}: ${b}`).join(', ');
    return String(v);
  }
  async function getLibrary() { if (!S.library) S.library = await api('/api/attacks'); return S.library; }
  async function openDet(id) {
    const d = S.result.detections.find(x => x.id === id); if (!d) return;
    const lib = await getLibrary().catch(() => []);
    const kb = lib.find(a => a.type === d.type);
    openDrawer((dr, close) => {
      dr.append(h('div', { class: 'dh' }, close,
        h('div', { class: 'tags' }, sevChip(d.severity), h('span', { class: 'tag' }, d.stage_label), h('span', { class: 'tag' }, `confidence: ${d.confidence}`), h('span', { class: 'tag mono' }, d.id)),
        h('h2', {}, d.name),
        h('div', { class: 'muted small' }, d.first_seen != null ? `${fmtT(d.first_seen, true)} → ${fmtTs(d.last_seen)} UTC · ${fmtDur(d.last_seen - d.first_seen)} · ` : '', `${fmtN(d.count)} events`)),
      h('div', { class: 'db' },
        h('p', {}, d.summary),
        h('h3', {}, 'Who'),
        kv([['Attacker / source', d.attackers.join(', ') || 'unknown'], ['Target', d.victims.join(', ')], ['Accounts', d.users.join(', ')], ['Hosts', d.hosts.join(', ')]]),
        h('h3', {}, 'Details'),
        kv(Object.entries(d.details).map(([k, v]) => [DETAIL_LABEL[k] || cap(k.replace(/_/g, ' ')), prettyDetail(k, v)])),
        d.mitre.length ? [h('h3', {}, 'MITRE ATT&CK'), h('div', { class: 'tags' }, ...d.mitre.map(mm => h('a', { class: 'tag mitre', href: mitreUrl(mm.id), target: '_blank', rel: 'noopener noreferrer' }, `${mm.id} · ${mm.name}`)))] : null,
        kb ? [h('h3', {}, 'About this attack'), h('p', { class: 'muted' }, kb.description),
          h('div', { class: 'grid g2b' }, h('div', {}, h('b', { class: 'small' }, 'How it shows up in logs'), h('ul', {}, ...kb.indicators.map(x => h('li', {}, x)))),
            h('div', {}, h('b', { class: 'small' }, 'How to respond'), h('ul', {}, ...kb.remediation.map(x => h('li', {}, x)))))] : null,
        h('h3', {}, (() => { const nc = d.evidence.filter(e => e.context).length;
          return `Evidence (${d.evidence.length - nc} of ${fmtN(d.evidence_total)} events${nc ? ` + ${nc} context lines` : ''})`; })()),
        ...d.evidence.map(e => h('div', { class: 'raw' }, h('span', { class: 'muted' }, `${e.context ? '[context] ' : ''}${e.file}:${e.line} · ${fmtTs(e.ts)}\n`), e.raw)),
        h('div', { class: 'actions' },
          h('button', { class: 'btn sm primary', onclick: () => { closeDrawer(); $('#askIp').value = d.attackers[0] && [...$('#askIp').options].some(o => o.value === d.attackers[0]) ? d.attackers[0] : ''; $('#aiCard').scrollIntoView({ behavior: 'smooth', block: 'center' }); askAI(`Explain detection ${d.id} "${d.name}": how serious is it and what exactly should I do?`); } }, 'Ask AI about this'),
          d.attackers[0] ? h('button', { class: 'btn sm', onclick: () => openIP(d.attackers[0]) }, `Profile of ${d.attackers[0]}`) : null)));
    });
  }
  function openIP(ip) {
    const i = S.result.ips.find(x => x.ip === ip);
    if (!i) { toast('IP not in this scan'); return; }
    const dets = S.result.detections.filter(d => i.detections.includes(d.id));
    const pub = i.class === 'external' && !isTestNet(ip);
    openDrawer((dr, close) => {
      dr.append(h('div', { class: 'dh' }, close,
        h('div', { class: 'tags' }, sevChip(i.level, i.verdict), h('span', { class: 'tag' }, i.class_label), ...i.roles.map(r => h('span', { class: 'tag accent' }, r))),
        h('h2', { class: 'mono' }, ip, i.hostname ? h('span', { class: 'muted', style: 'font-size:14px' }, `  ${i.hostname}`) : null),
        h('div', { class: 'rmeter', style: `justify-content:flex-start;--c:${sevColor(i.level === 'info' ? 'info' : i.level)}` }, h('div', { class: 'm', style: 'width:180px' }, h('i', { style: `width:${i.score}%` })), `risk ${i.score}/100`)),
      h('div', { class: 'db' },
        i.action ? [h('h3', {}, 'Recommended action'), i.action.startsWith('sudo') ? h('div', { class: 'cmd' }, h('code', {}, i.action), copyBtn(i.action)) : h('p', {}, i.action)] : null,
        h('h3', {}, 'Activity'),
        kv([['First seen', `${fmtT(i.first_seen, true)} UTC`], ['Last seen', `${fmtT(i.last_seen, true)} UTC`],
          ['Events', `${fmtN(i.events)} (as source ${fmtN(i.as_src)}, as destination ${fmtN(i.as_dst)})`],
          ['Log sources', Object.entries(i.sources).map(([k, v]) => `${k} ${v}`).join(', ')],
          ['Logins', i.auth_fail || i.auth_ok ? `${fmtN(i.auth_fail)} failed · ${fmtN(i.auth_ok)} successful` : null],
          ['Blocked by firewall', i.blocked ? fmtN(i.blocked) : null],
          ['HTTP status codes', Object.entries(i.status).map(([k, v]) => `${k}×${v}`).join(', ')],
          ['Usernames', i.users.join(', ')], ['Ports', i.ports.join(', ')], ['User agents', i.user_agents.length ? h('div', {}, ...i.user_agents.map(u => h('div', { class: 'mono small' }, u))) : null]]),
        h('h3', {}, `Detections (${dets.length})`),
        dets.length ? h('div', { class: 'stack' }, ...dets.map(d => h('div', { class: 'det', style: `--c:${sevColor(d.severity)}`, onclick: () => openDet(d.id) },
          h('div', { class: 'top' }, sevChip(d.severity), h('span', { class: 'tag' }, d.stage_label), h('span', { class: 'id', style: 'margin-left:auto' }, d.id)),
          h('h4', {}, d.name), h('div', { class: 'when' }, `${fmtTs(d.first_seen)} → ${fmtTs(d.last_seen)} · ${d.attackers.includes(ip) ? 'as attacker' : 'as target'}`)))) : h('p', { class: 'muted' }, 'No detections involve this IP.'),
        pub ? [h('h3', {}, 'Look up (opens third-party sites)'), h('div', { class: 'extlinks' },
          ...[['AbuseIPDB', `https://www.abuseipdb.com/check/${ip}`], ['VirusTotal', `https://www.virustotal.com/gui/ip-address/${ip}`], ['Shodan', `https://www.shodan.io/host/${ip}`], ['GreyNoise', `https://viz.greynoise.io/ip/${ip}`]]
            .map(([n, u]) => h('a', { class: 'btn sm', href: u, target: '_blank', rel: 'noopener noreferrer' }, n)))]
          : h('p', { class: 'small muted' }, i.class === 'internal' ? 'Private address: lives inside your network.' : 'Documentation / test range (TEST-NET): not routable on the internet, so no reputation lookup.'),
        h('div', { class: 'actions' }, h('button', { class: 'btn sm primary', onclick: () => { closeDrawer(); const sel = $('#askIp'); if (![...sel.options].some(o => o.value === ip)) sel.append(h('option', { value: ip }, ip)); sel.value = ip; $('#aiCard').scrollIntoView({ behavior: 'smooth', block: 'center' }); askAI(`What did ${ip} do, and what should I do about it?`); } }, 'Ask AI about this IP'))));
    });
  }

  // ================================================================ library
  async function renderLibrary() {
    let lib;
    try { lib = await getLibrary(); } catch (e) { $('#lib').replaceChildren(h('div', { class: 'empty' }, e.message)); return; }
    const stageSel = $('#libStage');
    if (stageSel.options.length <= 1) {
      const seen = new Map(lib.map(a => [a.stage, a.stage_label]));
      for (const [k, v] of seen) stageSel.append(h('option', { value: k }, v));
      ['input', 'change'].forEach(ev => { $('#libSearch').addEventListener(ev, debounce(renderLibrary, 120)); });
      stageSel.addEventListener('change', renderLibrary);
      $('#libFound').addEventListener('change', renderLibrary);
    }
    const found = new Map();
    for (const d of S.result?.detections || []) found.set(d.type, (found.get(d.type) || 0) + 1);
    const q = $('#libSearch').value.trim().toLowerCase(), stg = stageSel.value, onlyFound = $('#libFound').checked;
    const items = lib.filter(a => (!stg || a.stage === stg) && (!onlyFound || found.has(a.type)) &&
      (!q || JSON.stringify(a).toLowerCase().includes(q)));
    $('#libCount').textContent = `${lib.length} attack types${S.result ? ` · ${found.size} found in the open scan` : ''}`;
    $('#lib').replaceChildren(...items.map(a => h('div', { class: `item${found.has(a.type) ? ' found' : ''}` },
      found.has(a.type) ? h('span', { class: 'found-badge' }, sevChip('critical', `Detected ×${found.get(a.type)}`)) : null,
      h('div', { class: 'tags' }, sevChip(a.severity), h('span', { class: 'tag' }, a.stage_label)),
      h('h4', {}, a.name), h('p', {}, a.description),
      a.mitre.length ? h('div', { class: 'tags' }, ...a.mitre.map(mm => h('a', { class: 'tag mitre', href: mitreUrl(mm.id), target: '_blank', rel: 'noopener noreferrer', title: mm.name }, mm.id))) : null,
      h('details', {}, h('summary', {}, 'Indicators & response'), h('b', {}, 'Looks like'), h('ul', {}, ...a.indicators.map(x => h('li', {}, x))), h('b', {}, 'Respond'), h('ul', {}, ...a.remediation.map(x => h('li', {}, x)))))));
    if (!items.length) $('#lib').append(h('div', { class: 'empty' }, 'No attack types match.'));
  }

  // ================================================================ history
  function histRow(x, onDelete) {
    return h('div', { class: 'row' },
      h('div', { style: 'min-width:0' }, h('div', { class: 'nm' }, x.name || x.id), h('div', { class: 'small muted' }, `${fmtDate(x.created)} · ${x.detections} detections · ${x.id}`)),
      sevChip(x.level === 'info' ? 'info' : x.level, `${x.score} · ${x.verdict}`),
      h('a', { class: 'btn sm', href: `#/scan/${x.id}` }, 'Open'),
      onDelete ? h('button', { class: 'btn sm ghost', onclick: onDelete }, 'Delete') : h('span'));
  }
  async function renderHistory() {
    const list = store.get('vs.history', []);
    $('#hist').replaceChildren(...(list.length ? list.map(x => histRow(x, async () => {
      if (!confirm(`Delete scan "${x.name}" from the Pi?`)) return;
      try { await api(`/api/scans/${x.id}`, { method: 'DELETE' }); } catch { /* already gone */ }
      store.set('vs.history', store.get('vs.history', []).filter(y => y.id !== x.id));
      renderHistory();
    })) : [h('div', { class: 'empty' }, 'No scans yet in this browser.')]));
    try {
      const all = await api('/api/scans');
      $('#allScansCard').hidden = false;
      $('#allScans').replaceChildren(...(all.length ? all.map(x => histRow(x)) : [h('div', { class: 'empty' }, 'No scans stored.')]));
    } catch { $('#allScansCard').hidden = true; }
  }
  $('#histClear').addEventListener('click', () => { store.set('vs.history', []); renderHistory(); });

  // ================================================================ API docs
  function renderApiDocs() {
    const o = location.origin;
    $('#apiEx1').textContent = `curl -F "files=@/var/log/auth.log" -F "files=@access.log.gz" \\\n     ${o}/api/scan`;
    $('#apiEx2').textContent = `curl --data-binary @/var/log/ufw.log -H "Content-Type: text/plain" \\\n     "${o}/api/scan?name=ufw.log"\n\n# straight from a server\njournalctl -u ssh --since today | curl --data-binary @- "${o}/api/scan?name=sshd.log"`;
    $('#apiEx3').textContent = `id=$(curl -s -F "files=@big.log.gz" "${o}/api/scan?wait=false" | jq -r .scan_id)\ncurl -s ${o}/api/scans/$id/status      # until "status": "done"\ncurl -s ${o}/api/scans/$id | jq '.risk, .headline'\ncurl -o report.html ${o}/api/scans/$id/report.html`;
    $('#apiEx4').textContent = `import requests\nr = requests.post("${o}/api/scan", files=[("files", open("auth.log", "rb"))], timeout=120).json()\nprint(r["risk"], r["headline"])\nfor ip in r["ips"][:5]:\n    print(ip["ip"], ip["verdict"], ip["score"], ip["attacks"])`;
    const eps = [['POST', '/api/scan', 'Scan uploaded logs (multipart, raw body or JSON). Returns the full result, or 202 + scan_id when wait=false.'],
      ['GET', '/api/scans/{id}/status', 'Progress: stage, lines, percent'],
      ['GET', '/api/scans/{id}', 'Full result: detections, IPs, timeline, kill chain, IOCs, recommendations'],
      ['GET', '/api/scans/{id}/report.html', 'Printable incident report (Save as PDF)'], ['GET', '/api/scans/{id}/report.md', 'Markdown report'],
      ['GET', '/api/scans/{id}/iocs.csv', 'IOCs as CSV'], ['GET', '/api/scans/{id}/ips.csv', 'IP table as CSV'],
      ['POST', '/api/scans/{id}/ai/summary', 'Stream an AI summary (SSE)'], ['POST', '/api/scans/{id}/ai/ask', 'Ask the AI a question (SSE)'],
      ['GET', '/api/ai/status', 'Local model name, size and status'], ['GET', '/api/attacks', 'The attack library'],
      ['GET', '/api/system', 'Pi CPU / temperature / RAM'], ['DELETE', '/api/scans/{id}', 'Delete a scan']];
    $('#apiList').replaceChildren(...eps.map(([m, p, d]) => h('div', { class: 'api-ep' }, h('span', { class: 'm' }, m), h('div', {}, h('code', {}, p), h('div', {}, d)))));
  }

  // ================================================================ boot
  pollSystem(); pollAI(); route();
})();
