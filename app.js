/* Trojan Sentinel — UI / rendering. Engine lives in engine.js (window.TS). */
(function () {
  'use strict';
  const { W, H, NC, AMBIENT, PHASES, BLOCKS, TROJANS, Sim, runTrial, median } = TS;
  const $ = id => document.getElementById(id);

  const PHASE_COL = ['#8b949e', '#4aa3ff', '#3fb950', '#e3a72f'];
  const BLOCK_COL = ['#24476e', '#28507a', '#4b3a6e', '#2e5a4c', '#3a4f2a', '#6e3a3a', '#5a4a26', '#2f4a5e'];
  const C = { ok: '#3fb950', warn: '#d29922', bad: '#f85149', troj: '#c678dd', est: '#ffd166', accent: '#4aa3ff', muted: '#8b949e', line: '#2a323d', text: '#e6edf3' };

  // ---------- colour ramps (LUTs)
  function lut(stops) {
    const out = [];
    const hex = h => [1, 3, 5].map(i => parseInt(h.slice(i, i + 2), 16));
    const s = stops.map(hex);
    for (let k = 0; k < 256; k++) {
      const u = k / 255 * (s.length - 1), i = Math.min(s.length - 2, Math.floor(u)), f = u - i;
      const c = s[i].map((v, j) => Math.round(v + (s[i + 1][j] - v) * f));
      out.push(`rgb(${c[0]},${c[1]},${c[2]})`);
    }
    return out;
  }
  const HEAT = lut(['#0b0d17', '#2d1160', '#7a1f6e', '#c63d4f', '#f3832a', '#fbd35a']);
  const COV = lut(['#0d1117', '#0f2a3a', '#145a6b', '#1f9a8a', '#7fe0a7']);
  const rampCss = l => `linear-gradient(90deg, ${[0, 64, 128, 192, 255].map(i => l[i]).join(',')})`;

  // ---------- state
  let sim, running = false, selected = 0, placeMode = false, dirty = true, logDirty = true, expRunning = false;

  // ---------- C++ backend mode
  // When this page is served by the C++ backend (backend/), the simulation runs
  // there in real time; this UI then only renders the streamed state and sends
  // commands. Opened as a plain file (or with ?local) it runs the JS engine.
  const QS = new URLSearchParams(location.search);
  const TOKEN = QS.get('token') || '';
  let REMOTE = false;
  const emptyHist = () => ({ p: [], mu: [], sd: [], score: [], phase: [] });

  class RemoteSim {
    constructor() {
      this.t = 0; this.mode = 'learn'; this.phase = 0; this.calibLearn = 1; this.calibEnd = 1;
      this.act = new Float32Array(NC); this.temp = new Float32Array(NC).fill(AMBIENT);
      this.coverage = new Float32Array(NC); this.blockOf = new Int8Array(NC); this.coveragePct = 0;
      this.sensors = []; this.trojan = null; this.est = null; this.logs = [];
      this.rt = null; this.running = false; this.targetHz = 0; this.client = null; this.connected = false;
    }
    log(kind, msg) { this.logs.push({ t: this.t, kind, msg }); if (this.logs.length > 300) this.logs.shift(); logDirty = true; }
    applyConfig(c) {
      this.blockOf = Int8Array.from(c.blockOf); this.coverage = Float32Array.from(c.coverage); this.coveragePct = c.coveragePct;
      this.sensors = c.sensors.map(s => ({ id: s.id, x: s.x, y: s.y, sigma: s.sigma, ewma: 0, thr: Infinity, alarm: false, hist: emptyHist() }));
      this.logs = [];
      this.running = c.running; this.targetHz = c.targetHz;
      const o = c.options;
      $('seed').value = o.seed; $('nSensors').value = o.nSensors; $('placement').value = o.placement;
      $('sigma').value = o.sigma; $('calib').value = o.calibCycles; $('margin').value = o.margin;
      $('speed').value = Math.max(1, Math.min(60, Math.round(c.targetHz / 60)));
      ['speed', 'nSensors', 'sigma', 'calib', 'margin'].forEach(id => $(id).dispatchEvent(new Event('input')));
      selected = Math.max(0, Math.min(selected, this.sensors.length - 1));
    }
    applyFrame(f) {
      this.t = f.t; this.mode = f.mode; this.phase = f.phase; this.calibLearn = f.calibLearn; this.calibEnd = f.calibEnd;
      this.act = f.act; this.temp = f.temp; this.rt = f.rt; this.running = f.running; this.targetHz = f.targetHz;
      for (const u of f.sensors) {
        const s = this.sensors[u.id]; if (!s) continue;
        s.ewma = u.ewma ?? 0; s.thr = u.thr ?? Infinity; s.alarm = u.alarm; s.hist = emptyHist();
      }
      const sel = this.sensors[f.sel.id];
      if (sel) sel.hist = { p: f.sel.p, mu: f.sel.mu.map(v => v ?? NaN), sd: f.sel.sd.map(v => v ?? NaN), score: f.sel.score, phase: f.sel.phase };
      this.trojan = f.trojan && Object.assign({}, f.trojan, { spec: { radius: f.trojan.radius } });
      this.est = f.est;
      if (f.logs.length) { for (const e of f.logs) this.logs.push(e); while (this.logs.length > 300) this.logs.shift(); logDirty = true; }
    }
  }

  function authHeaders() { const h = { 'X-TS-Client': '1' }; if (TOKEN) h['X-TS-Token'] = TOKEN; return h; }
  async function api(path, params = {}) {
    const u = new URL(path, location.origin);
    for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null) u.searchParams.set(k, v);
    try {
      const r = await fetch(u, { method: 'POST', headers: authHeaders(), cache: 'no-store' });
      const j = await r.json();
      if (!j.ok) sim.log('warn', `Backend refused ${path}: ${j.error}`);
      return j;
    } catch (e) { sim.log('warn', `Backend unreachable (${path}): ${e.message}`); return null; }
  }
  async function detectBackend() {
    if (!location.protocol.startsWith('http') || QS.has('local')) return false;
    try {
      const ctrl = new AbortController(), tm = setTimeout(() => ctrl.abort(), 1500);
      const r = await fetch('/api/health', { signal: ctrl.signal, cache: 'no-store' });
      clearTimeout(tm);
      const j = await r.json();
      return !!(j.ok && j.engine === 'c++');
    } catch (e) { return false; }
  }
  function connect() {
    const es = new EventSource(`/api/stream?sel=${selected}` + (TOKEN ? `&token=${encodeURIComponent(TOKEN)}` : ''));
    es.addEventListener('hello', e => { sim.client = JSON.parse(e.data).client; sim.connected = true; api('/api/select', { client: sim.client, id: selected }); dirty = true; });
    es.addEventListener('config', e => { sim.applyConfig(JSON.parse(e.data)); dirty = logDirty = true; });
    es.addEventListener('frame', e => { sim.applyFrame(JSON.parse(e.data)); syncRunButton(); dirty = true; });
    es.onerror = () => { sim.connected = false; dirty = true; };
  }
  function syncRunButton() { $('btnRun').textContent = (REMOTE ? sim.running : running) ? '⏸ Pause' : '▶ Run'; }
  function select(id) { selected = id; if (REMOTE && sim.client) api('/api/select', { client: sim.client, id }); dirty = true; }

  // ---------- controls
  const ctl = ['speed', 'nSensors', 'sigma', 'calib', 'margin'];
  const outs = { speed: 'oSpeed', nSensors: 'oN', sigma: 'oSigma', calib: 'oCal', margin: 'oMargin' };
  const fmt = { sigma: v => (+v).toFixed(1), margin: v => (+v).toFixed(2), speed: v => (REMOTE ? `${v * 60}/s` : v) };
  ctl.forEach(id => {
    const upd = () => { $(outs[id]).textContent = (fmt[id] || (v => v))($(id).value); };
    $(id).addEventListener('input', upd); upd();
  });
  ['nSensors', 'sigma', 'calib', 'margin', 'placement'].forEach(id => $(id).addEventListener('change', reset));
  $('seed').addEventListener('change', reset);

  Object.entries(TROJANS).forEach(([k, v]) => {
    $('trojanType').add(new Option(v.label, k));
    $('expType').add(new Option(v.label, k));
  });
  $('expType').add(new Option('All trojan types (mixed)', 'all'), 0);
  $('expType').value = 'all';
  const updDesc = () => { $('trojanDesc').textContent = TROJANS[$('trojanType').value].desc; };
  $('trojanType').addEventListener('change', updDesc); updDesc();

  function params() {
    return {
      seed: (parseInt($('seed').value, 10) || 0) >>> 0,
      nSensors: +$('nSensors').value, placement: $('placement').value,
      sigma: +$('sigma').value, calibCycles: +$('calib').value, margin: +$('margin').value,
    };
  }

  function reset() {
    placeMode = false; $('btnPlace').classList.remove('on');
    if (REMOTE) {
      const p = params();
      api('/api/reset', { seed: p.seed, n: p.nSensors, placement: p.placement, sigma: p.sigma, calib: p.calibCycles, margin: p.margin });
      return;
    }
    sim = new Sim(params());
    sim.onLog = () => { logDirty = true; };
    selected = Math.min(selected, sim.sensors.length - 1);
    sim.log('info', `Placed ${sim.sensors.length} sensors (${$('placement').selectedOptions[0].text.toLowerCase()}). ${(sim.coveragePct * 100).toFixed(0)}% of the die is within 2σ of a sensor.`);
    placeMode = false; $('btnPlace').classList.remove('on');
    dirty = logDirty = true;
  }

  $('btnRun').onclick = () => { if (REMOTE) return api('/api/run', { on: sim.running ? 0 : 1 }); running = !running; syncRunButton(); };
  $('btnStep').onclick = () => { if (REMOTE) return api('/api/step'); sim.step(); dirty = true; };
  $('btnSkip').onclick = () => { if (REMOTE) return api('/api/skip'); while (sim.t < sim.calibEnd) sim.step(); dirty = true; };
  $('speed').addEventListener('change', () => { if (REMOTE) api('/api/rate', { hz: +$('speed').value * 60 }); });
  $('btnReset').onclick = reset;
  $('btnShuffle').onclick = () => { $('seed').value = Math.floor(Math.random() * 1e6); reset(); };
  $('btnInsert').onclick = () => { if (REMOTE) return api('/api/trojan/insert', { type: $('trojanType').value }); sim.insertTrojan($('trojanType').value); dirty = true; };
  $('btnPlace').onclick = () => { placeMode = !placeMode; $('btnPlace').classList.toggle('on', placeMode); };
  $('btnRemove').onclick = () => { if (REMOTE) return api('/api/trojan/remove'); sim.removeTrojan(); dirty = true; };
  $('btnClear').onclick = () => { if (REMOTE) return api('/api/alarms/clear'); sim.clearAlarms(); sim.log('info', 'Alarms acknowledged; sensors re-armed.'); dirty = true; };
  $('reveal').onchange = () => { dirty = logDirty = true; };
  $('overlay').onchange = () => { dirty = true; };

  // ---------- canvas helpers
  function fit(cv) {
    const dpr = window.devicePixelRatio || 1;
    const w = Math.round(cv.clientWidth * dpr), h = Math.round(cv.clientHeight * dpr);
    if (cv.width !== w || cv.height !== h) { cv.width = w; cv.height = h; }
    const ctx = cv.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    return { ctx, w: cv.clientWidth, h: cv.clientHeight };
  }
  window.addEventListener('resize', () => { dirty = true; });

  function scoreColor(r) {
    if (!isFinite(r)) return C.accent;
    if (r >= 1) return C.bad;
    if (r >= 0.7) return C.warn;
    return C.ok;
  }

  // ---------- chip view
  const chip = $('chip');
  function drawChip() {
    const { ctx, w } = fit(chip);
    const cs = w / W, ov = $('overlay').value, reveal = $('reveal').checked;
    ctx.clearRect(0, 0, w, w);

    for (let i = 0; i < NC; i++) {
      const x = i % W, y = (i / W) | 0;
      let col;
      if (ov === 'activity') col = HEAT[Math.min(255, Math.max(0, Math.round(sim.act[i] / 1.4 * 255)))];
      else if (ov === 'temp') col = HEAT[Math.min(255, Math.max(0, Math.round((sim.temp[i] - AMBIENT) / 14 * 255)))];
      else if (ov === 'coverage') col = COV[Math.round(sim.coverage[i] * 255)];
      else col = BLOCK_COL[sim.blockOf[i]];
      ctx.fillStyle = col;
      ctx.fillRect(x * cs, y * cs, cs + 0.5, cs + 0.5);
    }

    // block outlines + labels
    ctx.lineWidth = 1; ctx.strokeStyle = 'rgba(255,255,255,.35)';
    ctx.font = `600 ${Math.max(9, cs * 0.62)}px system-ui, sans-serif`;
    ctx.textBaseline = 'top';
    for (const b of BLOCKS) {
      ctx.strokeRect(b.x0 * cs + .5, b.y0 * cs + .5, (b.x1 - b.x0 + 1) * cs - 1, (b.y1 - b.y0 + 1) * cs - 1);
      ctx.fillStyle = 'rgba(255,255,255,.62)';
      ctx.fillText(b.name, b.x0 * cs + 4, b.y0 * cs + 3);
    }

    // selected sensor reach (2σ)
    const sel = sim.sensors[selected];
    if (sel) {
      ctx.setLineDash([4, 4]); ctx.strokeStyle = 'rgba(255,255,255,.7)';
      ctx.beginPath(); ctx.arc(sel.x * cs, sel.y * cs, 2 * sel.sigma * cs, 0, Math.PI * 2); ctx.stroke();
      ctx.setLineDash([]);
    }

    // trojan ground truth
    const tr = sim.trojan;
    if (tr && reveal) {
      const px = tr.x * cs, py = tr.y * cs, rr = (tr.spec.radius + .5) * cs;
      ctx.fillStyle = tr.active && tr.level > 0 ? 'rgba(198,120,221,.35)' : 'rgba(198,120,221,.12)';
      ctx.strokeStyle = C.troj; ctx.lineWidth = 2; ctx.setLineDash([3, 3]);
      ctx.beginPath(); ctx.arc(px, py, rr, 0, Math.PI * 2); ctx.fill(); ctx.stroke(); ctx.setLineDash([]);
      const d = Math.max(5, cs * .45);
      ctx.fillStyle = C.troj; ctx.beginPath();
      ctx.moveTo(px, py - d); ctx.lineTo(px + d, py); ctx.lineTo(px, py + d); ctx.lineTo(px - d, py); ctx.closePath(); ctx.fill();
    }

    // localisation estimate
    if (sim.est) {
      const px = sim.est.x * cs, py = sim.est.y * cs, r = Math.max(8, cs * .9);
      ctx.strokeStyle = C.est; ctx.lineWidth = 2;
      ctx.beginPath(); ctx.arc(px, py, r, 0, Math.PI * 2); ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(px - r * 1.6, py); ctx.lineTo(px - r * .5, py); ctx.moveTo(px + r * .5, py); ctx.lineTo(px + r * 1.6, py);
      ctx.moveTo(px, py - r * 1.6); ctx.lineTo(px, py - r * .5); ctx.moveTo(px, py + r * .5); ctx.lineTo(px, py + r * 1.6);
      ctx.stroke();
    }

    // sensors
    const now = performance.now();
    const monitoring = sim.mode === 'monitor';
    ctx.textBaseline = 'middle'; ctx.textAlign = 'center';
    ctx.font = `700 ${Math.max(8, cs * 0.42)}px system-ui, sans-serif`;
    for (const s of sim.sensors) {
      const px = s.x * cs, py = s.y * cs, r = Math.max(5, cs * .46);
      const ratio = monitoring ? s.ewma / s.thr : NaN;
      if (s.alarm) {
        const ph = (now % 1000) / 1000;
        ctx.strokeStyle = `rgba(248,81,73,${1 - ph})`; ctx.lineWidth = 2;
        ctx.beginPath(); ctx.arc(px, py, r * (1.3 + ph * 1.6), 0, Math.PI * 2); ctx.stroke();
      }
      ctx.fillStyle = s.alarm ? C.bad : scoreColor(ratio);
      ctx.strokeStyle = s.id === selected ? '#fff' : '#0d1117'; ctx.lineWidth = s.id === selected ? 2.5 : 1.5;
      ctx.beginPath(); ctx.arc(px, py, r, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
      if (cs >= 13) { ctx.fillStyle = '#0d1117'; ctx.fillText(s.id, px, py + .5); }
    }
    ctx.textAlign = 'start';

    if (placeMode) {
      ctx.fillStyle = 'rgba(198,120,221,.9)'; ctx.font = '600 13px system-ui';
      ctx.fillText('Click anywhere on the die to plant the trojan', 10, w - 20);
    }
  }

  function updateLegend() {
    const ov = $('overlay').value;
    let ramp = '';
    if (ov === 'activity') ramp = `Activity <span class="ramp" style="background:${rampCss(HEAT)}"></span> high`;
    else if (ov === 'temp') ramp = `${AMBIENT}°C <span class="ramp" style="background:${rampCss(HEAT)}"></span> ${AMBIENT + 14}°C`;
    else if (ov === 'coverage') ramp = `Blind <span class="ramp" style="background:${rampCss(COV)}"></span> well covered`;
    const key = `legend:${ov}`;
    if ($('legend').dataset.key === key) return;
    $('legend').dataset.key = key;
    $('legend').innerHTML =
      (ramp ? `<span>${ramp}</span>` : '') +
      `<span><i class="dot" style="background:${C.accent}"></i>learning</span>` +
      `<span><i class="dot" style="background:${C.ok}"></i>normal</span>` +
      `<span><i class="dot" style="background:${C.warn}"></i>elevated</span>` +
      `<span><i class="dot" style="background:${C.bad}"></i>alarm</span>` +
      `<span><i class="dot" style="background:${C.troj}"></i>trojan (revealed)</span>` +
      `<span><i class="dot" style="background:${C.est}"></i>estimated location</span>`;
  }

  chip.addEventListener('click', ev => {
    const rect = chip.getBoundingClientRect();
    const x = (ev.clientX - rect.left) / rect.width * W, y = (ev.clientY - rect.top) / rect.height * H;
    if (placeMode) {
      const px = Math.min(W - .5, Math.max(.5, x)), py = Math.min(H - .5, Math.max(.5, y));
      if (REMOTE) api('/api/trojan/insert', { type: $('trojanType').value, x: px.toFixed(3), y: py.toFixed(3) });
      else sim.insertTrojan($('trojanType').value, px, py);
      placeMode = false; $('btnPlace').classList.remove('on');
    } else {
      let best = -1, bd = 3;
      for (const s of sim.sensors) { const d = Math.hypot(s.x - x, s.y - y); if (d < bd) { bd = d; best = s.id; } }
      if (best >= 0) select(best);
    }
    dirty = true;
  });

  // ---------- charts
  function drawPhaseStrip(ctx, x0, y, w, phases) {
    const n = phases.length; if (!n) return;
    const dx = w / Math.max(1, n - 1);
    for (let i = 0; i < n; i++) { ctx.fillStyle = PHASE_COL[phases[i]]; ctx.fillRect(x0 + i * dx, y, dx + 1, 4); }
  }

  function drawPowerChart() {
    const { ctx, w, h } = fit($('chartP'));
    ctx.clearRect(0, 0, w, h);
    const s = sim.sensors[selected]; if (!s) return;
    const hs = s.hist, n = hs.p.length; if (n < 2) return;
    const ok = i => Number.isFinite(hs.mu[i]);
    let lo = Infinity, hi = -Infinity;
    for (let i = 0; i < n; i++) {
      lo = Math.min(lo, hs.p[i]); hi = Math.max(hi, hs.p[i]);
      if (ok(i)) { lo = Math.min(lo, hs.mu[i] - 3 * hs.sd[i]); hi = Math.max(hi, hs.mu[i] + 3 * hs.sd[i]); }
    }
    const pad = (hi - lo) * .08 || 1; lo -= pad; hi += pad;
    const L = 34, R = 4, T = 4, B = 12, pw = w - L - R, ph = h - T - B;
    const X = i => L + pw * (1 - n / 400) + i / (n - 1) * pw * (n / 400);
    const Y = v => T + (1 - (v - lo) / (hi - lo)) * ph;
    axes(ctx, L, T, pw, ph, lo, hi);
    const first = hs.mu.findIndex(Number.isFinite);
    if (first >= 0) {
      ctx.fillStyle = 'rgba(255,255,255,.08)'; ctx.beginPath();
      for (let i = first; i < n; i++) ctx.lineTo(X(i), Y(hs.mu[i] + 3 * hs.sd[i]));
      for (let i = n - 1; i >= first; i--) ctx.lineTo(X(i), Y(hs.mu[i] - 3 * hs.sd[i]));
      ctx.fill();
      line(ctx, n, X, i => ok(i) ? Y(hs.mu[i]) : null, 'rgba(255,255,255,.65)', 1, [3, 3]);
    }
    line(ctx, n, X, i => Y(hs.p[i]), C.accent, 1.3);
    drawPhaseStrip(ctx, X(0), h - 4, X(n - 1) - X(0), hs.phase);
  }

  function drawScoreChart() {
    const { ctx, w, h } = fit($('chartS'));
    ctx.clearRect(0, 0, w, h);
    const s = sim.sensors[selected]; if (!s) return;
    const hs = s.hist, n = hs.score.length; if (n < 2) return;
    const thr = isFinite(s.thr) ? s.thr : null;
    let lo = -0.3, hi = thr ? thr * 1.5 : 1;
    for (const v of hs.score) { lo = Math.min(lo, v); hi = Math.max(hi, v); }
    const L = 34, R = 4, T = 4, B = 4, pw = w - L - R, ph = h - T - B;
    const X = i => L + pw * (1 - n / 400) + i / (n - 1) * pw * (n / 400);
    const Y = v => T + (1 - (v - lo) / (hi - lo)) * ph;
    axes(ctx, L, T, pw, ph, lo, hi);
    if (thr) {
      ctx.fillStyle = 'rgba(248,81,73,.10)'; ctx.fillRect(L, T, pw, Y(thr) - T);
      ctx.strokeStyle = C.bad; ctx.setLineDash([5, 4]); ctx.lineWidth = 1.2;
      ctx.beginPath(); ctx.moveTo(L, Y(thr)); ctx.lineTo(L + pw, Y(thr)); ctx.stroke(); ctx.setLineDash([]);
      ctx.fillStyle = C.bad; ctx.font = '11px system-ui'; ctx.fillText('threshold', L + 4, Y(thr) - 4);
    }
    line(ctx, n, X, i => Y(hs.score[i]), '#f0883e', 1.5);
  }

  function axes(ctx, L, T, pw, ph, lo, hi) {
    ctx.strokeStyle = C.line; ctx.lineWidth = 1; ctx.fillStyle = C.muted; ctx.font = '10px system-ui';
    ctx.textBaseline = 'middle';
    for (let k = 0; k <= 2; k++) {
      const v = lo + (hi - lo) * k / 2, y = T + (1 - k / 2) * ph;
      ctx.beginPath(); ctx.moveTo(L, y + .5); ctx.lineTo(L + pw, y + .5); ctx.stroke();
      ctx.fillText(Math.abs(v) >= 100 ? v.toFixed(0) : v.toFixed(1), 2, y);
    }
    ctx.textBaseline = 'alphabetic';
  }

  function line(ctx, n, X, Yf, col, lw, dash) {
    ctx.strokeStyle = col; ctx.lineWidth = lw; ctx.setLineDash(dash || []);
    ctx.beginPath(); let pen = false;
    for (let i = 0; i < n; i++) {
      const y = Yf(i);
      if (y === null) { pen = false; continue; }
      if (!pen) { ctx.moveTo(X(i), y); pen = true; } else ctx.lineTo(X(i), y);
    }
    ctx.stroke(); ctx.setLineDash([]);
  }

  const bars = $('bars');
  function drawBars() {
    const { ctx, w, h } = fit(bars);
    ctx.clearRect(0, 0, w, h);
    const S = sim.sensors, n = S.length, mon = sim.mode === 'monitor';
    const T = 6, B = 14, ph = h - T - B, maxR = 2;
    const bw = w / n;
    const Y = r => T + ph * (1 - Math.min(maxR, Math.max(0, r)) / maxR);
    ctx.strokeStyle = C.bad; ctx.setLineDash([4, 3]);
    ctx.beginPath(); ctx.moveTo(0, Y(1)); ctx.lineTo(w, Y(1)); ctx.stroke(); ctx.setLineDash([]);
    ctx.font = '9px system-ui'; ctx.textAlign = 'center';
    S.forEach((s, j) => {
      const r = mon ? s.ewma / s.thr : 0;
      ctx.fillStyle = s.alarm ? C.bad : mon ? scoreColor(r) : 'rgba(74,163,255,.35)';
      const y = mon ? Y(r) : Y(0) - 2;
      ctx.fillRect(j * bw + bw * .15, y, bw * .7, Y(0) - y);
      if (j === selected) { ctx.strokeStyle = '#fff'; ctx.lineWidth = 1.5; ctx.strokeRect(j * bw + bw * .15, y, bw * .7, Y(0) - y); }
      if (bw >= 12 || j % 2 === 0) { ctx.fillStyle = C.muted; ctx.fillText(s.id, j * bw + bw / 2, h - 3); }
    });
    ctx.textAlign = 'start';
    if (!mon) { ctx.fillStyle = C.muted; ctx.font = '12px system-ui'; ctx.fillText('Calibrating: thresholds not set yet', 8, T + 14); }
  }
  bars.addEventListener('click', ev => {
    const rect = bars.getBoundingClientRect();
    select(Math.min(sim.sensors.length - 1, Math.floor((ev.clientX - rect.left) / rect.width * sim.sensors.length)));
  });

  // ---------- status + log
  function setPill(id, cls) { $(id).className = 'pill ' + (cls || ''); }
  function updateStatus() {
    $('stCycle').textContent = sim.t;
    const m = sim.mode;
    if (m === 'learn') { $('stMode').textContent = `Learning baseline ${Math.floor(sim.t / sim.calibLearn * 100)}%`; setPill('stModePill', 'cal'); }
    else if (m === 'thresh') { $('stMode').textContent = `Setting thresholds ${Math.floor((sim.t - sim.calibLearn) / (sim.calibEnd - sim.calibLearn) * 100)}%`; setPill('stModePill', 'cal'); }
    else { $('stMode').textContent = 'Monitoring'; setPill('stModePill', 'good'); }
    $('stPhase').innerHTML = `<i class="dot" style="background:${PHASE_COL[sim.phase]}"></i>${PHASES[sim.phase]}`;
    const alarms = sim.sensors.filter(s => s.alarm).length;
    if (m !== 'monitor') { $('stSys').textContent = 'Calibrating'; setPill('stSysPill'); }
    else if (alarms) { $('stSys').textContent = `⚠ ALERT · ${alarms} sensor${alarms > 1 ? 's' : ''}`; setPill('stSysPill', 'alert'); }
    else { $('stSys').textContent = 'Normal'; setPill('stSysPill', 'good'); }
    $('stCov').textContent = `${(sim.coveragePct * 100).toFixed(0)}%`;
    const tr = sim.trojan;
    if (tr && tr.detectedAt !== null) {
      $('stLat').textContent = tr.firstActive === null ? 'pre-trigger' : `${Math.max(0, tr.detectedAt - tr.firstActive)} cyc`;
    } else $('stLat').textContent = tr ? 'undetected' : '—';
    $('stLoc').textContent = sim.est && sim.est.err !== undefined ? `${sim.est.err.toFixed(1)} tiles` : '—';
    if (REMOTE) {
      const r = sim.rt;
      if (!sim.connected) {
        $('stEngine').textContent = 'C++ · disconnected (retrying)'; setPill('stEnginePill', 'alert');
        $('stEnginePill').title = 'Lost the connection to the backend. Start it again (VS Code task or make run); this page reconnects by itself.';
      }
      else if (r) {
        const hz = r.actualHz >= 1000 ? `${(r.actualHz / 1000).toFixed(1)}k` : r.actualHz.toFixed(0);
        $('stEngine').textContent = `C++ · ${hz} cyc/s · ${r.stepUs.toFixed(0)} µs/step`;
        setPill('stEnginePill', r.throttles ? 'warn' : 'good');
        $('stEnginePill').title = `target ${sim.targetHz} Hz, actual ${r.actualHz.toFixed(0)} Hz\nstep: avg ${r.stepUs.toFixed(1)} µs, max ${r.maxStepUs.toFixed(1)} µs\nwake-up jitter ${r.jitterUs.toFixed(0)} µs\ndeadline overruns ${r.overruns}, watchdog throttles ${r.throttles}\nbackend CPU ${r.cpuPct.toFixed(0)}%, live viewers ${r.viewers}`;
      }
    }

    const s = sim.sensors[selected];
    if (s) {
      $('selName').textContent = `S${s.id}`;
      const blk = BLOCKS[sim.blockOf[Math.floor(s.y) * W + Math.floor(s.x)]].name;
      $('selPos').textContent = `(${s.x.toFixed(1)}, ${s.y.toFixed(1)}) · ${blk}`;
      $('selScore').textContent = isFinite(s.thr) ? `${s.ewma.toFixed(2)} / ${s.thr.toFixed(2)}${s.alarm ? ' · ALARM' : ''}` : 'threshold pending';
    }
  }

  function renderLog() {
    const reveal = $('reveal').checked;
    const html = sim.logs.slice(-200).reverse().map(e => {
      let msg = e.msg;
      if (e.kind === 'trojan' && msg.startsWith('[hidden]')) {
        msg = reveal ? msg.replace('[hidden] ', '') : 'A trojan has been planted somewhere on the die (tick "Reveal" to see where).';
      }
      return `<div class="${e.kind}"><span class="t">${String(e.t).padStart(5, ' ')}</span>${msg.replace(/</g, '&lt;')}</div>`;
    }).join('');
    $('log').innerHTML = html;
  }

  // ---------- main loop
  function frame() {
    if (running && !REMOTE) {
      const n = +$('speed').value;
      for (let k = 0; k < n; k++) sim.step();
      dirty = true;
    }
    if (sim.sensors.some(s => s.alarm)) dirty = true;      // keep alarm pulse animating
    if (dirty) {
      drawChip(); drawBars(); drawPowerChart(); drawScoreChart(); updateStatus(); updateLegend();
      dirty = false;
    }
    if (logDirty) { renderLog(); logDirty = false; }
    requestAnimationFrame(frame);
  }

  // ---------- Monte-Carlo experiment
  const COUNTS = [4, 8, 12, 16, 24, 32, 48];
  async function remoteSweep() {
    expRunning = true; $('btnExp').disabled = true;
    const j = await api('/api/sweep/start', { trials: $('expTrials').value, type: $('expType').value });
    let s = { running: !!(j && j.ok) };
    while (s.running) {
      await new Promise(r => setTimeout(r, 250));
      try {
        s = await (await fetch('/api/sweep' + (TOKEN ? `?token=${encodeURIComponent(TOKEN)}` : ''), { cache: 'no-store' })).json();
      } catch (e) { break; }
      $('expProg').style.width = `${s.done / s.total * 100}%`;
      if (s.results.length) drawExp(s.results, `C++ backend: ${s.done} trials on ${s.threads} threads in ${(s.elapsedMs / 1000).toFixed(2)} s.`);
    }
    expRunning = false; $('btnExp').disabled = false;
  }

  $('btnExp').onclick = async () => {
    if (expRunning) return;
    if (REMOTE) return remoteSweep();
    const t0 = performance.now();
    expRunning = true; $('btnExp').disabled = true;
    const wasRunning = running; running = false; $('btnRun').textContent = '▶ Run';
    const p = params(), trials = +$('expTrials').value, type = $('expType').value;
    const results = [];
    const total = COUNTS.length * trials; let done = 0;
    for (const n of COUNTS) {
      const rs = [];
      for (let i = 0; i < trials; i++) {
        rs.push(runTrial(Object.assign({}, p, { nSensors: n, seed: (p.seed * 7919 + n * 104729 + i * 31337) >>> 0, type, trialIndex: i })));
        done++; $('expProg').style.width = `${done / total * 100}%`;
        await new Promise(r => setTimeout(r, 0));
      }
      const det = rs.filter(r => r.detected);
      results.push({
        n,
        det: det.length / rs.length,
        fa: rs.filter(r => r.fa).length / rs.length,
        lat: det.length ? median(det.map(r => r.latency)) : null,
        loc: det.filter(r => r.locErr !== null).length ? median(det.filter(r => r.locErr !== null).map(r => r.locErr)) : null,
        cov: rs.reduce((a, r) => a + r.coverage, 0) / rs.length,
      });
      drawExp(results, `Browser JS: ${done} trials in ${((performance.now() - t0) / 1000).toFixed(2)} s.`);
    }
    expRunning = false; $('btnExp').disabled = false;
    if (wasRunning) { running = true; $('btnRun').textContent = '⏸ Pause'; }
  };

  function drawExp(results, note) {
    const cv = $('expChart'); cv.style.display = 'block';
    const { ctx, w, h } = fit(cv);
    ctx.clearRect(0, 0, w, h);
    const L = 34, R = 8, T = 16, B = 18, pw = w - L - R, ph = h - T - B;
    const X = i => L + (i + .5) / COUNTS.length * pw;
    const Y = v => T + (1 - v) * ph;
    ctx.strokeStyle = C.line; ctx.fillStyle = C.muted; ctx.font = '10px system-ui';
    for (const v of [0, .5, 1]) { ctx.beginPath(); ctx.moveTo(L, Y(v) + .5); ctx.lineTo(L + pw, Y(v) + .5); ctx.stroke(); ctx.fillText(`${v * 100}%`, 2, Y(v) + 3); }
    ctx.textAlign = 'center';
    COUNTS.forEach((n, i) => ctx.fillText(n, X(i), h - 4));
    ctx.textAlign = 'start';
    const series = [['det', C.ok, 'detection rate'], ['cov', C.accent, 'die coverage'], ['fa', C.warn, 'false-alarm rate']];
    series.forEach(([k, col]) => {
      ctx.strokeStyle = col; ctx.fillStyle = col; ctx.lineWidth = 2; ctx.beginPath();
      results.forEach((r, i) => { i ? ctx.lineTo(X(i), Y(r[k])) : ctx.moveTo(X(i), Y(r[k])); });
      ctx.stroke();
      results.forEach((r, i) => { ctx.beginPath(); ctx.arc(X(i), Y(r[k]), 3, 0, Math.PI * 2); ctx.fill(); });
    });
    let lx = L;
    ctx.font = '11px system-ui';
    series.forEach(([, col, label]) => { ctx.fillStyle = col; ctx.fillRect(lx, 4, 10, 3); ctx.fillStyle = C.text; ctx.fillText(label, lx + 14, 9); lx += ctx.measureText(label).width + 30; });

    $('expTable').innerHTML = `<table><tr><th>Sensors</th><th>Detect</th><th>Med. latency</th><th>Med. loc err</th><th>False alarm</th></tr>` +
      results.map(r => `<tr><td>${r.n}</td><td>${(r.det * 100).toFixed(0)}%</td><td>${r.lat === null ? '—' : r.lat.toFixed(0) + ' cyc'}</td><td>${r.loc === null ? '—' : r.loc.toFixed(1) + ' tiles'}</td><td>${(r.fa * 100).toFixed(0)}%</td></tr>`).join('') +
      `</table><p class="hint">Sensor counts tested: ${COUNTS.join(', ')}. Latency is counted from payload activation. ${note || ''}</p>`;
  }

  (async () => {
    REMOTE = await detectBackend();
    if (REMOTE) {
      sim = new RemoteSim();
      $('speedHint').textContent = 'cycles per second, run in real time by the C++ backend';
      $('oSpeed').textContent = `${$('speed').value * 60}/s`;
      connect();
    } else {
      $('stEngine').textContent = 'JS (in browser)';
      $('stEnginePill').title = 'The simulation is running in this browser tab. For the real-time C++ backend, in VS Code run Terminal \u25B8 Run Task\u2026 \u25B8 "Trojan Sentinel: run (choose port)" (or press Cmd+Shift+B). It opens this page served by the backend.';
      reset();
      if (location.protocol.startsWith('http')) sim.log('info', `C++ backend not found at ${location.host}, so the simulation runs in your browser. To use the backend, run the VS Code task "Trojan Sentinel: run (choose port)" (Cmd+Shift+B).`);
    }
    requestAnimationFrame(frame);
  })();
})();
