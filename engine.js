/* ============================================================================
 * Trojan Sentinel — simulation engine
 *
 * Models a 32x32-tile SoC die, its switching activity, power, EM and thermal
 * side channels, a set of randomly placed on-chip sensors, hardware trojans,
 * and a detector that learns a "golden" baseline and then monitors for drift.
 *
 * Runs in the browser (window.TS) and in Node (module.exports) unchanged.
 * ========================================================================== */
(function (root) {
  'use strict';

  const W = 32, H = 32, NC = W * H;
  const AMBIENT = 45;                       // °C
  const PHASES = ['IDLE', 'COMPUTE', 'MEMORY', 'CRYPTO'];

  // Floorplan: each block has a per-workload-phase switching activity (0..1)
  const BLOCKS = [
    { name: 'ALU-0',    x0: 0,  y0: 0,  x1: 11, y1: 10, act: [.08, .70, .25, .30], f: .031 },
    { name: 'ALU-1',    x0: 12, y0: 0,  x1: 23, y1: 10, act: [.08, .60, .20, .25], f: .027 },
    { name: 'CTRL',     x0: 24, y0: 0,  x1: 31, y1: 10, act: [.15, .45, .40, .40], f: .043 },
    { name: 'REGFILE',  x0: 0,  y0: 11, x1: 7,  y1: 20, act: [.10, .55, .35, .45], f: .037 },
    { name: 'L2 CACHE', x0: 8,  y0: 11, x1: 31, y1: 20, act: [.05, .20, .70, .25], f: .019 },
    { name: 'AES',      x0: 0,  y0: 21, x1: 13, y1: 31, act: [.02, .05, .05, .80], f: .051 },
    { name: 'I/O',      x0: 14, y0: 21, x1: 23, y1: 31, act: [.05, .15, .30, .20], f: .023 },
    { name: 'MEM CTRL', x0: 24, y0: 21, x1: 31, y1: 31, act: [.05, .10, .65, .15], f: .033 },
  ];

  // Trojan catalogue. radius in tiles, amp = extra switching activity at full payload.
  const TROJANS = {
    timebomb:   { label: 'Time-bomb (counter trigger)',  radius: 2,   amp: .60,
                  desc: 'Dormant counter; after N cycles the payload switches on and stays on.' },
    rare:       { label: 'Rare-event / cheat-code',      radius: 2,   amp: .70,
                  desc: 'Fires short bursts only when a rare input pattern appears.' },
    covert:     { label: 'Covert-channel key leaker',    radius: 1.5, amp: .45,
                  desc: 'Modulates switching with secret-key bits to leak them (always on).' },
    heater:     { label: 'Power virus / thermal DoS',    radius: 3,   amp: 1.1,
                  desc: 'After its trigger, ramps heavy switching to overheat the die.' },
    parametric: { label: 'Parametric (always-on, tiny)', radius: 1,   amp: .18,
                  desc: 'A handful of extra gates always toggling. Hardest to see.' },
  };

  // Detector feature weights: [power, EM, thermal]
  const FEAT_W = [0.5, 0.35, 0.15];
  const FEAT_NAMES = ['power', 'EM', 'thermal'];
  const SIGMA_FLOOR = [0.05, 0.03, 0.15]; // sensor resolution floors (thermal diode ≈ 0.15 °C)
  const PERSIST = 3;        // cycles above threshold before an alarm latches
  const HIST = 400;         // samples of per-sensor history kept for plots

  // ---------------------------------------------------------------- RNG
  function mulberry32(a) {
    return function () {
      a |= 0; a = (a + 0x6D2B79F5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }
  class RNG {
    constructor(seed) { this.r = mulberry32(seed >>> 0); this.spare = null; }
    next() { return this.r(); }
    range(a, b) { return a + (b - a) * this.r(); }
    int(a, b) { return Math.floor(this.range(a, b + 1)); }
    gauss() {
      if (this.spare !== null) { const s = this.spare; this.spare = null; return s; }
      let u, v, s;
      do { u = this.r() * 2 - 1; v = this.r() * 2 - 1; s = u * u + v * v; } while (s >= 1 || s === 0);
      const m = Math.sqrt(-2 * Math.log(s) / s);
      this.spare = v * m; return u * m;
    }
    shuffle(a) { for (let i = a.length - 1; i > 0; i--) { const j = this.int(0, i); [a[i], a[j]] = [a[j], a[i]]; } return a; }
  }

  function median(arr) {
    const a = Float64Array.from(arr).sort();
    const m = a.length >> 1;
    return a.length % 2 ? a[m] : (a[m - 1] + a[m]) / 2;
  }

  // ---------------------------------------------------------------- sensors
  function placeSensors(n, mode, rng) {
    const pts = [];
    for (let k = 0; k < n; k++) {
      if (mode === 'spread') {
        // Mitchell's best-candidate: still random, but avoids clumping
        let best = null, bd = -1;
        for (let c = 0; c < 20; c++) {
          const p = { x: rng.range(0.5, W - 0.5), y: rng.range(0.5, H - 0.5) };
          let d = Infinity;
          for (const q of pts) d = Math.min(d, Math.hypot(p.x - q.x, p.y - q.y));
          if (d > bd) { bd = d; best = p; }
        }
        pts.push(best);
      } else {
        pts.push({ x: rng.range(0.5, W - 0.5), y: rng.range(0.5, H - 0.5) });
      }
    }
    return pts;
  }

  function makeSensor(id, x, y, sigma) {
    const R = 2.5 * sigma, idx = [], w = [];
    let ws = 0;
    for (let cy = Math.max(0, Math.floor(y - R)); cy <= Math.min(H - 1, Math.ceil(y + R)); cy++) {
      for (let cx = Math.max(0, Math.floor(x - R)); cx <= Math.min(W - 1, Math.ceil(x + R)); cx++) {
        const d2 = (cx + .5 - x) ** 2 + (cy + .5 - y) ** 2;
        if (d2 > R * R) continue;
        const wi = Math.exp(-d2 / (2 * sigma * sigma));
        idx.push(cy * W + cx); w.push(wi); ws += wi;
      }
    }
    return {
      id, x, y, sigma,
      idx: Int32Array.from(idx), w: Float32Array.from(w), ws,
      // Golden model: per-feature linear regression on workload activity counters
      Xty: FEAT_NAMES.map(() => new Float64Array(D)), yy: [0, 0, 0],
      beta: FEAT_NAMES.map(() => new Float64Array(D)), sigma2: [1, 1, 1],
      read: [0, 0, 0], pred: [0, 0, 0], z: [0, 0, 0], d: 0,
      ewma: 0, thr: Infinity, maxScore: -Infinity, eN: 0, eM: 0, eS: 0, over: 0,
      alarm: false, alarmAt: null,
      hist: { p: [], mu: [], sd: [], score: [], phase: [] },
    };
  }

  // Context vector the golden model sees each cycle: what the workload SHOULD be
  // doing, as reported by per-block activity/performance counters.
  // [bias, nominal(8), slow thermal lag(8), slower lag(8), |Δnominal|(8)]
  const NB = BLOCKS.length, D = 1 + 4 * NB;
  const range = (a, n) => Array.from({ length: n }, (_, i) => a + i);
  // Which context features each channel's model may use (physics-informed)
  const MASKS = [
    [0, ...range(1, NB)],                                  // power   ← current activity
    [0, ...range(1, NB), ...range(1 + 3 * NB, NB)],        // EM      ← activity + its change
    [0, ...range(1, NB), ...range(1 + NB, 2 * NB)],        // thermal ← activity + thermal lags
  ];

  // Solve (A) x = b for SPD A (D×D) via Cholesky; A is overwritten with L.
  function cholesky(A, n) {
    for (let j = 0; j < n; j++) {
      let s = A[j * n + j];
      for (let k = 0; k < j; k++) s -= A[j * n + k] ** 2;
      const L = Math.sqrt(Math.max(s, 1e-12));
      A[j * n + j] = L;
      for (let i = j + 1; i < n; i++) {
        let t = A[i * n + j];
        for (let k = 0; k < j; k++) t -= A[i * n + k] * A[j * n + k];
        A[i * n + j] = t / L;
      }
    }
  }
  function cholSolve(L, b, n) {
    const y = new Float64Array(n);
    for (let i = 0; i < n; i++) { let s = b[i]; for (let k = 0; k < i; k++) s -= L[i * n + k] * y[k]; y[i] = s / L[i * n + i]; }
    for (let i = n - 1; i >= 0; i--) { let s = y[i]; for (let k = i + 1; k < n; k++) s -= L[k * n + i] * y[k]; y[i] = s / L[i * n + i]; }
    return y;
  }
  const dot = (a, b) => { let s = 0; for (let i = 0; i < a.length; i++) s += a[i] * b[i]; return s; };

  // ---------------------------------------------------------------- trojans
  function makeTrojan(type, cx, cy, t, rng) {
    const spec = TROJANS[type];
    const r = spec.radius, cells = [];
    for (let y = Math.floor(cy - r - 1); y <= Math.ceil(cy + r + 1); y++) {
      for (let x = Math.floor(cx - r - 1); x <= Math.ceil(cx + r + 1); x++) {
        if (x < 0 || y < 0 || x >= W || y >= H) continue;
        const d = Math.hypot(x + .5 - cx, y + .5 - cy);
        if (d <= r + 0.5) cells.push({ i: y * W + x, f: 1 - 0.5 * Math.min(1, d / (r + 0.5)) });
      }
    }
    const alwaysOn = type === 'covert' || type === 'parametric';
    return {
      type, spec, x: cx, y: cy, cells, insertedAt: t,
      trigAt: type === 'timebomb' ? t + rng.int(150, 400) : type === 'heater' ? t + rng.int(100, 250) : t,
      key: Array.from({ length: 32 }, () => (rng.next() < .5 ? 1 : 0)),
      burstLeft: 0, level: 0, active: false,
      firstActive: alwaysOn ? t : null,
      detectedAt: null, duringCalibration: false,
    };
  }

  function trojanLevel(tr, t, rng) {
    switch (tr.type) {
      case 'timebomb': return t >= tr.trigAt ? 1 : 0;
      case 'rare':
        if (tr.burstLeft > 0) { tr.burstLeft--; return 1; }
        if (rng.next() < 0.006) { tr.burstLeft = rng.int(25, 50); return 1; }
        return 0;
      case 'covert': return tr.key[Math.floor((t - tr.insertedAt) / 16) % 32];
      case 'heater': return t < tr.trigAt ? 0 : Math.min(1, (t - tr.trigAt) / 60);
      case 'parametric': return 1;
    }
    return 0;
  }

  // ---------------------------------------------------------------- simulator
  const DEFAULTS = {
    seed: 7, nSensors: 12, placement: 'uniform', sigma: 3,
    calibCycles: 1500, margin: 1.4, lambda: 0.06, warmup: 200,
  };

  class Sim {
    constructor(opts) {
      this.o = Object.assign({}, DEFAULTS, opts || {});
      const o = this.o;
      this.rng = new RNG(o.seed);
      this.envRng = new RNG((o.seed * 2654435761) >>> 0);   // trojan placement etc.

      this.blockOf = new Int8Array(NC);
      BLOCKS.forEach((b, k) => {
        for (let y = b.y0; y <= b.y1; y++) for (let x = b.x0; x <= b.x1; x++) this.blockOf[y * W + x] = k;
      });
      // Process variation: every die is slightly different (part of its fingerprint)
      this.procVar = new Float32Array(NC).map(() => 1 + 0.08 * this.rng.gauss());
      this.blockPhase = BLOCKS.map(() => this.rng.range(0, Math.PI * 2));

      this.act = new Float32Array(NC);
      this.prev = new Float32Array(NC);
      this.temp = new Float32Array(NC).fill(AMBIENT);
      this.tmp = new Float32Array(NC);
      this.power = 0; this.g = 1;
      this.ctx = new Float64Array(D); this.ctx[0] = 1;
      this.nomPrev = new Float64Array(NB);
      this.XtX = new Float64Array(D * D); this.nLearn = 0;

      this.calibLearn = Math.round(o.calibCycles * 0.6);
      this.calibEnd = o.calibCycles;

      this.sensors = placeSensors(o.nSensors, o.placement, this.rng)
        .map((p, i) => makeSensor(i, p.x, p.y, o.sigma));
      this.computeCoverage();

      this.trojan = null;
      this.falseAlarms = 0;
      this.est = null;
      this.logs = [];
      this.onLog = null;

      // Phase schedule: calibration runs a shuffled "golden test program" that
      // exercises every workload phase; monitoring runs random field workloads.
      this.phaseQueue = [];
      this.t = 0;
      this.phase = 0; this.phaseLeft = 0; this.nextPhase();

      // Let the die reach thermal steady state before learning anything
      for (let k = 0; k < o.warmup; k++) this.physics();
      this.t = 0; this.phaseQueue = []; this.nextPhase();
    }

    get mode() { return this.t < this.calibLearn ? 'learn' : this.t < this.calibEnd ? 'thresh' : 'monitor'; }

    log(kind, msg) {
      const e = { t: this.t, kind, msg };
      this.logs.push(e); if (this.logs.length > 300) this.logs.shift();
      if (this.onLog) this.onLog(e);
    }

    nextPhase() {
      const r = this.rng;
      if (this.t < this.calibEnd) {
        // golden test program: every phase gets equal time, in shuffled order
        if (!this.phaseQueue.length) {
          do { this.phaseQueue = r.shuffle([0, 1, 2, 3]); } while (this.phaseQueue[3] === this.phase);
        }
        this.phase = this.phaseQueue.pop();
        this.phaseLeft = Math.max(30, Math.round(this.calibLearn / 8 + r.int(-15, 15)));
      } else {
        let p; do { p = r.int(0, 3); } while (p === this.phase);
        this.phase = p; this.phaseLeft = r.int(60, 220);
      }
    }

    computeCoverage() {
      const s2 = 2 * this.o.sigma ** 2;
      this.coverage = new Float32Array(NC);
      let covered = 0;
      for (let i = 0; i < NC; i++) {
        const x = (i % W) + .5, y = Math.floor(i / W) + .5;
        let m = 0;
        for (const s of this.sensors) m = Math.max(m, Math.exp(-((x - s.x) ** 2 + (y - s.y) ** 2) / s2));
        this.coverage[i] = m;
        if (m > Math.exp(-2)) covered++;           // within 2σ of some sensor
      }
      this.coveragePct = covered / NC;
    }

    // ---- one clock "epoch" of chip physics
    physics() {
      const r = this.rng, ph = this.phase, t = this.t;
      if (--this.phaseLeft <= 0) this.nextPhase();
      this.prev.set(this.act);
      const g = this.g = 1 + 0.03 * r.gauss();                  // supply / global noise
      const mod = BLOCKS.map((b, k) => 1 + 0.12 * Math.sin(t * b.f + this.blockPhase[k]));
      const c = this.ctx;
      for (let b = 0; b < NB; b++) {
        const nom = BLOCKS[b].act[ph] * mod[b];
        c[1 + b] = nom;
        c[1 + NB + b] += 0.06 * (nom - c[1 + NB + b]);
        c[1 + 2 * NB + b] += 0.015 * (nom - c[1 + 2 * NB + b]);
        c[1 + 3 * NB + b] = Math.abs(nom - this.nomPrev[b]);
        this.nomPrev[b] = nom;
      }
      const act = this.act;
      let pw = 0;
      for (let i = 0; i < NC; i++) {
        const b = this.blockOf[i];
        let a = BLOCKS[b].act[ph] * this.procVar[i] * mod[b] * (1 + 0.15 * r.gauss()) * g + 0.02; // +clock tree
        act[i] = a < 0 ? 0 : a;
      }
      const tr = this.trojan;
      if (tr) {
        const lvl = trojanLevel(tr, t, r);
        tr.level = lvl;
        tr.active = lvl > 0 || tr.type === 'covert' || tr.type === 'parametric';
        if (lvl > 0 && tr.firstActive === null) tr.firstActive = t;
        for (const c of tr.cells) {
          // trigger logic always toggles a little; payload scales with level
          act[c.i] += 0.025 * c.f + tr.spec.amp * lvl * c.f * (1 + 0.1 * r.gauss());
        }
      }
      for (let i = 0; i < NC; i++) pw += act[i];
      this.power = pw;

      // Thermal: explicit diffusion + Joule heating + cooling to ambient
      const T = this.temp, N = this.tmp;
      for (let y = 0; y < H; y++) {
        for (let x = 0; x < W; x++) {
          const i = y * W + x, Ti = T[i];
          const lap = (x > 0 ? T[i - 1] : Ti) + (x < W - 1 ? T[i + 1] : Ti)
                    + (y > 0 ? T[i - W] : Ti) + (y < H - 1 ? T[i + W] : Ti) - 4 * Ti;
          N[i] = Ti + 0.2 * lap + 0.5 * act[i] - 0.05 * (Ti - AMBIENT);
        }
      }
      this.temp = N; this.tmp = T;
    }

    // ---- each sensor integrates its neighbourhood (Gaussian sensitivity kernel)
    sense() {
      const r = this.rng, act = this.act, prev = this.prev, T = this.temp;
      for (const s of this.sensors) {
        let p = 0, em = 0, tt = 0;
        const idx = s.idx, w = s.w;
        for (let k = 0; k < idx.length; k++) {
          const i = idx[k], wk = w[k];
          p += wk * act[i];
          em += wk * Math.abs(act[i] - prev[i]);
          tt += wk * T[i];
        }
        s.read[0] = p + 0.15 * r.gauss();               // local current sensor
        s.read[1] = em + 0.08 * r.gauss();              // EM / di-dt probe
        s.read[2] = tt / s.ws + 0.05 * r.gauss();       // thermal diode
      }
    }

    detect() {
      const mode = this.mode, S = this.sensors, t = this.t, c = this.ctx;

      if (mode === 'learn') {
        // Phase 1: learn the golden model — how each sensor responds to the
        // workload on a trojan-free (trusted) run. Accumulate normal equations.
        for (let i = 0; i < D; i++) { const ci = c[i]; for (let j = 0; j < D; j++) this.XtX[i * D + j] += ci * c[j]; }
        this.nLearn++;
        for (const s of S) for (let f = 0; f < 3; f++) {
          const y = s.read[f], v = s.Xty[f];
          for (let i = 0; i < D; i++) v[i] += c[i] * y;
          s.yy[f] += y * y;
        }
        if (t === this.calibLearn - 1) this.fitModel();
      } else {
        // Score: weighted residual z-score across channels
        const raw = new Float64Array(S.length);
        S.forEach((s, j) => {
          let d = 0;
          for (let f = 0; f < 3; f++) {
            const p = dot(s.beta[f], c);
            s.pred[f] = p;
            const z = (s.read[f] - p) / Math.sqrt(s.sigma2[f]);
            s.z[f] = z; d += FEAT_W[f] * z;
          }
          raw[j] = d;
        });
        // Common-mode rejection: subtract the chip-wide median deviation so
        // global effects (supply noise) don't look like a local trojan
        const med = S.length >= 3 ? median(raw) : 0;
        const lam = this.o.lambda;
        S.forEach((s, j) => {
          s.d = raw[j] - med;
          s.ewma = lam * s.d + (1 - lam) * s.ewma;
        });

        if (mode === 'thresh') {
          // Phase 2: run the detector on known-clean data to set per-sensor thresholds
          for (const s of S) {
            s.maxScore = Math.max(s.maxScore, s.ewma);
            s.eN++; const d = s.ewma - s.eM; s.eM += d / s.eN; s.eS += d * (s.ewma - s.eM);
          }
          if (t === this.calibEnd - 1) {
            // threshold = the larger of (worst clean score × margin) and (mean + 6σ of clean score), floor 0.5
            for (const s of S) {
              const sdE = Math.sqrt(s.eS / Math.max(1, s.eN - 1));
              s.thr = Math.max(0.5, s.maxScore * this.o.margin, s.eM + 6 * sdE);
            }
            this.log('info', `Calibration complete. Per-sensor thresholds set (margin ×${this.o.margin}). Monitoring started.`);
          }
        } else {
          // Phase 3: continuous monitoring
          for (const s of S) {
            s.over = s.ewma > s.thr ? s.over + 1 : 0;
            if (!s.alarm && s.over >= PERSIST) {
              s.alarm = true; s.alarmAt = t;
              const dom = s.z.map((z, f) => [Math.abs(z), f]).sort((a, b) => b[0] - a[0])[0][1];
              const tr = this.trojan;
              if (!tr) {
                this.falseAlarms++;
                this.log('fa', `S${s.id} alarm (score ${s.ewma.toFixed(2)} > ${s.thr.toFixed(2)}) — no trojan present: FALSE ALARM`);
              } else {
                this.log('alarm', `S${s.id} ALARM — score ${s.ewma.toFixed(2)} > thr ${s.thr.toFixed(2)}, dominant channel: ${FEAT_NAMES[dom]}`);
                if (tr.detectedAt === null) {
                  tr.detectedAt = t;
                  const lat = tr.firstActive === null ? null : Math.max(0, t - tr.firstActive);
                  this.log('detect', lat === null
                    ? `TROJAN DETECTED from trigger-logic leakage before payload activation (cycle ${t})`
                    : `TROJAN DETECTED at cycle ${t}, latency ${lat} cycles after activation`);
                }
              }
            }
          }
          if (t % 4 === 0) this.localize();
        }
      }

      // history for plotting
      for (const s of S) {
        const h = s.hist;
        const fitted = mode !== 'learn';
        h.p.push(s.read[0]); h.mu.push(fitted ? s.pred[0] : NaN); h.sd.push(fitted ? Math.sqrt(s.sigma2[0]) : NaN); h.score.push(s.ewma); h.phase.push(this.phase);
        if (h.p.length > HIST) { h.p.shift(); h.mu.shift(); h.sd.shift(); h.score.shift(); h.phase.shift(); }
      }
    }

    fitModel() {
      const n = this.nLearn, X = this.XtX;
      for (let f = 0; f < 3; f++) {
        const m = MASKS[f], k = m.length;
        const A = new Float64Array(k * k);
        for (let i = 0; i < k; i++) for (let j = 0; j < k; j++) A[i * k + j] = X[m[i] * D + m[j]];
        for (let i = 1; i < k; i++) A[i * k + i] += 1e-6 * n;          // ridge
        cholesky(A, k);
        for (const s of this.sensors) {
          const b = Float64Array.from(m, i => s.Xty[f][i]);
          const bs = cholSolve(A, b, k);
          const beta = new Float64Array(D);
          m.forEach((i, j) => { beta[i] = bs[j]; });
          s.beta[f] = beta;
          // residual variance: (y'y − 2β'X'y + β'X'Xβ) / (n − k)
          let q = 0;
          for (const i of m) { let r = 0; for (const j of m) r += X[i * D + j] * beta[j]; q += beta[i] * r; }
          s.sigma2[f] = Math.max((s.yy[f] - 2 * dot(beta, s.Xty[f]) + q) / Math.max(1, n - k), SIGMA_FLOOR[f] ** 2);
        }
      }
    }

    // Matched-filter localization: which tile best explains the pattern of
    // sensor anomaly scores, given each sensor's spatial sensitivity?
    localize() {
      const S = this.sensors;
      if (!S.some(s => s.alarm)) { this.est = null; return; }
      const r = S.map(s => Math.max(0, s.ewma / s.thr));
      const s2 = 2 * this.o.sigma ** 2;
      let best = -1, bx = 0, by = 0;
      for (let y = 0; y < H; y++) for (let x = 0; x < W; x++) {
        let num = 0, den = 0;
        for (let j = 0; j < S.length; j++) {
          const g = Math.exp(-((x + .5 - S[j].x) ** 2 + (y + .5 - S[j].y) ** 2) / s2);
          num += g * r[j]; den += g * g;
        }
        const sc = num / Math.sqrt(den + 0.05);
        if (sc > best) { best = sc; bx = x + .5; by = y + .5; }
      }
      this.est = { x: bx, y: by };
      if (this.trojan) this.est.err = Math.hypot(bx - this.trojan.x, by - this.trojan.y);
    }

    step() {
      if (this.t === 0) this.log('info', `Calibration started: learning golden baseline for ${this.calibLearn} cycles, then ${this.calibEnd - this.calibLearn} cycles to set thresholds.`);
      if (this.t === this.calibLearn) this.log('info', 'Baseline learned. Validating on clean data to set thresholds…');
      this.physics();
      this.sense();
      this.detect();
      this.t++;
    }

    insertTrojan(type, x, y) {
      if (x === undefined) {
        x = this.envRng.range(1, W - 1); y = this.envRng.range(1, H - 1);
      }
      this.trojan = makeTrojan(type, x, y, this.t, this.envRng);
      const tr = this.trojan;
      const blk = BLOCKS[this.blockOf[Math.floor(y) * W + Math.floor(x)]].name;
      if (this.mode !== 'monitor') {
        tr.duringCalibration = true;
        this.log('warn', `Trojan present during calibration — its always-on footprint will be learned as "normal" (golden-model contamination).`);
      }
      this.log('trojan', `[hidden] ${TROJANS[type].label} inserted in ${blk} at (${x.toFixed(1)}, ${y.toFixed(1)})`);
      return tr;
    }

    removeTrojan() {
      if (this.trojan) this.log('trojan', 'Trojan removed.');
      this.trojan = null; this.est = null;
    }

    clearAlarms() {
      for (const s of this.sensors) { s.alarm = false; s.alarmAt = null; s.over = 0; }
      this.est = null;
    }

    nearestSensorDist(x, y) {
      let m = Infinity;
      for (const s of this.sensors) m = Math.min(m, Math.hypot(s.x - x, s.y - y));
      return m;
    }
  }

  // ---------------------------------------------------------------- experiments
  // One Monte-Carlo trial: calibrate, monitor clean (false-alarm check),
  // then insert a trojan at a random spot and see if/when it is caught.
  function runTrial(opts) {
    const o = Object.assign({ cleanCycles: 400, attackCycles: 700 }, opts);
    const sim = new Sim(o);
    while (sim.t < sim.calibEnd) sim.step();
    for (let k = 0; k < o.cleanCycles; k++) sim.step();
    const fa = sim.falseAlarms > 0;
    sim.clearAlarms();
    const types = Object.keys(TROJANS);
    const type = o.type === 'all' ? types[o.trialIndex % types.length] : o.type;
    const tr = sim.insertTrojan(type);
    let k = 0;
    for (; k < o.attackCycles && tr.detectedAt === null; k++) sim.step();
    let locErr = null, latency = null;
    if (tr.detectedAt !== null) {
      latency = tr.firstActive === null ? 0 : Math.max(0, tr.detectedAt - tr.firstActive);
      for (let j = 0; j < 40; j++) sim.step();     // let scores settle before localizing
      sim.localize();
      locErr = sim.est ? sim.est.err : null;
    }
    return {
      type, fa, detected: tr.detectedAt !== null, latency, locErr,
      nearest: sim.nearestSensorDist(tr.x, tr.y), coverage: sim.coveragePct,
    };
  }

  const api = { D, W, H, NC, AMBIENT, PHASES, BLOCKS, TROJANS, FEAT_NAMES, DEFAULTS, RNG, Sim, runTrial, median };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.TS = api;
})(typeof window !== 'undefined' ? window : globalThis);
