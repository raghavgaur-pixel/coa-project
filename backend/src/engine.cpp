// Trojan Sentinel — C++ simulation engine. See engine.hpp.
#include "engine.hpp"

#include <algorithm>
#include <cmath>
#include <cstdarg>
#include <cstdio>

namespace ts {

const Block BLOCKS[NB] = {
    {"ALU-0", 0, 0, 11, 10, {.08, .70, .25, .30}, .031},
    {"ALU-1", 12, 0, 23, 10, {.08, .60, .20, .25}, .027},
    {"CTRL", 24, 0, 31, 10, {.15, .45, .40, .40}, .043},
    {"REGFILE", 0, 11, 7, 20, {.10, .55, .35, .45}, .037},
    {"L2 CACHE", 8, 11, 31, 20, {.05, .20, .70, .25}, .019},
    {"AES", 0, 21, 13, 31, {.02, .05, .05, .80}, .051},
    {"I/O", 14, 21, 23, 31, {.05, .15, .30, .20}, .023},
    {"MEM CTRL", 24, 21, 31, 31, {.05, .10, .65, .15}, .033},
};

const TrojanSpec TROJANS[N_TROJAN] = {
    {"timebomb", "Time-bomb (counter trigger)", 2.0, .60},
    {"rare", "Rare-event / cheat-code", 2.0, .70},
    {"covert", "Covert-channel key leaker", 1.5, .45},
    {"heater", "Power virus / thermal DoS", 3.0, 1.1},
    {"parametric", "Parametric (always-on, tiny)", 1.0, .18},
};

const char* const PHASES[4] = {"IDLE", "COMPUTE", "MEMORY", "CRYPTO"};
const char* const FEAT_NAMES[3] = {"power", "EM", "thermal"};

namespace {
constexpr double FEAT_W[3] = {0.5, 0.35, 0.15};
constexpr double SIGMA_FLOOR[3] = {0.05, 0.03, 0.15};   // sensor resolution floors
constexpr double TWO_PI = 6.283185307179586;

std::string fmt(const char* f, ...) __attribute__((format(printf, 1, 2)));
std::string fmt(const char* f, ...) {
  char buf[512];
  va_list ap;
  va_start(ap, f);
  std::vsnprintf(buf, sizeof buf, f, ap);   // bounded: truncates, never overflows
  va_end(ap);
  return buf;
}

double jsRound(double x) { return std::floor(x + 0.5); }   // Math.round semantics
double sq(double x) { return x * x; }

// Which context features each channel's regression may use (physics-informed)
const std::array<std::vector<int>, 3>& masks() {
  static const std::array<std::vector<int>, 3> m = [] {
    std::array<std::vector<int>, 3> r;
    auto add = [](std::vector<int>& v, int a, int n) { for (int i = 0; i < n; i++) v.push_back(a + i); };
    r[0] = {0}; add(r[0], 1, NB);                              // power   ← activity
    r[1] = {0}; add(r[1], 1, NB); add(r[1], 1 + 3 * NB, NB);   // EM      ← activity + change
    r[2] = {0}; add(r[2], 1, NB); add(r[2], 1 + NB, 2 * NB);   // thermal ← activity + lags
    return r;
  }();
  return m;
}

void cholesky(std::vector<double>& A, int n) {
  for (int j = 0; j < n; j++) {
    double s = A[j * n + j];
    for (int k = 0; k < j; k++) s -= sq(A[j * n + k]);
    const double L = std::sqrt(std::max(s, 1e-12));
    A[j * n + j] = L;
    for (int i = j + 1; i < n; i++) {
      double t = A[i * n + j];
      for (int k = 0; k < j; k++) t -= A[i * n + k] * A[j * n + k];
      A[i * n + j] = t / L;
    }
  }
}

std::vector<double> cholSolve(const std::vector<double>& L, const std::vector<double>& b, int n) {
  std::vector<double> y(n);
  for (int i = 0; i < n; i++) { double s = b[i]; for (int k = 0; k < i; k++) s -= L[i * n + k] * y[k]; y[i] = s / L[i * n + i]; }
  for (int i = n - 1; i >= 0; i--) { double s = y[i]; for (int k = i + 1; k < n; k++) s -= L[k * n + i] * y[k]; y[i] = s / L[i * n + i]; }
  return y;
}

double dotD(const std::array<double, D>& a, const std::array<double, D>& b) {
  double s = 0;
  for (int i = 0; i < D; i++) s += a[i] * b[i];
  return s;
}

void shuffle(std::vector<int>& a, RNG& r) {
  for (int i = static_cast<int>(a.size()) - 1; i > 0; i--) std::swap(a[i], a[r.intIn(0, i)]);
}

template <typename T>
T clampv(T v, T lo, T hi) { return v < lo ? lo : v > hi ? hi : v; }
double clampd(double v, double lo, double hi, double fallback) {
  return std::isfinite(v) ? clampv(v, lo, hi) : fallback;
}

double trojanLevel(Trojan& tr, long t, RNG& r) {
  switch (tr.type) {
    case TrojanType::TimeBomb: return t >= tr.trigAt ? 1 : 0;
    case TrojanType::Rare:
      if (tr.burstLeft > 0) { tr.burstLeft--; return 1; }
      if (r.next() < 0.006) { tr.burstLeft = r.intIn(25, 50); return 1; }
      return 0;
    case TrojanType::Covert: {
      const long k = std::max(0L, t - tr.insertedAt) / 16;
      return tr.key[static_cast<size_t>(k % 32)];
    }
    case TrojanType::Heater: return t < tr.trigAt ? 0 : std::min(1.0, (t - tr.trigAt) / 60.0);
    case TrojanType::Parametric: return 1;
  }
  return 0;
}
}  // namespace

// ------------------------------------------------------------------ misc
const char* modeName(Mode m) {
  switch (m) {
    case Mode::Learn: return "learn";
    case Mode::Thresh: return "thresh";
    case Mode::Monitor: return "monitor";
  }
  return "learn";
}

bool parseTrojanType(const std::string& s, TrojanType& out) {
  for (int i = 0; i < N_TROJAN; i++)
    if (s == TROJANS[i].key) { out = static_cast<TrojanType>(i); return true; }
  return false;
}

double median(std::vector<double> v) {
  if (v.empty()) return 0;
  std::sort(v.begin(), v.end());
  const size_t m = v.size() / 2;
  return v.size() % 2 ? v[m] : (v[m - 1] + v[m]) / 2;
}

void Options::clamp() {
  nSensors = clampv(nSensors, 2, MAX_SENSORS);
  sigma = clampd(sigma, 1.0, 6.0, 3.0);
  calibCycles = clampv(calibCycles, 200, 5000);
  margin = clampd(margin, 1.0, 3.0, 1.4);
  lambda = clampd(lambda, 0.01, 0.5, 0.06);
  warmup = clampv(warmup, 0, 1000);
}

// ------------------------------------------------------------------ RNG
double RNG::next() {
  a_ += 0x6D2B79F5u;
  uint32_t t = (a_ ^ (a_ >> 15)) * (1u | a_);
  t = (t + ((t ^ (t >> 7)) * (61u | t))) ^ t;
  return static_cast<double>(t ^ (t >> 14)) / 4294967296.0;
}
int RNG::intIn(int lo, int hi) { return static_cast<int>(std::floor(range(lo, hi + 1.0))); }
double RNG::gauss() {
  if (hasSpare_) { hasSpare_ = false; return spare_; }
  double u, v, s;
  do { u = next() * 2 - 1; v = next() * 2 - 1; s = u * u + v * v; } while (s >= 1 || s == 0);
  const double m = std::sqrt(-2 * std::log(s) / s);
  spare_ = v * m; hasSpare_ = true;
  return u * m;
}

// ------------------------------------------------------------------ Sim
Sim::Sim(const Options& opt, uint64_t firstLogSeq) : o(opt), logSeq(firstLogSeq) {
  o.clamp();
  rng = RNG(o.seed);
  envRng = RNG(static_cast<uint32_t>(static_cast<uint64_t>(o.seed) * 2654435761ull));

  for (int k = 0; k < NB; k++) {
    const Block& b = BLOCKS[k];
    for (int y = b.y0; y <= b.y1; y++)
      for (int x = b.x0; x <= b.x1; x++) blockOf[y * W + x] = static_cast<int8_t>(k);
  }
  for (int i = 0; i < NC; i++) procVar[i] = static_cast<float>(1 + 0.08 * rng.gauss());
  for (int k = 0; k < NB; k++) blockPhase[k] = rng.range(0, TWO_PI);

  temp.fill(static_cast<float>(AMBIENT));
  ctx[0] = 1;
  XtX.assign(D * D, 0.0);

  calibLearn = static_cast<long>(jsRound(o.calibCycles * 0.6));
  calibEnd = o.calibCycles;

  // ---- random sensor placement
  std::vector<std::pair<double, double>> pts;
  for (int k = 0; k < o.nSensors; k++) {
    if (o.spread) {   // Mitchell's best-candidate: random, but avoids clumping
      std::pair<double, double> best{0, 0};
      double bd = -1;
      for (int c = 0; c < 20; c++) {
        const double px = rng.range(0.5, W - 0.5), py = rng.range(0.5, H - 0.5);
        double dmin = INF;
        for (auto& q : pts) dmin = std::min(dmin, std::hypot(px - q.first, py - q.second));
        if (dmin > bd) { bd = dmin; best = {px, py}; }
      }
      pts.push_back(best);
    } else {
      const double px = rng.range(0.5, W - 0.5), py = rng.range(0.5, H - 0.5);
      pts.emplace_back(px, py);
    }
  }
  sensors.resize(pts.size());
  for (size_t i = 0; i < pts.size(); i++) {
    Sensor& s = sensors[i];
    s.id = static_cast<int>(i); s.x = pts[i].first; s.y = pts[i].second; s.sigma = o.sigma;
    const double R = 2.5 * o.sigma;
    for (int cy = std::max(0, (int)std::floor(s.y - R)); cy <= std::min(H - 1, (int)std::ceil(s.y + R)); cy++)
      for (int cx = std::max(0, (int)std::floor(s.x - R)); cx <= std::min(W - 1, (int)std::ceil(s.x + R)); cx++) {
        const double d2 = sq(cx + .5 - s.x) + sq(cy + .5 - s.y);
        if (d2 > R * R) continue;
        const double wi = std::exp(-d2 / (2 * o.sigma * o.sigma));
        s.idx.push_back(cy * W + cx);
        s.w.push_back(static_cast<float>(wi));
        s.ws += wi;
      }
  }
  computeCoverage();

  t = 0; phase = 0; phaseLeft = 0; nextPhase();
  for (int k = 0; k < o.warmup; k++) physics();   // reach thermal steady state
  t = 0; phaseQueue.clear(); nextPhase();
}

void Sim::log(const std::string& kind, const std::string& msg) {
  if (o.quiet) return;
  logs.push_back({++logSeq, t, kind, msg});
  while (logs.size() > static_cast<size_t>(LOG_CAP)) logs.pop_front();
}

void Sim::nextPhase() {
  if (t < calibEnd) {
    // golden test program: every phase gets equal time, in shuffled order
    if (phaseQueue.empty()) {
      do { phaseQueue = {0, 1, 2, 3}; shuffle(phaseQueue, rng); } while (phaseQueue[3] == phase);
    }
    phase = phaseQueue.back(); phaseQueue.pop_back();
    phaseLeft = std::max(30, static_cast<int>(jsRound(calibLearn / 8.0 + rng.intIn(-15, 15))));
  } else {
    int p;
    do { p = rng.intIn(0, 3); } while (p == phase);
    phase = p; phaseLeft = rng.intIn(60, 220);
  }
}

void Sim::computeCoverage() {
  const double s2 = 2 * o.sigma * o.sigma;
  int covered = 0;
  for (int i = 0; i < NC; i++) {
    const double x = (i % W) + .5, y = (i / W) + .5;
    double m = 0;
    for (auto& s : sensors) m = std::max(m, std::exp(-(sq(x - s.x) + sq(y - s.y)) / s2));
    coverage[i] = static_cast<float>(m);
    if (m > std::exp(-2.0)) covered++;   // within 2σ of some sensor
  }
  coveragePct = static_cast<double>(covered) / NC;
}

void Sim::physics() {
  const int ph = phase;                      // this cycle runs the current phase
  if (--phaseLeft <= 0) nextPhase();
  prev = act;
  g = 1 + 0.03 * rng.gauss();                // supply / global noise
  double mod[NB];
  for (int b = 0; b < NB; b++) mod[b] = 1 + 0.12 * std::sin(t * BLOCKS[b].f + blockPhase[b]);
  for (int b = 0; b < NB; b++) {             // activity counters → golden-model context
    const double nom = BLOCKS[b].act[ph] * mod[b];
    ctx[1 + b] = nom;
    ctx[1 + NB + b] += 0.06 * (nom - ctx[1 + NB + b]);
    ctx[1 + 2 * NB + b] += 0.015 * (nom - ctx[1 + 2 * NB + b]);
    ctx[1 + 3 * NB + b] = std::fabs(nom - nomPrev[b]);
    nomPrev[b] = nom;
  }
  for (int i = 0; i < NC; i++) {
    const int b = blockOf[i];
    const double a = BLOCKS[b].act[ph] * procVar[i] * mod[b] * (1 + 0.15 * rng.gauss()) * g + 0.02;
    act[i] = static_cast<float>(a < 0 ? 0 : a);
  }
  if (trojan) {
    Trojan& tr = *trojan;
    const double lvl = trojanLevel(tr, t, rng);
    tr.level = lvl;
    tr.active = lvl > 0 || tr.type == TrojanType::Covert || tr.type == TrojanType::Parametric;
    if (lvl > 0 && tr.firstActive < 0) tr.firstActive = t;
    for (auto& c : tr.cells)   // trigger logic always toggles a little; payload scales with level
      act[c.first] = static_cast<float>(act[c.first] + 0.025 * c.second +
                                        tr.spec().amp * lvl * c.second * (1 + 0.1 * rng.gauss()));
  }
  double pw = 0;
  for (int i = 0; i < NC; i++) pw += act[i];
  power = pw;

  // explicit heat diffusion + Joule heating + cooling to ambient
  for (int y = 0; y < H; y++)
    for (int x = 0; x < W; x++) {
      const int i = y * W + x;
      const double Ti = temp[i];
      const double lap = (x > 0 ? temp[i - 1] : Ti) + (x < W - 1 ? temp[i + 1] : Ti) +
                         (y > 0 ? temp[i - W] : Ti) + (y < H - 1 ? temp[i + W] : Ti) - 4 * Ti;
      tmp[i] = static_cast<float>(Ti + 0.2 * lap + 0.5 * act[i] - 0.05 * (Ti - AMBIENT));
    }
  std::swap(temp, tmp);
}

void Sim::sense() {
  for (auto& s : sensors) {
    double p = 0, em = 0, tt = 0;
    for (size_t k = 0; k < s.idx.size(); k++) {
      const int i = s.idx[k];
      const double wk = s.w[k];
      p += wk * act[i];
      em += wk * std::fabs(static_cast<double>(act[i]) - prev[i]);
      tt += wk * temp[i];
    }
    s.read[0] = p + 0.15 * rng.gauss();             // local current sensor
    s.read[1] = em + 0.08 * rng.gauss();            // EM / di-dt probe
    s.read[2] = tt / s.ws + 0.05 * rng.gauss();     // thermal diode
  }
}

void Sim::detect() {
  const Mode m = mode();
  if (m == Mode::Learn) {
    // Phase 1: accumulate normal equations for the golden model
    for (int i = 0; i < D; i++) for (int j = 0; j < D; j++) XtX[i * D + j] += ctx[i] * ctx[j];
    nLearn++;
    for (auto& s : sensors)
      for (int f = 0; f < 3; f++) {
        const double y = s.read[f];
        for (int i = 0; i < D; i++) s.Xty[f][i] += ctx[i] * y;
        s.yy[f] += y * y;
      }
    if (t == calibLearn - 1) fitModel();
  } else {
    std::vector<double> raw(sensors.size());
    for (size_t j = 0; j < sensors.size(); j++) {
      Sensor& s = sensors[j];
      double d = 0;
      for (int f = 0; f < 3; f++) {
        s.pred[f] = dotD(s.beta[f], ctx);
        s.z[f] = (s.read[f] - s.pred[f]) / std::sqrt(s.sigma2[f]);
        d += FEAT_W[f] * s.z[f];
      }
      raw[j] = d;
    }
    // common-mode rejection
    const double med = sensors.size() >= 3 ? median(raw) : 0;
    for (size_t j = 0; j < sensors.size(); j++) {
      Sensor& s = sensors[j];
      s.d = raw[j] - med;
      s.ewma = o.lambda * s.d + (1 - o.lambda) * s.ewma;
    }

    if (m == Mode::Thresh) {
      // Phase 2: per-sensor thresholds from clean validation data
      for (auto& s : sensors) {
        s.maxScore = std::max(s.maxScore, s.ewma);
        s.eN++;
        const double dd = s.ewma - s.eM;
        s.eM += dd / s.eN;
        s.eS += dd * (s.ewma - s.eM);
      }
      if (t == calibEnd - 1) {
        for (auto& s : sensors) {
          const double sdE = std::sqrt(s.eS / std::max(1.0, s.eN - 1));
          s.thr = std::max({0.5, s.maxScore * o.margin, s.eM + 6 * sdE});
        }
        log("info", fmt("Calibration complete. Per-sensor thresholds set (margin \xC3\x97%g). Monitoring started.", o.margin));
      }
    } else {
      // Phase 3: continuous monitoring
      for (auto& s : sensors) {
        s.over = s.ewma > s.thr ? s.over + 1 : 0;
        if (s.alarm || s.over < PERSIST) continue;
        s.alarm = true; s.alarmAt = t;
        int dom = 0;
        for (int f = 1; f < 3; f++) if (std::fabs(s.z[f]) > std::fabs(s.z[dom])) dom = f;
        if (!trojan) {
          falseAlarms++;
          log("fa", fmt("S%d alarm (score %.2f > %.2f) \xE2\x80\x94 no trojan present: FALSE ALARM", s.id, s.ewma, s.thr));
        } else {
          log("alarm", fmt("S%d ALARM \xE2\x80\x94 score %.2f > thr %.2f, dominant channel: %s", s.id, s.ewma, s.thr, FEAT_NAMES[dom]));
          Trojan& tr = *trojan;
          if (tr.detectedAt < 0) {
            tr.detectedAt = t;
            if (tr.firstActive < 0)
              log("detect", fmt("TROJAN DETECTED from trigger-logic leakage before payload activation (cycle %ld)", t));
            else
              log("detect", fmt("TROJAN DETECTED at cycle %ld, latency %ld cycles after activation", t, std::max(0L, t - tr.firstActive)));
          }
        }
      }
      if (t % 4 == 0) localize();
    }
  }

  const bool fitted = m != Mode::Learn;
  const float nan = std::numeric_limits<float>::quiet_NaN();
  for (auto& s : sensors) {
    s.hP.push(static_cast<float>(s.read[0]));
    s.hMu.push(fitted ? static_cast<float>(s.pred[0]) : nan);
    s.hSd.push(fitted ? static_cast<float>(std::sqrt(s.sigma2[0])) : nan);
    s.hScore.push(static_cast<float>(s.ewma));
    s.hPhase.push(static_cast<uint8_t>(phase));
  }
}

void Sim::fitModel() {
  const double n = static_cast<double>(nLearn);
  for (int f = 0; f < 3; f++) {
    const auto& m = masks()[f];
    const int k = static_cast<int>(m.size());
    std::vector<double> A(static_cast<size_t>(k * k));
    for (int i = 0; i < k; i++) for (int j = 0; j < k; j++) A[i * k + j] = XtX[m[i] * D + m[j]];
    for (int i = 1; i < k; i++) A[i * k + i] += 1e-6 * n;   // ridge
    cholesky(A, k);
    for (auto& s : sensors) {
      std::vector<double> b(k);
      for (int j = 0; j < k; j++) b[j] = s.Xty[f][m[j]];
      const auto bs = cholSolve(A, b, k);
      s.beta[f].fill(0);
      for (int j = 0; j < k; j++) s.beta[f][m[j]] = bs[j];
      double q = 0;
      for (int i : m) { double r = 0; for (int j : m) r += XtX[i * D + j] * s.beta[f][j]; q += s.beta[f][i] * r; }
      const double var = (s.yy[f] - 2 * dotD(s.beta[f], s.Xty[f]) + q) / std::max(1.0, n - k);
      s.sigma2[f] = std::max(std::isfinite(var) ? var : 0.0, sq(SIGMA_FLOOR[f]));
    }
  }
}

void Sim::localize() {
  bool any = false;
  for (auto& s : sensors) any = any || s.alarm;
  if (!any) { est = Estimate{}; return; }
  std::vector<double> r(sensors.size());
  for (size_t j = 0; j < sensors.size(); j++) r[j] = std::max(0.0, sensors[j].ewma / sensors[j].thr);
  const double s2 = 2 * o.sigma * o.sigma;
  double best = -1, bx = 0, by = 0;
  for (int y = 0; y < H; y++)
    for (int x = 0; x < W; x++) {
      double num = 0, den = 0;
      for (size_t j = 0; j < sensors.size(); j++) {
        const double gk = std::exp(-(sq(x + .5 - sensors[j].x) + sq(y + .5 - sensors[j].y)) / s2);
        num += gk * r[j]; den += gk * gk;
      }
      const double sc = num / std::sqrt(den + 0.05);
      if (sc > best) { best = sc; bx = x + .5; by = y + .5; }
    }
  est = Estimate{true, bx, by, trojan ? std::hypot(bx - trojan->x, by - trojan->y) : -1};
}

void Sim::step() {
  if (t == 0)
    log("info", fmt("Calibration started: learning golden baseline for %ld cycles, then %ld cycles to set thresholds.", calibLearn, calibEnd - calibLearn));
  if (t == calibLearn) log("info", "Baseline learned. Validating on clean data to set thresholds\xE2\x80\xA6");
  physics();
  sense();
  detect();
  t++;
}

Trojan& Sim::insertTrojan(TrojanType type, std::optional<std::pair<double, double>> pos) {
  double cx, cy;
  if (pos) {
    cx = clampd(pos->first, 0.5, W - 0.5, W / 2.0);
    cy = clampd(pos->second, 0.5, H - 0.5, H / 2.0);
  } else {
    cx = envRng.range(1, W - 1);
    cy = envRng.range(1, H - 1);
  }
  Trojan tr;
  tr.type = type; tr.x = cx; tr.y = cy; tr.insertedAt = t;
  const double r = tr.spec().radius;
  for (int y = (int)std::floor(cy - r - 1); y <= (int)std::ceil(cy + r + 1); y++)
    for (int x = (int)std::floor(cx - r - 1); x <= (int)std::ceil(cx + r + 1); x++) {
      if (x < 0 || y < 0 || x >= W || y >= H) continue;
      const double d = std::hypot(x + .5 - cx, y + .5 - cy);
      if (d <= r + 0.5) tr.cells.emplace_back(y * W + x, static_cast<float>(1 - 0.5 * std::min(1.0, d / (r + 0.5))));
    }
  tr.trigAt = type == TrojanType::TimeBomb ? t + envRng.intIn(150, 400)
            : type == TrojanType::Heater   ? t + envRng.intIn(100, 250) : t;
  for (auto& bit : tr.key) bit = envRng.next() < .5 ? 1 : 0;
  if (type == TrojanType::Covert || type == TrojanType::Parametric) tr.firstActive = t;
  trojan = std::move(tr);

  const int ix = clampv((int)std::floor(cx), 0, W - 1), iy = clampv((int)std::floor(cy), 0, H - 1);
  if (mode() != Mode::Monitor) {
    trojan->duringCalibration = true;
    log("warn", "Trojan present during calibration \xE2\x80\x94 its always-on footprint will be learned as \"normal\" (golden-model contamination).");
  }
  log("trojan", fmt("[hidden] %s inserted in %s at (%.1f, %.1f)", TROJANS[(int)type].label, BLOCKS[blockOf[iy * W + ix]].name, cx, cy));
  return *trojan;
}

void Sim::removeTrojan() {
  if (trojan) log("trojan", "Trojan removed.");
  trojan.reset();
  est = Estimate{};
}

void Sim::clearAlarms() {
  for (auto& s : sensors) { s.alarm = false; s.alarmAt = -1; s.over = 0; }
  est = Estimate{};
}

double Sim::nearestSensorDist(double x, double y) const {
  double m = INF;
  for (auto& s : sensors) m = std::min(m, std::hypot(s.x - x, s.y - y));
  return m;
}

// ------------------------------------------------------------------ Monte-Carlo
TrialResult runTrial(Options o, TrojanType type, int cleanCycles, int attackCycles) {
  o.quiet = true;
  Sim sim(o);
  while (sim.t < sim.calibEnd) sim.step();
  for (int k = 0; k < cleanCycles; k++) sim.step();
  TrialResult res;
  res.type = type;
  res.fa = sim.falseAlarms > 0;
  sim.clearAlarms();
  sim.insertTrojan(type);
  for (int k = 0; k < attackCycles && sim.trojan->detectedAt < 0; k++) sim.step();
  const Trojan& tr = *sim.trojan;
  res.detected = tr.detectedAt >= 0;
  if (res.detected) {
    res.latency = tr.firstActive < 0 ? 0 : std::max(0L, tr.detectedAt - tr.firstActive);
    for (int j = 0; j < 40; j++) sim.step();   // let scores settle before localizing
    sim.localize();
    res.locErr = sim.est.valid ? sim.est.err : -1;
  }
  res.nearest = sim.nearestSensorDist(tr.x, tr.y);
  res.coverage = sim.coveragePct;
  return res;
}

}  // namespace ts
