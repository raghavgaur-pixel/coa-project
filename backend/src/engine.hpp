// Trojan Sentinel — C++ simulation engine (port of ../../engine.js)
//
// Same model as the browser engine: a 32x32-tile die, power/EM/thermal side
// channels, randomly placed sensors, five hardware-trojan types, a regression
// "golden model" learned during calibration, and EWMA-based monitoring.
//
// Safety notes
//  * All storage is fixed-size or bounded (std::array, capped deques, ring buffers).
//  * Every externally supplied value goes through Options::clamp() or is
//    range-checked by the caller before it reaches the engine.
//  * No I/O, no threads, no globals with mutable state: one Sim is a plain
//    value that the server protects with a mutex.
#pragma once

#include <array>
#include <cstdint>
#include <deque>
#include <limits>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace ts {

constexpr int W = 32, H = 32, NC = W * H;
constexpr double AMBIENT = 45.0;
constexpr int NB = 8;                 // floorplan blocks
constexpr int D = 1 + 4 * NB;         // golden-model context size
constexpr int HIST = 400;             // per-sensor history samples kept
constexpr int PERSIST = 3;            // cycles above threshold before an alarm latches
constexpr int LOG_CAP = 300;          // log entries kept in memory
constexpr int MAX_SENSORS = 64;
constexpr double INF = std::numeric_limits<double>::infinity();

enum class Mode { Learn, Thresh, Monitor };
enum class TrojanType { TimeBomb = 0, Rare, Covert, Heater, Parametric };
constexpr int N_TROJAN = 5;

struct Block { const char* name; int x0, y0, x1, y1; double act[4]; double f; };
struct TrojanSpec { const char* key; const char* label; double radius, amp; };

extern const Block BLOCKS[NB];
extern const TrojanSpec TROJANS[N_TROJAN];
extern const char* const PHASES[4];
extern const char* const FEAT_NAMES[3];

const char* modeName(Mode m);
bool parseTrojanType(const std::string& s, TrojanType& out);

// mulberry32 + Marsaglia polar Gaussian — identical sequence to the JS engine.
class RNG {
 public:
  explicit RNG(uint32_t seed = 0) : a_(seed) {}
  double next();
  double range(double lo, double hi) { return lo + (hi - lo) * next(); }
  int intIn(int lo, int hi);        // inclusive
  double gauss();
 private:
  uint32_t a_;
  bool hasSpare_ = false;
  double spare_ = 0;
};

template <typename T>
class Ring {   // fixed-capacity FIFO used for plot history
 public:
  void push(T v) { buf_[head_] = v; head_ = (head_ + 1) % HIST; if (size_ < HIST) ++size_; }
  int size() const { return size_; }
  T at(int i) const { return buf_[(head_ - size_ + i + HIST) % HIST]; }   // 0 = oldest
 private:
  std::array<T, HIST> buf_{};
  int head_ = 0, size_ = 0;
};

struct Sensor {
  int id = 0;
  double x = 0, y = 0, sigma = 3;
  std::vector<int> idx;              // tiles inside the sensing kernel
  std::vector<float> w;              // Gaussian weights for those tiles
  double ws = 0;
  std::array<std::array<double, D>, 3> Xty{}, beta{};
  std::array<double, 3> yy{}, sigma2{{1, 1, 1}}, read{}, pred{}, z{};
  double d = 0, ewma = 0, thr = INF, maxScore = -INF, eN = 0, eM = 0, eS = 0;
  int over = 0;
  bool alarm = false;
  long alarmAt = -1;
  Ring<float> hP, hMu, hSd, hScore;
  Ring<uint8_t> hPhase;
};

struct Trojan {
  TrojanType type = TrojanType::TimeBomb;
  double x = 0, y = 0;
  std::vector<std::pair<int, float>> cells;   // (tile index, footprint weight)
  long insertedAt = 0, trigAt = 0;
  std::array<uint8_t, 32> key{};
  int burstLeft = 0;
  double level = 0;
  bool active = false;
  long firstActive = -1;   // -1 = never activated yet
  long detectedAt = -1;    // -1 = not detected yet
  bool duringCalibration = false;
  const TrojanSpec& spec() const { return TROJANS[static_cast<int>(type)]; }
};

struct LogEntry { uint64_t seq; long t; std::string kind, msg; };

struct Options {
  uint32_t seed = 7;
  int nSensors = 12;
  bool spread = false;          // false = uniform random, true = best-candidate
  double sigma = 3;
  int calibCycles = 1500;
  double margin = 1.4;
  double lambda = 0.06;
  int warmup = 200;
  bool quiet = false;           // skip log formatting (Monte-Carlo trials)
  void clamp();                 // force every field into its safe range
};

struct Estimate { bool valid = false; double x = 0, y = 0, err = -1; };

class Sim {
 public:
  explicit Sim(const Options& opt, uint64_t firstLogSeq = 0);

  Mode mode() const { return t < calibLearn ? Mode::Learn : t < calibEnd ? Mode::Thresh : Mode::Monitor; }
  void step();
  Trojan& insertTrojan(TrojanType type, std::optional<std::pair<double, double>> pos = std::nullopt);
  void removeTrojan();
  void clearAlarms();
  void localize();
  double nearestSensorDist(double x, double y) const;
  void note(const std::string& kind, const std::string& msg) { log(kind, msg); }

  // State: public so the server can snapshot it (always under its mutex).
  Options o;
  RNG rng, envRng;
  std::array<int8_t, NC> blockOf{};
  std::array<float, NC> procVar{}, act{}, prev{}, temp{}, tmp{}, coverage{};
  std::array<double, NB> blockPhase{}, nomPrev{};
  std::array<double, D> ctx{};
  std::vector<double> XtX;
  long nLearn = 0, calibLearn = 0, calibEnd = 0;
  std::vector<Sensor> sensors;
  double coveragePct = 0, power = 0, g = 1;
  std::optional<Trojan> trojan;
  long falseAlarms = 0;
  Estimate est;
  std::deque<LogEntry> logs;
  uint64_t logSeq = 0;
  std::vector<int> phaseQueue;
  long t = 0;
  int phase = 0, phaseLeft = 0;

 private:
  void log(const std::string& kind, const std::string& msg);
  void nextPhase();
  void computeCoverage();
  void physics();
  void sense();
  void detect();
  void fitModel();
};

struct TrialResult {
  TrojanType type = TrojanType::TimeBomb;
  bool fa = false, detected = false;
  double latency = -1, locErr = -1, nearest = 0, coverage = 0;
};
TrialResult runTrial(Options o, TrojanType type, int cleanCycles = 400, int attackCycles = 700);

double median(std::vector<double> v);

}  // namespace ts
