// Trojan Sentinel — real-time C++ backend.
//
// Runs the trojan-detection simulation natively in a fixed-rate real-time loop
// and streams live state to the browser UI over Server-Sent Events.
//
//   ./trojan-sentinel --www ..                         # http://127.0.0.1:8080
//   ./trojan-sentinel --www .. --host 0.0.0.0          # LAN demo, auto token
//   ./trojan-sentinel --headless 4000 --trojan heater  # terminal-only demo
//
// Safety model (see README):
//   * loopback-only by default; any non-loopback bind requires an access token
//   * Host-header check (anti DNS-rebinding), custom header on every control
//     call (anti CSRF), strict CSP / nosniff / frame-deny headers
//   * only three static files, loaded into memory at start-up (no path access)
//   * every parameter validated and clamped; request/URL/header/body size caps;
//     socket timeouts; connection, stream and request-rate limits
//   * real-time watchdog halves the cycle rate if the step budget is overrun
//   * --open only asks the OS to open our own URL (fixed argv, no shell)
//   * refuses to run as root; core dumps disabled; clean SIGINT/SIGTERM exit
#include <poll.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <random>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "engine.hpp"
#include "http.hpp"
#include "json.hpp"

extern char** environ;   // for posix_spawnp (declared at global scope)

using namespace ts;
using clk = std::chrono::steady_clock;
using namespace std::chrono_literals;

namespace {

constexpr const char* VERSION = "1.0.0";
constexpr double MAX_HZ = 20000;
constexpr int SWEEP_COUNTS[] = {4, 8, 12, 16, 24, 32, 48};

std::atomic<bool> g_stop{false};
extern "C" void onSignal(int) { g_stop.store(true); }

double usSince(clk::time_point a, clk::time_point b) { return std::chrono::duration<double, std::micro>(b - a).count(); }

bool constTimeEq(const std::string& a, const std::string& b) {
  if (a.size() != b.size()) return false;
  unsigned char d = 0;
  for (size_t i = 0; i < a.size(); i++) d |= static_cast<unsigned char>(a[i] ^ b[i]);
  return d == 0;
}

bool validToken(const std::string& t) {
  if (t.size() < 16 || t.size() > 128) return false;
  return std::all_of(t.begin(), t.end(), [](char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '-' || c == '_'; });
}

std::string randomToken() {
  std::random_device rd;   // /dev/urandom-backed on Linux/macOS
  static const char* hex = "0123456789abcdef";
  std::string t;
  for (int i = 0; i < 32; i++) t += hex[rd() & 15];
  return t;
}

bool isLoopback(const std::string& h) { return h == "127.0.0.1" || h == "localhost"; }

std::string jsonError(const std::string& msg) { return "{\"ok\":false,\"error\":" + JsonWriter::escape(msg) + "}"; }

// ---- strict parameter parsing: absent → default; present but invalid → error
enum class P { Absent, Ok, Bad };
P numParam(const http::Request& r, const char* k, double& out) {
  auto v = r.param(k);
  if (!v) return P::Absent;
  if (v->empty() || v->size() > 32) return P::Bad;
  char* end = nullptr;
  errno = 0;
  const double d = std::strtod(v->c_str(), &end);
  if (errno || !end || *end || !std::isfinite(d)) return P::Bad;
  out = d;
  return P::Ok;
}

struct StaticFile { std::string disk, type, body; long long mtime = 0, size = 0; };

// Ask the OS to open our own local URL in the default browser. The URL is built
// only from validated parts (IPv4 literal, port number, [A-Za-z0-9_-] token)
// and passed as a single argv entry to a fixed program — no shell is involved.
void openBrowser(const std::string& url) {
#ifdef __APPLE__
  const char* prog = "/usr/bin/open";
#else
  const char* prog = "xdg-open";
#endif
  std::vector<char> u(url.begin(), url.end());
  u.push_back('\0');
  char progName[] = "open";
  char* argv[] = {progName, u.data(), nullptr};
  pid_t pid = 0;
  if (::posix_spawnp(&pid, prog, nullptr, nullptr, argv, environ) == 0) {
    std::thread([pid] { int st; ::waitpid(pid, &st, 0); }).detach();
  } else {
    std::printf("  (could not open a browser automatically; open the URL above)\n");
  }
}

struct Config {
  std::string host = "127.0.0.1", www, token;
  int port = 8080, fps = 20, maxConns = 32, maxStreams = 8;
  double hz = 240;
  bool allowRoot = false, quiet = false, open = false, strictPort = false;
  long headless = -1;
  std::string headlessTrojan;
  long headlessAt = -1;
  Options sim;
};

struct RtStats {
  double actualHz = 0, stepUs = 0, maxStepUs = 0, jitterUs = 0, cpuPct = 0;
  long overruns = 0, throttles = 0;
};

struct SweepAgg { int n; double det, fa, lat, loc, cov; };

// ---- immutable copy of everything a frame needs, taken under the sim lock
struct Snap {
  long t = 0, calibLearn = 0, calibEnd = 0, falseAlarms = 0;
  Mode mode = Mode::Learn;
  int phase = 0;
  double power = 0;
  std::array<float, NC> act{}, temp{};
  struct S { int id; float x, y, ewma, thr; bool alarm; };
  std::vector<S> sensors;
  bool hasTrojan = false;
  Trojan trojan;
  Estimate est;
  std::vector<LogEntry> logs;
  int selId = 0;
  std::vector<float> p, mu, sd, score;
  std::vector<uint8_t> ph;
  uint64_t cfgVer = 0;
};

class App {
 public:
  explicit App(Config c) : cfg_(std::move(c)) {
    targetHz_ = std::clamp(cfg_.hz, 1.0, MAX_HZ);
    sim_ = std::make_unique<Sim>(cfg_.sim);
    noteReset();
  }

  bool loadStatic(std::string& err) {
    const std::pair<const char*, const char*> list[] = {
        {"index.html", "text/html; charset=utf-8"}, {"app.js", "text/javascript; charset=utf-8"},
        {"engine.js", "text/javascript; charset=utf-8"}};
    std::lock_guard<std::mutex> lk(staticM_);
    for (auto& [name, type] : list) {
      StaticFile sf;
      sf.disk = cfg_.www + "/" + name;
      sf.type = type;
      if (!readStatic(sf, err)) return false;
      files_["/" + std::string(name)] = sf;
    }
    return true;
  }

  // The three UI files are re-read when they change on disk, so editing them
  // in VS Code only needs a browser refresh. The set of files is fixed: request
  // paths are only ever looked up in this map, never turned into disk paths.
  bool readStatic(StaticFile& sf, std::string& err) {
    struct stat st{};
    if (::stat(sf.disk.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) { err = "cannot read " + sf.disk + " (use --www <folder with index.html>)"; return false; }
    if (st.st_size > 2 * 1024 * 1024) { err = sf.disk + " is larger than 2 MB"; return false; }
    std::ifstream f(sf.disk, std::ios::binary);
    if (!f) { err = "cannot read " + sf.disk; return false; }
    std::ostringstream ss;
    ss << f.rdbuf();
    sf.body = ss.str();
    sf.mtime = static_cast<long long>(st.st_mtime);
    sf.size = static_cast<long long>(st.st_size);
    return true;
  }

  bool getStatic(const std::string& path, std::string& body, std::string& type) {
    std::lock_guard<std::mutex> lk(staticM_);
    auto it = files_.find(path == "/" ? "/index.html" : path);
    if (it == files_.end()) return false;
    StaticFile& sf = it->second;
    struct stat st{};
    if (::stat(sf.disk.c_str(), &st) == 0 && (static_cast<long long>(st.st_mtime) != sf.mtime || static_cast<long long>(st.st_size) != sf.size)) {
      std::string err;
      StaticFile fresh = sf;
      if (readStatic(fresh, err)) {
        sf = fresh;
        std::printf("  reloaded %s\n", sf.disk.c_str());
        std::fflush(stdout);
      }   // on failure keep serving the last good copy
    }
    body = sf.body;
    type = sf.type;
    return true;
  }

  // =========================================================== real-time loop
  void simLoop() {
    auto next = clk::now(), win = clk::now();
    long winSteps = 0, winWakes = 0, winOver = 0;
    double winMax = 0, emaStep = 0, emaJit = 0;
    rusage ru0{};
    getrusage(RUSAGE_SELF, &ru0);
    while (!g_stop) {
      const auto now = clk::now();
      if (now - win >= 1s) {   // ---- 1-second statistics window + watchdog
        rusage ru1{};
        getrusage(RUSAGE_SELF, &ru1);
        const double cpu = (ru1.ru_utime.tv_sec - ru0.ru_utime.tv_sec + ru1.ru_stime.tv_sec - ru0.ru_stime.tv_sec) * 1e6 +
                           (ru1.ru_utime.tv_usec - ru0.ru_utime.tv_usec + ru1.ru_stime.tv_usec - ru0.ru_stime.tv_usec);
        const double wall = usSince(win, now);
        ru0 = ru1;
        {
          std::lock_guard<std::mutex> lk(rtM_);
          rt_.actualHz = winSteps / (wall / 1e6);
          rt_.maxStepUs = winMax;
          rt_.cpuPct = 100.0 * cpu / wall;
        }
        if (running_ && winWakes > 5 && winOver * 5 > winWakes && targetHz_ > 1) {
          const double nh = std::max(1.0, std::floor(targetHz_ / 2));
          targetHz_ = nh;
          { std::lock_guard<std::mutex> lk(rtM_); rt_.throttles++; }
          std::lock_guard<std::mutex> lk(simM_);
          sim_->note("warn", "Watchdog: step deadline missed on >20% of ticks \xE2\x80\x94 cycle rate reduced to " + std::to_string((int)nh) + " Hz.");
        }
        win = now; winSteps = winWakes = winOver = 0; winMax = 0;
      }
      if (!running_) { std::this_thread::sleep_for(20ms); next = clk::now(); continue; }

      const double hz = targetHz_;
      const int batch = std::max(1, static_cast<int>(std::ceil(hz / 1000.0)));   // ≤1000 wake-ups/s
      const auto period = std::chrono::duration_cast<clk::duration>(std::chrono::duration<double>(batch / hz));
      const auto wake = clk::now();
      const double jit = std::max(0.0, usSince(next, wake));
      const auto t0 = clk::now();
      {
        std::lock_guard<std::mutex> lk(simM_);
        for (int b = 0; b < batch; b++) sim_->step();
      }
      const auto t1 = clk::now();
      const double per = usSince(t0, t1) / batch;
      emaStep = emaStep ? 0.95 * emaStep + 0.05 * per : per;
      emaJit = 0.95 * emaJit + 0.05 * jit;
      winMax = std::max(winMax, per);
      winSteps += batch; winWakes++;
      if (t1 - wake > period) {
        winOver++;
        std::lock_guard<std::mutex> lk(rtM_);
        rt_.overruns++;
      }
      { std::lock_guard<std::mutex> lk(rtM_); rt_.stepUs = emaStep; rt_.jitterUs = emaJit; }
      next += period;
      if (next < t1) next = t1;   // late: re-anchor instead of bursting to catch up
      std::this_thread::sleep_until(next);
    }
  }

  // =========================================================== networking
  int serve() {
    std::string err;
    const int wanted = cfg_.port;
    int lfd = -1;
    for (int p = wanted; p <= std::min(65535, wanted + 20); p++) {   // busy port → try the next ones
      int e = 0;
      lfd = http::listenTcp(cfg_.host, p, err, &e);
      if (lfd >= 0) { cfg_.port = p; break; }
      if (e != EADDRINUSE || cfg_.strictPort) break;
    }
    if (lfd < 0) {
      std::fprintf(stderr, "could not listen on %s:%d: %s\n", cfg_.host.c_str(), wanted, err.c_str());
      if (err.find("in use") != std::string::npos) {
        if (cfg_.strictPort) std::fprintf(stderr, "  port %d is busy. Stop the other copy (Ctrl+C in its terminal) or pick another port.\n", wanted);
        else std::fprintf(stderr, "  ports %d-%d are all busy. Stop the other copy (Ctrl+C in its terminal) or pick another port.\n", wanted, std::min(65535, wanted + 20));
      }
      return 1;
    }
    const std::string query = cfg_.token.empty() ? "" : "?token=" + cfg_.token;
    const std::string local = "http://127.0.0.1:" + std::to_string(cfg_.port) + "/" + query;
    const std::string base = "http://" + (cfg_.host == "0.0.0.0" ? std::string("<this-device-ip>") : cfg_.host) + ":" + std::to_string(cfg_.port) + "/";
    std::printf("Trojan Sentinel backend %s (C++ engine)\n", VERSION);
    if (cfg_.port != wanted) std::printf("  note:    port %d was busy, using %d instead\n", wanted, cfg_.port);
    std::printf("  open:    %s%s\n", base.c_str(), query.c_str());
    if (cfg_.host == "0.0.0.0") std::printf("  local:   %s\n", local.c_str());
    std::printf("  bind:    %s:%d %s\n", cfg_.host.c_str(), cfg_.port, isLoopback(cfg_.host) ? "(loopback only)" : "(network, token required)");
    std::printf("  rate:    %.0f cycles/s, stream %d fps   (Ctrl-C to stop)\n", targetHz_.load(), cfg_.fps);
    std::printf("  ui:      serving %s/index.html (edits are picked up on browser refresh)\n\n", cfg_.www.c_str());
    std::fflush(stdout);
    if (cfg_.open) openBrowser(local);

    while (!g_stop) {
      pollfd pfd{lfd, POLLIN, 0};
      if (::poll(&pfd, 1, 250) <= 0) continue;
      const int c = ::accept(lfd, nullptr, nullptr);
      if (c < 0) continue;
      if (conns_.load() >= cfg_.maxConns) {
        http::setTimeouts(c, 1, 1);
        http::sendAll(c, http::response(503, "application/json", jsonError("too many connections")));
        ::close(c);
        continue;
      }
      conns_++;
      try {
        std::thread([this, c] { handleConn(c); }).detach();
      } catch (...) {   // thread creation failed (resource limit) — shed load
        conns_--;
        ::close(c);
      }
    }
    ::close(lfd);
    for (int i = 0; i < 100 && conns_.load() > 0; i++) std::this_thread::sleep_for(100ms);
    return 0;
  }

  void handleConn(int fd) {
    struct Guard { App* a; int fd; ~Guard() { ::shutdown(fd, SHUT_RDWR); ::close(fd); a->conns_--; } } guard{this, fd};
    http::setTimeouts(fd, 5, 5);
    http::Request req;
    const int st = http::readRequest(fd, req);
    if (st == -1) return;
    if (st) { http::sendAll(fd, http::response(st, "application/json", jsonError(http::statusText(st)))); return; }
    if (!hostAllowed(req.header("host"))) {
      http::sendAll(fd, http::response(421, "application/json", jsonError("unexpected Host header")));
      return;
    }
    try {
      route(fd, req);
    } catch (const std::exception& e) {
      http::sendAll(fd, http::response(500, "application/json", jsonError("internal error")));
    }
  }

  // =========================================================== headless demo
  int headless() {
    running_ = true;
    uint64_t lastSeq = 0;
    bool inserted = false;
    auto lastStatus = clk::now();
    std::printf("Headless run: %ld cycles at %.0f cycles/s%s\n", cfg_.headless, targetHz_.load(),
                cfg_.headlessTrojan.empty() ? "" : (", trojan '" + cfg_.headlessTrojan + "'").c_str());
    while (!g_stop) {
      std::this_thread::sleep_for(50ms);
      long t;
      {
        std::lock_guard<std::mutex> lk(simM_);
        t = sim_->t;
        TrojanType ty;
        const long at = cfg_.headlessAt >= 0 ? cfg_.headlessAt : sim_->calibEnd + 200;
        if (!inserted && !cfg_.headlessTrojan.empty() && t >= at && parseTrojanType(cfg_.headlessTrojan, ty)) {
          sim_->insertTrojan(ty);
          inserted = true;
        }
        printLogs(lastSeq);
        if (clk::now() - lastStatus >= 1s) {
          lastStatus = clk::now();
          int alarms = 0;
          for (auto& s : sim_->sensors) alarms += s.alarm;
          RtStats r = rtCopy();
          std::printf("  [t=%6ld] %-7s %-7s alarms=%d  %.0f cyc/s  step=%.1fus  jitter=%.0fus  overruns=%ld  cpu=%.0f%%\n",
                      t, modeName(sim_->mode()), PHASES[sim_->phase], alarms, r.actualHz, r.stepUs, r.jitterUs, r.overruns, r.cpuPct);
          std::fflush(stdout);
        }
      }
      if (t >= cfg_.headless) break;
    }
    running_ = false;
    std::lock_guard<std::mutex> lk(simM_);
    const auto& tr = sim_->trojan;
    std::printf("\nDone at cycle %ld. False alarms: %ld. ", sim_->t, sim_->falseAlarms);
    if (tr) std::printf("Trojan %s.\n", tr->detectedAt >= 0 ? "DETECTED" : "not detected");
    else std::printf("No trojan inserted.\n");
    return 0;
  }

  void consoleLoop() {   // mirrors engine events to the terminal in server mode
    uint64_t last = 0;
    while (!g_stop) {
      std::this_thread::sleep_for(100ms);
      std::lock_guard<std::mutex> lk(simM_);
      printLogs(last);
    }
  }

  void shutdown() {
    sweepCancel_ = true;
    if (sweepThread_.joinable()) sweepThread_.join();
  }

  std::atomic<bool> running_{false};

 private:
  Config cfg_;
  std::mutex simM_;
  std::unique_ptr<Sim> sim_;
  uint64_t cfgVer_ = 1;
  std::atomic<double> targetHz_{240};
  std::mutex rtM_;
  RtStats rt_;
  std::mutex staticM_;
  std::map<std::string, StaticFile> files_;
  std::atomic<int> conns_{0}, streams_{0};
  std::atomic<uint64_t> nextClient_{1};
  std::mutex clientsM_;
  std::map<uint64_t, std::shared_ptr<std::atomic<int>>> clientSel_;
  // request-rate limiter for control endpoints
  std::mutex rateM_;
  clk::time_point rateWin_ = clk::now();
  int rateCount_ = 0;
  // Monte-Carlo sweep
  std::mutex sweepM_;
  std::thread sweepThread_;
  bool sweepRunning_ = false;
  std::atomic<bool> sweepCancel_{false};
  std::atomic<int> sweepDone_{0};
  int sweepTotal_ = 0, sweepTrials_ = 0, sweepThreads_ = 1;
  std::string sweepType_ = "all";
  double sweepMs_ = 0;
  clk::time_point sweepStart_;
  std::vector<SweepAgg> sweepResults_;

  RtStats rtCopy() { std::lock_guard<std::mutex> lk(rtM_); return rt_; }

  void printLogs(uint64_t& last) {   // caller holds simM_
    for (auto& e : sim_->logs) {
      if (e.seq <= last) continue;
      last = e.seq;
      if (cfg_.quiet && e.kind != "detect" && e.kind != "fa" && e.kind != "warn") continue;
      std::printf("  %6ld  %-6s %s\n", e.t, e.kind.c_str(), e.msg.c_str());
    }
    std::fflush(stdout);
  }

  void noteReset() {   // caller holds simM_ (or is the constructor)
    char buf[200];
    std::snprintf(buf, sizeof buf, "Placed %d sensors (%s) on the C++ backend. %.0f%% of the die is within 2\xCF\x83 of a sensor.",
                  sim_->o.nSensors, sim_->o.spread ? "spread random (best-candidate)" : "uniform random", sim_->coveragePct * 100);
    sim_->note("info", buf);
  }

  bool hostAllowed(const std::string& host) const {
    if (!isLoopback(cfg_.host)) return true;   // network mode is protected by the token instead
    const std::string p = ":" + std::to_string(cfg_.port);
    return host == "127.0.0.1" + p || host == "localhost" + p || (cfg_.port == 80 && (host == "127.0.0.1" || host == "localhost"));
  }

  bool authorized(const http::Request& r) const {
    if (cfg_.token.empty()) return true;
    std::string t = r.header("x-ts-token");
    if (t.empty()) t = r.param("token").value_or("");
    return constTimeEq(t, cfg_.token);
  }

  bool rateOk() {
    std::lock_guard<std::mutex> lk(rateM_);
    const auto now = clk::now();
    if (now - rateWin_ >= 1s) { rateWin_ = now; rateCount_ = 0; }
    return ++rateCount_ <= 60;   // ≤60 control calls per second, all clients combined
  }

  void reply(int fd, int code, const std::string& body) { http::sendAll(fd, http::response(code, "application/json", body)); }
  void ok(int fd, const std::string& extra = "") { reply(fd, 200, "{\"ok\":true" + extra + "}"); }
  void bad(int fd, const std::string& why) { reply(fd, 400, jsonError(why)); }

  // =========================================================== routing
  void route(int fd, const http::Request& r) {
    const std::string& path = r.path;

    if (r.method == "GET") {
      std::string body, type;
      if (getStatic(path, body, type)) { http::sendAll(fd, http::response(200, type, body)); return; }
      if (path == "/api/health") { ok(fd, ",\"engine\":\"c++\",\"version\":\"" + std::string(VERSION) + "\",\"auth\":" + (cfg_.token.empty() ? "false" : "true")); return; }
    }
    if (path.rfind("/api/", 0) != 0) { reply(fd, 404, jsonError("not found")); return; }
    if (!authorized(r)) { reply(fd, 401, jsonError("missing or wrong access token")); return; }

    if (r.method == "GET") {
      if (path == "/api/stream") { stream(fd, r); return; }
      if (path == "/api/config") { std::lock_guard<std::mutex> lk(simM_); reply(fd, 200, configJson()); return; }
      if (path == "/api/sweep") { reply(fd, 200, sweepJson()); return; }
      reply(fd, 404, jsonError("not found"));
      return;
    }

    // ---- control endpoints: POST + custom header (blocks cross-site form/CSRF posts)
    if (r.header("x-ts-client") != "1") { reply(fd, 403, jsonError("missing X-TS-Client header")); return; }
    if (!rateOk()) { reply(fd, 429, jsonError("slow down")); return; }

    double v = 0;
    if (path == "/api/run") {
      if (numParam(r, "on", v) != P::Ok || (v != 0 && v != 1)) return bad(fd, "on must be 0 or 1");
      running_ = v == 1;
      return ok(fd);
    }
    if (path == "/api/rate") {
      if (numParam(r, "hz", v) != P::Ok || v < 1 || v > MAX_HZ) return bad(fd, "hz must be 1..20000");
      targetHz_ = std::floor(v);
      return ok(fd);
    }
    if (path == "/api/step") {
      double n = 1;
      if (numParam(r, "n", n) == P::Bad || n < 1 || n > 1000) return bad(fd, "n must be 1..1000");
      std::lock_guard<std::mutex> lk(simM_);
      for (int k = 0; k < (int)n; k++) sim_->step();
      return ok(fd, ",\"t\":" + std::to_string(sim_->t));
    }
    if (path == "/api/skip") {
      std::lock_guard<std::mutex> lk(simM_);
      while (sim_->t < sim_->calibEnd) sim_->step();   // bounded: calibEnd ≤ 5000
      return ok(fd, ",\"t\":" + std::to_string(sim_->t));
    }
    if (path == "/api/reset") return doReset(fd, r);
    if (path == "/api/trojan/insert") {
      TrojanType ty;
      if (!parseTrojanType(r.param("type").value_or(""), ty)) return bad(fd, "unknown trojan type");
      double x = 0, y = 0;
      const P px = numParam(r, "x", x), py = numParam(r, "y", y);
      if (px == P::Bad || py == P::Bad || (px == P::Ok) != (py == P::Ok)) return bad(fd, "x and y must both be numbers, or both absent");
      std::lock_guard<std::mutex> lk(simM_);
      if (px == P::Ok) sim_->insertTrojan(ty, std::make_pair(x, y));
      else sim_->insertTrojan(ty);
      return ok(fd);
    }
    if (path == "/api/trojan/remove") { std::lock_guard<std::mutex> lk(simM_); sim_->removeTrojan(); return ok(fd); }
    if (path == "/api/alarms/clear") {
      std::lock_guard<std::mutex> lk(simM_);
      sim_->clearAlarms();
      sim_->note("info", "Alarms acknowledged; sensors re-armed.");
      return ok(fd);
    }
    if (path == "/api/select") {
      double cid = 0, id = 0;
      if (numParam(r, "client", cid) != P::Ok || numParam(r, "id", id) != P::Ok || id < 0 || id >= MAX_SENSORS) return bad(fd, "client and id required");
      std::lock_guard<std::mutex> lk(clientsM_);
      auto it = clientSel_.find(static_cast<uint64_t>(cid));
      if (it == clientSel_.end()) return reply(fd, 404, jsonError("unknown client"));
      it->second->store(static_cast<int>(id));
      return ok(fd);
    }
    if (path == "/api/sweep/start") return startSweep(fd, r);
    if (path == "/api/sweep/cancel") { sweepCancel_ = true; return ok(fd); }
    reply(fd, 404, jsonError("not found"));
  }

  void doReset(int fd, const http::Request& r) {
    std::lock_guard<std::mutex> lk(simM_);
    Options o = sim_->o;
    double v = 0;
    P p;
    if ((p = numParam(r, "seed", v)) == P::Bad || (p == P::Ok && (v < 0 || v > 4294967295.0))) return bad(fd, "seed must be 0..4294967295");
    if (p == P::Ok) o.seed = static_cast<uint32_t>(v);
    if ((p = numParam(r, "n", v)) == P::Bad) return bad(fd, "bad n");
    if (p == P::Ok) o.nSensors = static_cast<int>(v);
    if ((p = numParam(r, "sigma", v)) == P::Bad) return bad(fd, "bad sigma");
    if (p == P::Ok) o.sigma = v;
    if ((p = numParam(r, "calib", v)) == P::Bad) return bad(fd, "bad calib");
    if (p == P::Ok) o.calibCycles = static_cast<int>(v);
    if ((p = numParam(r, "margin", v)) == P::Bad) return bad(fd, "bad margin");
    if (p == P::Ok) o.margin = v;
    if (auto pl = r.param("placement")) {
      if (*pl != "uniform" && *pl != "spread") return bad(fd, "placement must be uniform or spread");
      o.spread = *pl == "spread";
    }
    o.clamp();   // engine-side ranges are the final authority
    const uint64_t seq = sim_->logSeq;
    sim_ = std::make_unique<Sim>(o, seq);
    cfgVer_++;
    noteReset();
    ok(fd);
  }

  // =========================================================== streaming
  void stream(int fd, const http::Request& r) {
    if (streams_.load() >= cfg_.maxStreams) { reply(fd, 503, jsonError("too many live viewers")); return; }
    streams_++;
    auto sel = std::make_shared<std::atomic<int>>(0);
    double s0 = 0;
    if (numParam(r, "sel", s0) == P::Ok && s0 >= 0 && s0 < MAX_SENSORS) sel->store(static_cast<int>(s0));
    const uint64_t id = nextClient_++;
    { std::lock_guard<std::mutex> lk(clientsM_); clientSel_[id] = sel; }

    std::string head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\n"
                       "Connection: keep-alive\r\nX-Accel-Buffering: no\r\n" + http::securityHeaders() + "\r\n";
    head += "retry: 2000\n\nevent: hello\ndata: {\"client\":" + std::to_string(id) + ",\"engine\":\"c++\",\"version\":\"" + VERSION + "\"}\n\n";
    bool alive = http::sendAll(fd, head);

    uint64_t lastCfg = 0, lastSeq = 0;
    const auto period = std::chrono::milliseconds(1000 / std::clamp(cfg_.fps, 1, 30));
    auto next = clk::now();
    Snap snap;
    while (alive && !g_stop) {
      std::string msg;
      {
        std::lock_guard<std::mutex> lk(simM_);
        if (cfgVer_ != lastCfg) { msg += "event: config\ndata: " + configJson() + "\n\n"; lastCfg = cfgVer_; }
        capture(snap, sel->load(), lastSeq);
      }
      if (!snap.logs.empty()) lastSeq = snap.logs.back().seq;
      msg += "event: frame\ndata: " + frameJson(snap) + "\n\n";
      alive = http::sendAll(fd, msg);
      next += period;
      std::this_thread::sleep_until(next);
      if (clk::now() > next + period) next = clk::now();
    }
    { std::lock_guard<std::mutex> lk(clientsM_); clientSel_.erase(id); }
    streams_--;
  }

  void capture(Snap& s, int sel, uint64_t lastSeq) {   // caller holds simM_
    const Sim& m = *sim_;
    s.t = m.t; s.calibLearn = m.calibLearn; s.calibEnd = m.calibEnd; s.falseAlarms = m.falseAlarms;
    s.mode = m.mode(); s.phase = m.phase; s.power = m.power;
    s.act = m.act; s.temp = m.temp;
    s.sensors.clear();
    for (auto& x : m.sensors) s.sensors.push_back({x.id, (float)x.x, (float)x.y, (float)x.ewma, (float)x.thr, x.alarm});
    s.hasTrojan = m.trojan.has_value();
    if (s.hasTrojan) { s.trojan = *m.trojan; s.trojan.cells.clear(); }
    s.est = m.est;
    s.logs.clear();
    for (auto& e : m.logs) if (e.seq > lastSeq) s.logs.push_back(e);
    s.selId = std::clamp(sel, 0, (int)m.sensors.size() - 1);
    const Sensor& ss = m.sensors[s.selId];
    const int n = ss.hP.size();
    s.p.resize(n); s.mu.resize(n); s.sd.resize(n); s.score.resize(n); s.ph.resize(n);
    for (int i = 0; i < n; i++) { s.p[i] = ss.hP.at(i); s.mu[i] = ss.hMu.at(i); s.sd[i] = ss.hSd.at(i); s.score[i] = ss.hScore.at(i); s.ph[i] = ss.hPhase.at(i); }
    s.cfgVer = cfgVer_;
  }

  std::string configJson() {   // caller holds simM_
    const Sim& m = *sim_;
    JsonWriter j;
    j.beginObject();
    j.kvi("cfgVer", (long long)cfgVer_).kvs("engine", "c++").kvs("version", VERSION);
    j.key("options").beginObject()
        .kvi("seed", m.o.seed).kvi("nSensors", m.o.nSensors).kvs("placement", m.o.spread ? "spread" : "uniform")
        .kv("sigma", m.o.sigma).kvi("calibCycles", m.o.calibCycles).kv("margin", m.o.margin)
        .endObject();
    j.key("blockOf").beginArray();
    for (auto b : m.blockOf) j.integer(b);
    j.endArray();
    j.key("coverage").beginArray();
    for (auto c : m.coverage) j.num(c, 3);
    j.endArray();
    j.kv("coveragePct", m.coveragePct);
    j.key("sensors").beginArray();
    for (auto& s : m.sensors) j.beginObject().kvi("id", s.id).kv("x", s.x, 5).kv("y", s.y, 5).kv("sigma", s.sigma).endObject();
    j.endArray();
    j.kvb("running", running_).kv("targetHz", targetHz_);
    j.key("limits").beginObject().kvi("maxSensors", MAX_SENSORS).kv("maxHz", MAX_HZ).endObject();
    j.endObject();
    return j.out;
  }

  std::string frameJson(const Snap& s) {
    JsonWriter j;
    j.beginObject();
    j.kvi("t", s.t).kvs("mode", modeName(s.mode)).kvi("phase", s.phase)
        .kvi("calibLearn", s.calibLearn).kvi("calibEnd", s.calibEnd).kvi("falseAlarms", s.falseAlarms)
        .kv("power", s.power, 5).kvi("cfgVer", (long long)s.cfgVer).kvb("running", running_).kv("targetHz", targetHz_);
    j.key("act").beginArray();
    for (auto a : s.act) j.num(a, 3);
    j.endArray();
    j.key("temp").beginArray();
    for (auto t : s.temp) j.num(t, 4);
    j.endArray();
    j.key("sensors").beginArray();
    for (auto& x : s.sensors) j.beginObject().kvi("id", x.id).kv("ewma", x.ewma, 4).kv("thr", x.thr, 4).kvb("alarm", x.alarm).endObject();
    j.endArray();
    j.key("trojan");
    if (!s.hasTrojan) j.null();
    else {
      const Trojan& t = s.trojan;
      j.beginObject().kvs("type", t.spec().key).kv("x", t.x, 5).kv("y", t.y, 5).kv("radius", t.spec().radius)
          .kvb("active", t.active).kv("level", t.level, 3);
      j.key("firstActive"); t.firstActive < 0 ? j.null() : j.integer(t.firstActive);
      j.key("detectedAt"); t.detectedAt < 0 ? j.null() : j.integer(t.detectedAt);
      j.endObject();
    }
    j.key("est");
    if (!s.est.valid) j.null();
    else {
      j.beginObject().kv("x", s.est.x).kv("y", s.est.y);
      if (s.est.err >= 0) j.kv("err", s.est.err, 4);
      j.endObject();
    }
    j.key("logs").beginArray();
    for (auto& e : s.logs) j.beginObject().kvi("seq", (long long)e.seq).kvi("t", e.t).kvs("kind", e.kind).kvs("msg", e.msg).endObject();
    j.endArray();
    j.key("sel").beginObject().kvi("id", s.selId);
    auto arr = [&](const char* k, const std::vector<float>& v, int sig) { j.key(k).beginArray(); for (auto x : v) j.num(x, sig); j.endArray(); };
    arr("p", s.p, 5); arr("mu", s.mu, 5); arr("sd", s.sd, 4); arr("score", s.score, 4);
    j.key("phase").beginArray();
    for (auto x : s.ph) j.integer(x);
    j.endArray();
    j.endObject();
    const RtStats r = rtCopy();
    j.key("rt").beginObject().kv("actualHz", r.actualHz, 5).kv("stepUs", r.stepUs, 4).kv("maxStepUs", r.maxStepUs, 4)
        .kv("jitterUs", r.jitterUs, 4).kv("cpuPct", r.cpuPct, 3).kvi("overruns", r.overruns).kvi("throttles", r.throttles)
        .kvi("viewers", streams_.load()).endObject();
    j.endObject();
    return j.out;
  }

  // =========================================================== Monte-Carlo sweep
  void startSweep(int fd, const http::Request& r) {
    double trials = 10;
    if (numParam(r, "trials", trials) == P::Bad || trials < 1 || trials > 50) return bad(fd, "trials must be 1..50");
    const std::string type = r.param("type").value_or("all");
    TrojanType fixed = TrojanType::TimeBomb;
    if (type != "all" && !parseTrojanType(type, fixed)) return bad(fd, "unknown trojan type");
    Options base;
    { std::lock_guard<std::mutex> lk(simM_); base = sim_->o; }

    std::lock_guard<std::mutex> lk(sweepM_);
    if (sweepRunning_) return reply(fd, 409, jsonError("a sweep is already running"));
    if (sweepThread_.joinable()) sweepThread_.join();
    sweepRunning_ = true;
    sweepCancel_ = false;
    sweepDone_ = 0;
    sweepTrials_ = static_cast<int>(trials);
    sweepTotal_ = sweepTrials_ * static_cast<int>(std::size(SWEEP_COUNTS));
    sweepType_ = type;
    sweepResults_.clear();
    sweepStart_ = clk::now();
    // leave a core for the real-time loop
    sweepThreads_ = std::clamp(static_cast<int>(std::thread::hardware_concurrency()) - 1, 1, 4);
    sweepThread_ = std::thread([this, base, type, fixed] { sweepWorker(base, type == "all", fixed); });
    ok(fd);
  }

  void sweepWorker(Options base, bool mixed, TrojanType fixed) {
    const int trials = sweepTrials_;
    for (int n : SWEEP_COUNTS) {
      std::vector<TrialResult> rs(static_cast<size_t>(trials));
      std::atomic<int> idx{0};
      auto work = [&] {
        for (int i; (i = idx++) < trials && !sweepCancel_ && !g_stop;) {
          Options o = base;
          o.nSensors = n;
          o.seed = static_cast<uint32_t>(static_cast<uint64_t>(base.seed) * 7919ull + n * 104729ull + i * 31337ull);
          rs[static_cast<size_t>(i)] = runTrial(o, mixed ? static_cast<TrojanType>(i % N_TROJAN) : fixed);
          sweepDone_++;
        }
      };
      std::vector<std::thread> pool;
      for (int k = 0; k < sweepThreads_; k++) pool.emplace_back(work);
      for (auto& th : pool) th.join();
      if (sweepCancel_ || g_stop) break;

      SweepAgg a{n, 0, 0, NAN, NAN, 0};
      std::vector<double> lat, loc;
      for (auto& x : rs) {
        a.det += x.detected; a.fa += x.fa; a.cov += x.coverage;
        if (x.detected) { lat.push_back(x.latency); if (x.locErr >= 0) loc.push_back(x.locErr); }
      }
      a.det /= trials; a.fa /= trials; a.cov /= trials;
      if (!lat.empty()) a.lat = median(lat);
      if (!loc.empty()) a.loc = median(loc);
      std::lock_guard<std::mutex> lk(sweepM_);
      sweepResults_.push_back(a);
      sweepMs_ = usSince(sweepStart_, clk::now()) / 1000;
    }
    std::lock_guard<std::mutex> lk(sweepM_);
    sweepMs_ = usSince(sweepStart_, clk::now()) / 1000;
    sweepRunning_ = false;
  }

  std::string sweepJson() {
    std::lock_guard<std::mutex> lk(sweepM_);
    JsonWriter j;
    j.beginObject().kvb("running", sweepRunning_).kvi("done", sweepDone_.load()).kvi("total", sweepTotal_)
        .kvs("type", sweepType_).kvi("trials", sweepTrials_).kvi("threads", sweepThreads_)
        .kv("elapsedMs", sweepRunning_ ? usSince(sweepStart_, clk::now()) / 1000 : sweepMs_, 6);
    j.key("counts").beginArray();
    for (int n : SWEEP_COUNTS) j.integer(n);
    j.endArray();
    j.key("results").beginArray();
    for (auto& a : sweepResults_)
      j.beginObject().kvi("n", a.n).kv("det", a.det, 4).kv("fa", a.fa, 4).kv("lat", a.lat, 4).kv("loc", a.loc, 4).kv("cov", a.cov, 4).endObject();
    j.endArray().endObject();
    return j.out;
  }
};

void usage() {
  std::puts(
      "usage: trojan-sentinel [options]\n"
      "  --www DIR          directory holding index.html, app.js, engine.js (default: .. or .)\n"
      "  --host IPv4        bind address (default 127.0.0.1; 0.0.0.0 = whole network, needs token)\n"
      "  --port N           TCP port (default 8080); if busy, the next free port up to N+20 is used\n"
      "  --strict-port      fail instead of moving to another port when N is busy\n"
      "  --open             open the UI in your default browser once the server is up\n"
      "  --token T          access token (16-128 chars [A-Za-z0-9_-]); auto-generated for network binds\n"
      "  --token-file F     read the token from a file (first line)\n"
      "  --hz N             simulation cycles per second, 1..20000 (default 240)\n"
      "  --fps N            stream frames per second to each viewer, 1..30 (default 20)\n"
      "  --sensors N --seed N --sigma S --calib N --margin M --spread   initial simulation settings\n"
      "  --headless N       no web server: run N cycles in real time and print events to the terminal\n"
      "  --trojan TYPE      (headless) insert timebomb|rare|covert|heater|parametric ...\n"
      "  --at CYCLE         (headless) ... at this cycle (default: 200 cycles after calibration)\n"
      "  --quiet            only print detections, false alarms and warnings\n"
      "  --allow-root       permit running as root (not recommended)\n");
}

bool parseArgs(int argc, char** argv, Config& c) {
  auto need = [&](int& i) -> const char* { if (i + 1 >= argc) throw std::runtime_error(std::string("missing value for ") + argv[i]); return argv[++i]; };
  auto num = [&](int& i, double lo, double hi) {
    const char* name = argv[i];
    const char* s = need(i);
    char* end = nullptr;
    errno = 0;
    const double v = std::strtod(s, &end);
    if (errno || !end || *end || !std::isfinite(v) || v < lo || v > hi)
      throw std::runtime_error(std::string("invalid value for ") + name + ": " + s);
    return v;
  };
  try {
    for (int i = 1; i < argc; i++) {
      const std::string a = argv[i];
      if (a == "--www") c.www = need(i);
      else if (a == "--host") c.host = need(i);
      else if (a == "--port") c.port = (int)num(i, 1, 65535);
      else if (a == "--token") c.token = need(i);
      else if (a == "--token-file") {
        std::ifstream f(need(i));
        if (!f || !std::getline(f, c.token)) throw std::runtime_error("cannot read token file");
        while (!c.token.empty() && (c.token.back() == '\r' || c.token.back() == ' ')) c.token.pop_back();
      }
      else if (a == "--hz") c.hz = num(i, 1, MAX_HZ);
      else if (a == "--fps") c.fps = (int)num(i, 1, 30);
      else if (a == "--sensors") c.sim.nSensors = (int)num(i, 2, MAX_SENSORS);
      else if (a == "--seed") c.sim.seed = (uint32_t)num(i, 0, 4294967295.0);
      else if (a == "--sigma") c.sim.sigma = num(i, 1, 6);
      else if (a == "--calib") c.sim.calibCycles = (int)num(i, 200, 5000);
      else if (a == "--margin") c.sim.margin = num(i, 1, 3);
      else if (a == "--spread") c.sim.spread = true;
      else if (a == "--headless") c.headless = (long)num(i, 1, 1e9);
      else if (a == "--trojan") { c.headlessTrojan = need(i); TrojanType t; if (!parseTrojanType(c.headlessTrojan, t)) throw std::runtime_error("unknown trojan type"); }
      else if (a == "--at") c.headlessAt = (long)num(i, 0, 1e9);
      else if (a == "--quiet") c.quiet = true;
      else if (a == "--open") c.open = true;
      else if (a == "--strict-port") c.strictPort = true;
      else if (a == "--allow-root") c.allowRoot = true;
      else if (a == "-h" || a == "--help") { usage(); std::exit(0); }
      else throw std::runtime_error("unknown option " + a);
    }
  } catch (const std::exception& e) {
    std::fprintf(stderr, "error: %s\n\n", e.what());
    usage();
    return false;
  }
  return true;
}

}  // namespace

int main(int argc, char** argv) {
  Config cfg;
  if (!parseArgs(argc, argv, cfg)) return 2;

  if (::geteuid() == 0 && !cfg.allowRoot) {
    std::fprintf(stderr, "refusing to run as root: start it as a normal user (or pass --allow-root)\n");
    return 1;
  }
  rlimit noCore{0, 0};
  ::setrlimit(RLIMIT_CORE, &noCore);       // never dump memory (token) to disk
  std::signal(SIGPIPE, SIG_IGN);
  struct sigaction sa{};
  sa.sa_handler = onSignal;
  sigemptyset(&sa.sa_mask);
  ::sigaction(SIGINT, &sa, nullptr);
  ::sigaction(SIGTERM, &sa, nullptr);

  if (cfg.headless < 0) {
    if (!cfg.token.empty() && !validToken(cfg.token)) { std::fprintf(stderr, "token must be 16-128 chars of [A-Za-z0-9_-]\n"); return 2; }
    if (!isLoopback(cfg.host) && cfg.token.empty()) cfg.token = randomToken();
    if (cfg.www.empty()) cfg.www = std::ifstream("index.html") ? "." : "..";
  }

  App app(cfg);
  if (cfg.headless < 0) {
    std::string err;
    if (!app.loadStatic(err)) { std::fprintf(stderr, "error: %s\n", err.c_str()); return 1; }
  }

  std::thread simThread([&] { app.simLoop(); });
  int rc;
  if (cfg.headless >= 0) {
    rc = app.headless();
    g_stop = true;
  } else {
    std::thread console([&] { app.consoleLoop(); });
    rc = app.serve();
    g_stop = true;
    console.join();
  }
  simThread.join();
  app.shutdown();
  std::puts("stopped.");
  return rc;
}
