// Self-test suite: engine correctness, determinism, input clamping,
// HTTP parser robustness (including random fuzzing) and JSON escaping.
#include <cmath>
#include <cstdio>
#include <random>
#include <string>

#include "engine.hpp"
#include "http.hpp"
#include "json.hpp"

using namespace ts;

static int g_fail = 0, g_pass = 0;
#define CHECK(cond)                                                              \
  do {                                                                           \
    if (cond) g_pass++;                                                          \
    else { g_fail++; std::printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } \
  } while (0)

static void testDeterminism() {
  std::puts("determinism: same seed -> identical run");
  Options o;
  Sim a(o), b(o);
  for (int i = 0; i < 2000; i++) { a.step(); b.step(); }
  bool same = true;
  for (int i = 0; i < NC; i++) same = same && a.act[i] == b.act[i] && a.temp[i] == b.temp[i];
  for (size_t j = 0; j < a.sensors.size(); j++) same = same && a.sensors[j].ewma == b.sensors[j].ewma;
  CHECK(same);
  Options o2 = o; o2.seed = 8;
  Sim c(o2);
  for (int i = 0; i < 10; i++) c.step();
  Sim d(o);
  for (int i = 0; i < 10; i++) d.step();
  CHECK(c.sensors[0].x != d.sensors[0].x);   // different seed -> different placement
}

static void testParityWithJs() {
  // Reference values produced by the browser engine (node engine.js, default options).
  std::puts("parity: matches the JavaScript engine");
  Sim s(Options{});
  for (int k = 0; k < 1600; k++) s.step();
  CHECK(std::fabs(s.sensors[0].read[0] - 12.311466) < 1e-5);
  CHECK(std::fabs(s.sensors[3].read[2] - 48.456831) < 1e-5);
  CHECK(std::fabs(s.sensors[0].thr - 0.8436) < 1e-4);
  s.insertTrojan(TrojanType::Heater, std::make_pair(10.0, 5.0));
  while (s.t < 2100) s.step();
  CHECK(s.trojan->detectedAt == 1931);
}

static void testCalibrationAndDetection() {
  std::puts("calibration: thresholds finite, no NaN; trojan detected near sensors");
  Options o;
  o.nSensors = 32;
  Sim s(o);
  while (s.t < s.calibEnd) s.step();
  bool finite = true;
  for (auto& x : s.sensors) finite = finite && std::isfinite(x.thr) && x.thr >= 0.5 && std::isfinite(x.ewma);
  CHECK(finite);
  CHECK(s.mode() == Mode::Monitor);
  // plant a power virus right on top of a sensor -> must be caught
  s.insertTrojan(TrojanType::Heater, std::make_pair(s.sensors[0].x, s.sensors[0].y));
  for (int k = 0; k < 800 && s.trojan->detectedAt < 0; k++) s.step();
  CHECK(s.trojan->detectedAt >= 0);
  s.localize();
  CHECK(s.est.valid && s.est.err < 6);
}

static void testFalseAlarmRate() {
  std::puts("false alarms: clean runs mostly stay quiet");
  int fa = 0;
  for (uint32_t seed = 100; seed < 110; seed++) {
    Options o; o.seed = seed; o.nSensors = 8;
    Sim s(o);
    while (s.t < s.calibEnd + 400) s.step();
    fa += s.falseAlarms > 0;
  }
  std::printf("  %d/10 clean runs had a false alarm\n", fa);
  CHECK(fa <= 4);
}

static void testClamping() {
  std::puts("clamping: hostile options are forced into safe ranges");
  Options o;
  o.nSensors = 100000; o.sigma = NAN; o.calibCycles = -5; o.margin = INFINITY; o.lambda = -1; o.warmup = 1 << 30;
  o.clamp();
  CHECK(o.nSensors == MAX_SENSORS);
  CHECK(o.sigma == 3.0);
  CHECK(o.calibCycles == 200);
  CHECK(o.margin == 1.4);
  CHECK(o.lambda == 0.01);
  CHECK(o.warmup == 1000);
  Sim s(o);   // must construct and run fine
  for (int i = 0; i < 300; i++) s.step();
  CHECK((int)s.sensors.size() == MAX_SENSORS);
  // out-of-die trojan coordinates are clamped
  s.insertTrojan(TrojanType::Rare, std::make_pair(-1e9, 1e9));
  CHECK(s.trojan->x >= 0.5 && s.trojan->y <= W - 0.5);
  s.insertTrojan(TrojanType::Rare, std::make_pair(NAN, NAN));
  CHECK(std::isfinite(s.trojan->x));
  for (int i = 0; i < 50; i++) s.step();
  long logs = static_cast<long>(s.logs.size());
  CHECK(logs <= LOG_CAP);
}

static void testHttpParser() {
  std::puts("http: request parsing and validation");
  http::Request r;
  CHECK(http::parseRequestHead("GET /api/step?n=5&x=a%20b HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nX-TS-Client: 1\r\n", r) == 0);
  CHECK(r.path == "/api/step" && r.query["n"] == "5" && r.query["x"] == "a b");
  CHECK(r.header("x-ts-client") == "1" && r.header("host") == "127.0.0.1:8080");
  CHECK(http::parseRequestHead("DELETE / HTTP/1.1\r\n", r) == 405);
  CHECK(http::parseRequestHead("GET /../etc/passwd HTTP/1.1\r\n", r) == 400);
  CHECK(http::parseRequestHead("GET /%2e%2e/x HTTP/1.1\r\n", r) == 400);
  CHECK(http::parseRequestHead("GET / HTTP/2.0\r\n", r) == 505);
  CHECK(http::parseRequestHead("GET noslash HTTP/1.1\r\n", r) == 400);
  CHECK(http::parseRequestHead("GET /a?x=%zz HTTP/1.1\r\n", r) == 400);
  CHECK(http::parseRequestHead("GET /a?x=%00 HTTP/1.1\r\n", r) == 400);
  CHECK(http::parseRequestHead("GET /a?x=% HTTP/1.1\r\n", r) == 400);
  CHECK(http::parseRequestHead("GET /a?x=%4 HTTP/1.1\r\n", r) == 400);
  CHECK(http::parseRequestHead("GET /" + std::string(5000, 'a') + " HTTP/1.1\r\n", r) == 414);
  std::string many = "GET /a?";
  for (int i = 0; i < 40; i++) many += "k" + std::to_string(i) + "=1&";
  CHECK(http::parseRequestHead(many + " HTTP/1.1\r\n", r) == 400);
  std::string hdrs = "GET / HTTP/1.1\r\n";
  for (int i = 0; i < 70; i++) hdrs += "X-" + std::to_string(i) + ": v\r\n";
  CHECK(http::parseRequestHead(hdrs, r) == 431);
  CHECK(http::parseRequestHead("GET / HTTP/1.1\r\nBad header line\r\n", r) == 400);

  std::puts("http: fuzzing the parser with 200k random inputs");
  std::mt19937 rng(1234);
  const std::string alphabet = "GETPOST /?&=%+:\r\n\t\x01\x7f\xff" "abcXYZ0129.-_";
  int crashes = 0;
  for (int i = 0; i < 200000; i++) {
    std::string s = (i % 3 == 0) ? "GET /" : "";
    const int len = static_cast<int>(rng() % 200);
    for (int k = 0; k < len; k++) s += (i % 2) ? alphabet[rng() % alphabet.size()] : static_cast<char>(rng() & 0xff);
    try { http::parseRequestHead(s, r); } catch (...) { crashes++; }
  }
  CHECK(crashes == 0);
}

static void testJson() {
  std::puts("json: escaping and non-finite numbers");
  CHECK(JsonWriter::escape("a\"b\\c\n</script>\x01") == "\"a\\\"b\\\\c\\n\\u003c/script>\\u0001\"");
  JsonWriter j;
  j.beginObject().kv("a", NAN).kv("b", INFINITY).kvi("c", 3).key("d").beginArray().num(1.5).num(2).endArray().endObject();
  CHECK(j.out == "{\"a\":null,\"b\":null,\"c\":3,\"d\":[1.5,2]}");
}

static void testTrial() {
  std::puts("monte-carlo: runTrial is deterministic");
  Options o; o.seed = 42; o.nSensors = 16;
  const TrialResult a = runTrial(o, TrojanType::TimeBomb), b = runTrial(o, TrojanType::TimeBomb);
  CHECK(a.detected == b.detected && a.latency == b.latency && a.fa == b.fa);
}

int main() {
  testDeterminism();
  testParityWithJs();
  testCalibrationAndDetection();
  testFalseAlarmRate();
  testClamping();
  testHttpParser();
  testJson();
  testTrial();
  std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
  return g_fail ? 1 : 0;
}
