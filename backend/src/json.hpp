// Minimal streaming JSON writer. Escapes all strings; non-finite numbers become null.
#pragma once

#include <cmath>
#include <cstdio>
#include <string>
#include <vector>

namespace ts {

class JsonWriter {
 public:
  std::string out;

  JsonWriter& beginObject() { sep(); out += '{'; first_.push_back(true); return *this; }
  JsonWriter& endObject() { out += '}'; first_.pop_back(); return *this; }
  JsonWriter& beginArray() { sep(); out += '['; first_.push_back(true); return *this; }
  JsonWriter& endArray() { out += ']'; first_.pop_back(); return *this; }

  JsonWriter& key(const char* k) { sep(); quote(k); out += ':'; afterKey_ = true; return *this; }

  JsonWriter& num(double v, int sig = 6) {
    sep();
    if (!std::isfinite(v)) { out += "null"; return *this; }
    char buf[40];
    std::snprintf(buf, sizeof buf, "%.*g", sig, v);
    out += buf;
    return *this;
  }
  JsonWriter& integer(long long v) {
    sep();
    char buf[32];
    std::snprintf(buf, sizeof buf, "%lld", v);
    out += buf;
    return *this;
  }
  JsonWriter& boolean(bool b) { sep(); out += b ? "true" : "false"; return *this; }
  JsonWriter& null() { sep(); out += "null"; return *this; }
  JsonWriter& str(const std::string& s) { sep(); quote(s); return *this; }

  // convenience: "k": value
  JsonWriter& kv(const char* k, double v, int sig = 6) { return key(k).num(v, sig); }
  JsonWriter& kvi(const char* k, long long v) { return key(k).integer(v); }
  JsonWriter& kvb(const char* k, bool v) { return key(k).boolean(v); }
  JsonWriter& kvs(const char* k, const std::string& v) { return key(k).str(v); }

  static std::string escape(const std::string& s) { JsonWriter w; w.quote(s); return w.out; }

 private:
  std::vector<bool> first_;
  bool afterKey_ = false;

  void sep() {
    if (afterKey_) { afterKey_ = false; return; }
    if (!first_.empty()) { if (!first_.back()) out += ','; first_.back() = false; }
  }
  void quote(const std::string& s) {
    out += '"';
    for (unsigned char c : s) {
      switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
          if (c < 0x20 || c == 0x7f) { char b[8]; std::snprintf(b, sizeof b, "\\u%04x", c); out += b; }
          else if (c == '<') out += "\\u003c";   // never let data close a <script>
          else out += static_cast<char>(c);
      }
    }
    out += '"';
  }
};

}  // namespace ts
