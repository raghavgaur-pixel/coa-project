#include "http.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>

namespace ts::http {

namespace {
int hexVal(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}
std::string lower(std::string s) {
  for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}
std::string trim(const std::string& s) {
  size_t a = 0, b = s.size();
  while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
  while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t')) b--;
  return s.substr(a, b - a);
}
}  // namespace

bool percentDecode(const std::string& in, std::string& out) {
  out.clear();
  for (size_t i = 0; i < in.size(); i++) {
    const char c = in[i];
    if (c == '+') out += ' ';
    else if (c == '%') {
      if (i + 2 >= in.size()) return false;    // need two hex digits after '%'
      const int h = hexVal(in[i + 1]), l = hexVal(in[i + 2]);
      if (h < 0 || l < 0) return false;
      const char v = static_cast<char>(h * 16 + l);
      if (v == '\0') return false;            // no embedded NULs
      out += v;
      i += 2;
    } else out += c;
  }
  return true;
}

int parseRequestHead(const std::string& head, Request& out) {
  out = Request{};
  const size_t eol = head.find("\r\n");
  if (eol == std::string::npos) return 400;
  const std::string line = head.substr(0, eol);

  const size_t sp1 = line.find(' ');
  const size_t sp2 = sp1 == std::string::npos ? std::string::npos : line.find(' ', sp1 + 1);
  if (sp1 == std::string::npos || sp2 == std::string::npos || line.find(' ', sp2 + 1) != std::string::npos) return 400;
  out.method = line.substr(0, sp1);
  out.rawTarget = line.substr(sp1 + 1, sp2 - sp1 - 1);
  const std::string version = line.substr(sp2 + 1);
  if (version != "HTTP/1.1" && version != "HTTP/1.0") return 505;
  if (out.method != "GET" && out.method != "POST") return 405;
  if (out.rawTarget.empty() || out.rawTarget[0] != '/' || out.rawTarget.size() > MAX_TARGET) return out.rawTarget.size() > MAX_TARGET ? 414 : 400;
  for (unsigned char c : out.rawTarget)
    if (c <= 0x20 || c >= 0x7f) return 400;  // printable ASCII only

  const size_t q = out.rawTarget.find('?');
  out.path = out.rawTarget.substr(0, q);
  if (out.path.find("..") != std::string::npos || out.path.find('%') != std::string::npos) return 400;
  if (q != std::string::npos) {
    const std::string qs = out.rawTarget.substr(q + 1);
    size_t pos = 0;
    int n = 0;
    while (pos <= qs.size()) {
      size_t amp = qs.find('&', pos);
      if (amp == std::string::npos) amp = qs.size();
      const std::string part = qs.substr(pos, amp - pos);
      if (!part.empty()) {
        if (++n > MAX_PARAMS) return 400;
        const size_t eq = part.find('=');
        std::string k, v;
        if (!percentDecode(part.substr(0, eq), k)) return 400;
        if (eq != std::string::npos && !percentDecode(part.substr(eq + 1), v)) return 400;
        out.query[k] = v;
      }
      pos = amp + 1;
    }
  }

  size_t pos = eol + 2;
  int nh = 0;
  while (pos < head.size()) {
    const size_t e = head.find("\r\n", pos);
    if (e == std::string::npos || e == pos) break;
    const std::string h = head.substr(pos, e - pos);
    pos = e + 2;
    if (++nh > MAX_HEADERS) return 431;
    const size_t colon = h.find(':');
    if (colon == std::string::npos || colon == 0) return 400;
    for (unsigned char c : h) if (c < 0x20 && c != '\t') return 400;
    out.headers[lower(h.substr(0, colon))] = trim(h.substr(colon + 1));
  }
  return 0;
}

int listenTcp(const std::string& host, int port, std::string& err, int* errnoOut) {
  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) { err = std::strerror(errno); return -1; }
  int one = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(static_cast<uint16_t>(port));
  const std::string h = host == "localhost" ? "127.0.0.1" : host;
  if (::inet_pton(AF_INET, h.c_str(), &addr.sin_addr) != 1) { err = "invalid IPv4 address: " + host; ::close(fd); return -1; }
  if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) < 0) {
    if (errnoOut) *errnoOut = errno;
    err = std::strerror(errno); ::close(fd); return -1;
  }
  if (::listen(fd, 64) < 0) { err = std::strerror(errno); ::close(fd); return -1; }
  return fd;
}

void setTimeouts(int fd, int recvSec, int sendSec) {
  timeval rt{recvSec, 0}, st{sendSec, 0};
  ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rt, sizeof rt);
  ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &st, sizeof st);
#ifdef SO_NOSIGPIPE
  int one = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
}

int readRequest(int fd, Request& out) {
  std::string buf;
  buf.reserve(1024);
  char chunk[1024];
  size_t headEnd = std::string::npos;
  while (headEnd == std::string::npos) {
    const ssize_t n = ::recv(fd, chunk, sizeof chunk, 0);
    if (n <= 0) return -1;                       // closed / timed out
    buf.append(chunk, static_cast<size_t>(n));
    headEnd = buf.find("\r\n\r\n");
    if (headEnd == std::string::npos && buf.size() > MAX_HEAD) return 431;
  }
  if (headEnd + 4 > MAX_HEAD) return 431;
  const int st = parseRequestHead(buf.substr(0, headEnd + 2), out);
  if (st) return st;

  // Bodies are not used by any endpoint; accept a small one and discard it.
  const std::string cl = out.header("content-length");
  if (!out.header("transfer-encoding").empty()) return 411;
  if (!cl.empty()) {
    if (cl.size() > 6 || !std::all_of(cl.begin(), cl.end(), [](char c) { return c >= '0' && c <= '9'; })) return 400;
    const size_t len = std::stoul(cl);
    if (len > MAX_BODY) return 413;
    size_t have = buf.size() - (headEnd + 4);
    while (have < len) {
      const ssize_t n = ::recv(fd, chunk, std::min(sizeof chunk, len - have), 0);
      if (n <= 0) return -1;
      have += static_cast<size_t>(n);
    }
  }
  return 0;
}

bool sendAll(int fd, const std::string& data) {
  size_t off = 0;
  while (off < data.size()) {
#ifdef MSG_NOSIGNAL
    const ssize_t n = ::send(fd, data.data() + off, data.size() - off, MSG_NOSIGNAL);
#else
    const ssize_t n = ::send(fd, data.data() + off, data.size() - off, 0);
#endif
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return false;                    // includes send timeout → drop slow clients
    off += static_cast<size_t>(n);
  }
  return true;
}

std::string statusText(int code) {
  switch (code) {
    case 200: return "OK";
    case 202: return "Accepted";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 409: return "Conflict";
    case 411: return "Length Required";
    case 413: return "Payload Too Large";
    case 414: return "URI Too Long";
    case 421: return "Misdirected Request";
    case 429: return "Too Many Requests";
    case 431: return "Request Header Fields Too Large";
    case 500: return "Internal Server Error";
    case 503: return "Service Unavailable";
    case 505: return "HTTP Version Not Supported";
  }
  return "Error";
}

std::string securityHeaders() {
  return "X-Content-Type-Options: nosniff\r\n"
         "X-Frame-Options: DENY\r\n"
         "Referrer-Policy: no-referrer\r\n"
         "Cross-Origin-Resource-Policy: same-origin\r\n"
         "Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
         "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\n";
}

std::string response(int code, const std::string& contentType, const std::string& body, const std::string& extra) {
  std::string r = "HTTP/1.1 " + std::to_string(code) + " " + statusText(code) + "\r\n";
  r += "Content-Type: " + contentType + "\r\n";
  r += "Content-Length: " + std::to_string(body.size()) + "\r\n";
  r += "Cache-Control: no-store\r\nConnection: close\r\n";
  r += securityHeaders();
  r += extra;
  r += "\r\n";
  r += body;
  return r;
}

}  // namespace ts::http
