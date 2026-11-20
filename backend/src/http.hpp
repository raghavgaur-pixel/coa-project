// Tiny, defensive HTTP/1.1 server primitives (POSIX sockets, no dependencies).
//
// Deliberately limited: GET/POST only, parameters only in the query string,
// small fixed size limits, one request per connection (Connection: close),
// except for Server-Sent-Event streams which the caller keeps open.
#pragma once

#include <map>
#include <optional>
#include <string>

namespace ts::http {

constexpr size_t MAX_HEAD = 8 * 1024;     // request line + headers
constexpr size_t MAX_TARGET = 2048;       // URL length
constexpr size_t MAX_BODY = 1024;         // bodies are read and discarded
constexpr int MAX_HEADERS = 64;
constexpr int MAX_PARAMS = 32;

struct Request {
  std::string method, path, rawTarget;
  std::map<std::string, std::string> query;     // percent-decoded
  std::map<std::string, std::string> headers;   // keys lower-cased
  std::string header(const std::string& k) const { auto it = headers.find(k); return it == headers.end() ? "" : it->second; }
  std::optional<std::string> param(const std::string& k) const { auto it = query.find(k); if (it == query.end()) return std::nullopt; return it->second; }
};

// Pure parser (no I/O) so it can be fuzzed. Returns 0 on success, else an HTTP status.
int parseRequestHead(const std::string& head, Request& out);
bool percentDecode(const std::string& in, std::string& out);

// Socket helpers
int listenTcp(const std::string& host, int port, std::string& err, int* errnoOut = nullptr);
void setTimeouts(int fd, int recvSec, int sendSec);
// Reads head (and discards a small body). Returns 0 on success, else an HTTP status (or -1 = drop silently).
int readRequest(int fd, Request& out);
bool sendAll(int fd, const std::string& data);

std::string statusText(int code);
std::string securityHeaders();
std::string response(int code, const std::string& contentType, const std::string& body, const std::string& extraHeaders = "");

}  // namespace ts::http
