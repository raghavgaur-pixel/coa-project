# Trojan Sentinel: C++ real-time backend

This is a native C++17 backend that has no dependencies. It runs the trojan-detection simulation in a fixed-rate real-time loop and streams live state to the browser UI.

```
 browser (index.html + app.js)            C++ backend (this folder)
 ┌──────────────────────────┐   SSE   ┌────────────────────────────────────┐
 │ renders die, sensors,    │◀────────│ stream thread(s): 20 fps snapshots │
 │ charts, log              │         │                                    │
 │                          │  POST   │ control API (validated, limited)   │
 │ buttons / sliders        │────────▶│                                    │
 └──────────────────────────┘         │ real-time sim thread  ── mutex ──  │
                                      │   fixed rate 1–20 000 cycles/s     │
                                      │   watchdog, jitter/overrun stats   │
                                      │ Monte-Carlo worker pool (≤4 thr.)  │
                                      └────────────────────────────────────┘
```

## Run from VS Code

Open the `COA` folder in VS Code, then press **Cmd+Shift+B**, or use **Terminal ▸ Run Task… ▸ Trojan Sentinel: run (choose port)**.

1. Type a port, or press Enter for 8080.
2. VS Code builds the backend and starts it in its own terminal panel.
3. Your browser opens on the UI.

To stop it, click the trash icon on that terminal panel, or use **Terminal ▸ Terminate Task**.

- **Busy port:** if the port is already in use, the backend moves to the next free one (up to +20) and prints which one it chose. Pass `--strict-port` to fail instead.
- **Editing the UI:** when you edit `index.html`, `app.js` or `engine.js`, just refresh the browser. The backend re-reads those three files when they change.
- **Other devices:** the task **Trojan Sentinel: run on my network** makes the UI reachable from your phone with a token.
- **Without the backend:** if you open the page some other way (for example Live Server on port 5500), it runs the in-browser JS engine. The **Engine** pill and the event log tell you so.

## Build and run from a terminal

```sh
cd backend
make            # hardened release build -> build/trojan-sentinel
make test       # 41 self-tests: parity with the JS engine, determinism, clamping, HTTP fuzzing
make run        # serves the UI and opens it in your browser (make run PORT=9000 for another port)
```

Open the URL it prints. The header pill **Engine** reads `C++ · <rate> cyc/s · <µs>/step`, and hovering over it shows jitter, deadline overruns, watchdog throttles and CPU. Opening `index.html` directly as a file still works: it uses the in-browser JS engine instead.

### Show it on another device (phone, projector, second laptop)

```sh
./build/trojan-sentinel --www .. --host 0.0.0.0
#   open:    http://<this-device-ip>:8080/?token=3f9c…   <- use this URL on the other device
```

Binding to the network always requires an access token. One is generated if you don't pass `--token`.

### Terminal-only demo (no browser)

```sh
./build/trojan-sentinel --headless 3000 --hz 1500 --trojan heater
```

### Useful options

| Option | Meaning |
|---|---|
| `--hz N` | simulation cycles per second (1–20000, default 240) |
| `--fps N` | frames per second streamed to each viewer (1–30) |
| `--sensors N --seed N --sigma S --calib N --margin M --spread` | initial simulation settings |
| `--quiet` | print only detections, false alarms and warnings |
| `--open` | open the UI in your default browser once the server is up |
| `--strict-port` | fail instead of moving to the next free port |

## Real-time behaviour

- The sim thread wakes on an absolute schedule (`sleep_until`). It batches steps above 1 kHz so it never wakes more than 1000 times per second.
- Every second it records the actual rate, the average and maximum step time, wake-up jitter, CPU use and deadline overruns.
- **Watchdog:** if more than 20% of ticks in a second miss their deadline, the cycle rate is halved and a warning is logged. The device degrades gracefully instead of falling further and further behind.
- After a late tick the schedule re-anchors instead of bursting to catch up.
- The stream threads copy a snapshot under the mutex (about 10 µs) and serialize it outside the lock, so viewers don't stall the simulation.
- Monte-Carlo sweeps run on separate `Sim` instances in a worker pool of `cores − 1` threads, at most 4. One core is left free for the real-time loop.

Measured on this Mac: 2000 cycles/s at about 24% CPU with 0 overruns. A 28-trial sweep took 0.22 s on 4 threads, against about 5 s in the browser.

## Safety measures

| Risk | Mitigation |
|---|---|
| Other machines driving the sim | Binds to `127.0.0.1` by default. Any other bind needs a 16–128-character token, compared in constant time. |
| Malicious websites calling `localhost` | Control calls must be `POST` and carry `X-TS-Client: 1` (CSRF). The `Host` header must match (DNS rebinding). No CORS headers are sent. |
| Path traversal or file leaks | Only `index.html`, `app.js` and `engine.js` are served. Request paths are looked up in a fixed three-entry table and are never turned into file paths. The files are re-read only when they change on disk. |
| Malformed or hostile input | Strict parser: GET/POST only, printable-ASCII URLs, strict `%XX` decoding, no NULs, limits on head (8 KB), URL (2 KB), headers (64), params (32) and body (1 KB, discarded). Fuzzed with 200k random inputs in `make test`. |
| Bad parameter values | Every number is parsed with `strtod` and checked for full consumption and finiteness, range-checked, then clamped again by `Options::clamp()`. |
| Resource exhaustion | At most 32 connections and 8 live viewers. 5 s socket timeouts drop slow clients. 60 control calls/s. Bounded step/skip/sweep sizes. Every buffer is fixed-size or capped (ring buffers, 300-entry log). |
| XSS through data | Strict Content-Security-Policy (`script-src 'self'`), `nosniff`, `X-Frame-Options: DENY`. The JSON writer escapes `<`, and the UI escapes log text. |
| Memory or thread bugs | `make asan` (Address + UB sanitizers) and `make tsan` (ThreadSanitizer). Both are clean. Built with `-Wall -Wextra -Wpedantic -Wshadow`, stack protector, `_FORTIFY_SOURCE`, PIE, and RELRO/now on Linux. |
| Privilege | Refuses to run as root. Core dumps disabled. Exits cleanly on SIGINT/SIGTERM. Ignores SIGPIPE. Never starts shell commands. With `--open` it launches your default browser with its own local URL: a fixed program (`open` / `xdg-open`) and no shell. It simulates hardware only, so there is no real hardware access. |

For OS-level sandboxing on a device:

- **Docker:** see [Dockerfile](Dockerfile). It uses a read-only filesystem, a non-root user, `--cap-drop ALL`, `no-new-privileges`, and memory, CPU and pid limits.
- **systemd (Linux / Raspberry Pi):** see [deploy/trojan-sentinel.service](deploy/trojan-sentinel.service). It uses `DynamicUser`, `ProtectSystem=strict`, a syscall filter, `MemoryDenyWriteExecute`, resource caps, and a token loaded as a systemd credential.

## HTTP API

Read endpoints are `GET`. Control endpoints are `POST` with header `X-TS-Client: 1`, plus `X-TS-Token` (or `?token=`) when a token is set.

| Endpoint | Purpose |
|---|---|
| `GET /api/health` | engine and version (no auth) |
| `GET /api/stream?sel=N` | Server-Sent Events: `hello`, `config`, `frame` |
| `GET /api/config` · `GET /api/sweep` | current config · sweep progress and results |
| `POST /api/run?on=0\|1` · `/api/rate?hz=N` · `/api/step?n=N` · `/api/skip` | run control |
| `POST /api/reset?seed=&n=&placement=uniform\|spread&sigma=&calib=&margin=` | new die and new sensor placement |
| `POST /api/trojan/insert?type=timebomb\|rare\|covert\|heater\|parametric[&x=&y=]` · `/api/trojan/remove` | trojans |
| `POST /api/alarms/clear` · `/api/select?client=&id=` | re-arm alarms · choose the sensor to stream history for |
| `POST /api/sweep/start?trials=1..50&type=` · `/api/sweep/cancel` | Monte-Carlo experiment |

## Files

- `src/engine.hpp/.cpp`: the simulation, a faithful port of `../engine.js`. It matches the JS output exactly for the same seed, which `make test` checks.
- `src/main.cpp`: real-time loop, HTTP routing, streaming, sweep pool, CLI.
- `src/http.hpp/.cpp`: the defensive HTTP/1.1 primitives.
- `src/json.hpp`: the escaping JSON writer.
- `tests/selftest.cpp`: the test suite.
