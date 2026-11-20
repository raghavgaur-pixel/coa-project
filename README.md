# Trojan Sentinel: hardware-trojan detection simulator

Open `index.html` in a browser. It has no dependencies and needs no build step.

For real-time operation on a device, run the C++ backend:

```sh
cd backend && make && make run    # then open http://127.0.0.1:8080
```

The same UI then streams from a native engine with real-time scheduling and hardening. See [backend/README.md](backend/README.md).

## What it simulates

| Layer | Model |
|---|---|
| **Die** | 32×32 tiles split into 8 blocks (2 ALUs, CTRL, register file, L2, AES, I/O, memory controller). Each tile has fixed process variation. |
| **Workload** | 4 phases (IDLE / COMPUTE / MEMORY / CRYPTO). Each block has a different activity level per phase, plus slow modulation, per-cell noise and supply noise. |
| **Side channels** | Power (switching activity), EM (cycle-to-cycle activity change), temperature (2-D heat diffusion with Joule heating and cooling). |
| **Sensors** | N sensors at random positions (uniform, or "spread" best-candidate). Each reads its neighbourhood through a Gaussian kernel of width σ, with measurement noise. |
| **Trojans** | Time-bomb, rare-event/cheat-code, covert-channel key leaker, power virus/thermal DoS, always-on parametric. Each has a small always-on trigger-logic footprint and a payload that turns on when triggered. |

## Detection pipeline (`engine.js`)

1. **Learn normal (60% of calibration).** A trusted "golden test program" runs every workload phase. For each sensor and each channel, a ridge regression learns the expected reading from the workload's per-block activity counters. Power uses current activity. EM uses activity plus its change. Thermal uses activity plus thermal lag terms. The residual σ is learned too.
2. **Set thresholds (remaining 40%).** The detector runs on more clean data. Each sensor's threshold is `max(0.5, worst score × margin, mean + 6σ)`.
3. **Monitor.** Every cycle the steps are: residual z-scores → weighted sum (power 0.5, EM 0.35, thermal 0.15) → subtract the median across all sensors (rejects chip-wide effects) → EWMA (λ = 0.06). An alarm latches once the score stays above threshold for 3 consecutive cycles.
4. **Localize.** A matched filter over every tile finds the location whose sensor-sensitivity pattern best explains the anomaly scores.

## Things to try

- Plant a **parametric** trojan far from every sensor. It goes undetected, which is the coverage problem. Switch the overlay to *Sensor coverage* to see the blind spots.
- Insert a trojan **before calibration ends**. Its always-on footprint gets learned as "normal" (golden-model contamination).
- Run the **Monte-Carlo sweep** to plot detection rate, latency, localization error and false-alarm rate against sensor count.
- Raise or lower the **threshold margin** to trade false alarms against sensitivity.

## Files

- `engine.js`: simulation and detection engine. Works in the browser or in Node (`require('./engine.js')`).
- `app.js`: rendering and UI.
- `index.html`: layout and styles.
- `backend/`: the C++ real-time backend (server, engine port, tests, Docker and systemd sandboxing).
