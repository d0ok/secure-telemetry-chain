# Secure Telemetry Chain with Anomaly Detection

[![tests](https://github.com/d0ok/secure-telemetry-chain/actions/workflows/tests.yml/badge.svg)](https://github.com/d0ok/secure-telemetry-chain/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.11-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A simulated telemetry transmission chain that guarantees **message integrity** and **detects communication anomalies**. Frames follow a simplified CCSDS / AX.25-style layout and are authenticated with **HMAC-SHA256**. A seeded channel simulator injects losses, duplications, replays, alterations, reordering and link outages, and an automated **pytest campaign** measures the detection rate and the false-positive rate.

> **Educational prototype.** It does not claim to reproduce a certified space-security system. See [Limitations](#limitations).

## Highlights

- Authenticated frames: header and payload covered by a 128-bit truncated HMAC-SHA256 tag, compared in constant time.
- Three-stage receiver: **structure and authenticity, then freshness, then sliding-window sequence tracking**, with eight explicit verdicts.
- Link-outage watchdog that only trusts *accepted* frames, so replays and forged frames cannot mask an outage.
- Reproducible experiments: virtual time, seeded randomness and **ground-truth labels** on every frame.
- 66 automated tests, including an acceptance campaign (9 scenarios × 20 seeds × 2,000 frames) and three parameter sweeps.
- Python standard library for all cryptography (`hmac`, `hashlib`); no external runtime dependency.

## Architecture

```mermaid
flowchart LR
    S["Sender<br/>sender.py"] -->|"frame + HMAC"| C["Simulated channel<br/>channel.py"]
    C -->|"delivered frames"| R["Receiver<br/>receiver.py"]
    R --> L["LinkMonitor<br/>link.py"]
    R -->|"verdicts"| M["Metrics<br/>metrics.py"]
    C -.->|"ground-truth labels"| M
    F["frame.py<br/>format + HMAC"] -.- S
    F -.- R
```

| Module | Role |
|---|---|
| `src/frame.py` | Frame layout, `build()` / `parse()`, truncated HMAC-SHA256 |
| `src/sender.py` | Sequence counter and timestamp, builds authenticated frames |
| `src/receiver.py` | Verification pipeline and per-frame verdict |
| `src/channel.py` | Seeded fault injector with ground-truth labels |
| `src/link.py` | Link-outage watchdog (`LinkMonitor`) |
| `src/simulation.py` | Virtual-time glue: sender, channel, receiver and monitor |
| `src/metrics.py` | Detection rate, false-positive rate, loss accounting, outage latency |
| `src/campaign.py` | Scenarios × seeds and parameter sweeps, CSV / JSON / PNG output |
| `run_campaign.py` | Runs the full campaign and writes `results/` |
| `run_demo.py` | Live UDP-socket demo on localhost |

## Frame format

All integers are big-endian. A frame is 15 header bytes, a payload of up to 1024 bytes and a 16-byte tag.

| Field | Size | Purpose |
|---|---|---|
| Sync marker | 2 B | `0xEB90`, marks the start of a frame |
| Version | 1 B | Format version (currently 1) |
| APID | 2 B | Application / source identifier; sequence state is kept per APID |
| Sequence counter | 4 B | Increments by one per frame |
| Timestamp | 4 B | Sender time in whole seconds, used for the freshness check |
| Length | 2 B | Payload length |
| Payload | 0–1024 B | Telemetry data |
| HMAC tag | 16 B | HMAC-SHA256 over header and payload, truncated to 128 bits |

The tag covers every header and payload byte, so changing the sequence counter, timestamp or length invalidates the frame. HMAC provides **integrity and authenticity, not confidentiality**: payloads are not encrypted.

## Receiver pipeline

```mermaid
flowchart LR
    A["Frame received"] --> B{"1. Structure<br/>and HMAC"}
    B -->|fail| X1["bad_structure<br/>bad_tag"]
    B -->|ok| C{"2. Freshness<br/>max_skew"}
    C -->|fail| X2["stale"]
    C -->|ok| D{"3. Sequence<br/>window"}
    D -->|"already seen / too old"| X3["duplicate<br/>replay"]
    D -->|new| OK["ok<br/>ok_gap<br/>ok_late"]
```

| Verdict | Accepted | Meaning |
|---|---|---|
| `ok` | yes | Next expected frame |
| `ok_gap` | yes | Valid frame; frames were lost before it (count reported) |
| `ok_late` | yes | Valid frame that arrived out of order inside the window (reordering, not an attack) |
| `duplicate` | no | Sequence number already seen inside the window |
| `replay` | no | Older than the window |
| `stale` | no | Timestamp too far from the receiver clock (default 30 s) |
| `bad_tag` | no | HMAC verification failed |
| `bad_structure` | no | Wrong length, sync marker or version |

Authentication comes first, so an attacker who cannot produce a valid tag can neither move the sequence window nor refresh the link watchdog. With the default parameters, old replays are rejected as `stale` before the sequence window is consulted.

The `LinkMonitor` declares the link **DOWN** after 5 expected periods without an accepted frame (configurable) and **UP** again on the next accepted frame.

## Fault model

| Fault | Simulation | Expected detection |
|---|---|---|
| Loss | Frame dropped with probability `p_loss` | Sequence gap (`ok_gap`, missing count) |
| Duplication | Second copy delivered after the original | `duplicate` |
| Replay | Old, already delivered frame re-injected | `stale` or `duplicate` |
| Alteration | 1–3 random bit flips anywhere in the frame | `bad_tag` or `bad_structure` |
| Reordering | Genuine frame delayed | Accepted as `ok_late` (must not be flagged) |
| Link outage | All frames dropped during a time window | Watchdog DOWN / UP events |

## Quick start

```bash
git clone https://github.com/d0ok/secure-telemetry-chain.git
cd secure-telemetry-chain

python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python -m pytest -q                # 66 tests: unit tests + acceptance campaign
python run_campaign.py             # full campaign (20 seeds x 2,000 frames) -> results/
python run_demo.py                 # live UDP demo on localhost
```

`matplotlib` is only needed for the charts written by `run_campaign.py`.

### Minimal usage

```python
from src.sender import Sender
from src.receiver import Receiver

KEY = b"k" * 32
tx = Sender(KEY, 0x12)             # key, APID
rx = Receiver(KEY)

frame = tx.next(b"batt=7.40V")
print(rx.process(frame).verdict.value)   # ok
print(rx.process(frame).verdict.value)   # duplicate
```

Output of `run_demo.py` (frames 0 to 5 accepted, then frame 5 sent a second time):

```
ok 0
ok 1
ok 2
ok 3
ok 4
ok 5
duplicate 5
```

## Test methodology

- **Virtual time**: sender, channel, receiver and watchdog share a simulated clock; nothing sleeps.
- **Seeded randomness**: seeds 0 to 19, so every number below is exactly reproducible.
- **Ground truth**: the channel labels each delivered frame as genuine, duplicate, replay or tampered, and records every dropped frame with its reason. Duplicates and replays are generated so that the genuine original always arrives first.
- **Metrics**: detection rate per attack type (attacks rejected ÷ attacks injected), false-positive rate (genuine frames rejected ÷ genuine frames delivered), exactness of loss accounting, and outage detection latency and false alarms.

| Test file | Tests | Covers |
|---|---|---|
| `tests/test_frame.py` | 4 | Build/parse, tag verification, every single-bit flip rejected |
| `tests/test_receiver.py` | 8 | Each verdict, window behaviour, forged frames do not move the window |
| `tests/test_channel.py` | 9 | Determinism, accounting, loss rate, outages, duplicate and replay ordering |
| `tests/test_link.py` | 5 | Outage detected and restored, replays and forgeries cannot mask an outage |
| `tests/test_metrics.py` | 6 | Metric correctness, loss-counter consistency, false positives exposed |
| `tests/test_campaign.py` | 34 | Acceptance campaign, sweeps, output files |

## Results

Nine scenarios, 20 seeds each, 2,000 frames per run (full data in [`results/`](results/)).

| Scenario | Attacks injected | Detected | Detection rate | False positives | Outages detected |
|---|---:|---:|---:|---:|---:|
| duplication | 3,987 | 3,987 | 100% | 0 | – |
| replay | 3,953 | 3,953 | 100% | 0 | – |
| tampering | 4,034 | 4,034 | 100% | 0 | – |
| combined (5% of each fault + outages) | 5,220 | 5,220 | 100% | 0 | 40/40 |
| harsh (20% of each fault + outages) | 16,700 | 16,700 | 100% | 0 | 40/40 |

- **33,894 injected attacks, all detected**, with **0 genuine frames rejected** under nominal delay conditions.
- **120/120 simulated link outages detected.**
- The receiver's missing-frame count matched the true count in every run.
- In the combined scenario, replays were rejected as `stale` (91.4%) or `duplicate` (8.6%); altered frames as `bad_tag` (72.1%) or `bad_structure` (27.9%).

These results hold **within the simulated model**: the attacker flips random bits and replays observed frames. They are not a measure of resistance to a deliberate forger.

### Parameter sweeps

| Freshness limit (`max_skew`) | Replay window | Outage threshold |
|---|---|---|
| ![freshness](results/sweep_freshness.png) | ![window](results/sweep_window.png) | ![outage](results/sweep_outage_threshold.png) |

| Sweep | Finding |
|---|---|
| Freshness limit | False positives fall from 8.87% (5 s) to 0% (60 s); detection stays at 100% |
| Replay window | False positives fall from 8.00% (8 frames) to 0% (64 frames and above); detection stays at 100% |
| Outage threshold (30% loss) | Threshold 2: 2,433 false alarms, 1.1 s mean latency. Threshold 5: 58, 3.9 s. Threshold 12: 0, 10.9 s |

The false-positive rate is not absolute: it depends on how much genuine traffic is delayed relative to the freshness limit and the window.

## Limitations

- **Simulated attacker**: random bit flips and replay only. Targeted forgery, key compromise and adaptive attackers are not modelled. The real security margin is the 128-bit tag.
- **Frame delay attack**: a frame withheld and released inside the freshness window, never seen by the receiver, is accepted as a late frame.
- **Receiver restart**: sequence state is in memory; after a restart an old frame still inside the freshness window would be accepted once.
- **Sequence wraparound**: the 32-bit counter wraps, but the receiver does not handle the wrap.
- **Clock assumption**: sender and receiver clocks must agree within the skew limit; timestamps have one-second resolution.
- **Single shared key, no confidentiality**: no key distribution or rotation, and payloads are not encrypted.
- **Transport**: the campaign runs in-process; the UDP demo exercises the same sender and receiver code on localhost. MQTT is not implemented.

## Possible extensions

Persist receiver state and handle sequence wraparound; model adaptive attackers (selective delay, forgery attempts); add key rotation with a key identifier; add an MQTT transport with `paho-mqtt`; extend the experimental scenarios.

## Documentation

- [`docs/Secure_Telemetry_Report.docx`](docs/Secure_Telemetry_Report.docx): full results report (English)
- [`docs/Presentation_Telemetrie_Securisee.pptx`](docs/Presentation_Telemetrie_Securisee.pptx): oral presentation (French)

## License

Released under the [MIT License](LICENSE).
