# Secure telemetry chain with anomaly detection

Simulated telemetry link: simplified CCSDS/AX.25-style frames, HMAC-SHA256
integrity, replay/duplicate/loss/tamper detection, link-outage watchdog and an
automated test campaign. **Educational prototype - not a certified space-security system.**

## Layout
| Path | Role |
|---|---|
| `src/frame.py` | Frame format, build / parse, HMAC (truncated to 16 bytes) |
| `src/sender.py` | Sequence counter + timestamp, builds authenticated frames |
| `src/receiver.py` | Verification pipeline: HMAC -> freshness -> sliding-window sequence check |
| `src/channel.py` | Fault injector: loss, duplication, replay, tampering, reordering, outages (seeded, ground-truth labels) |
| `src/link.py` | Link-outage watchdog (only accepted frames count as "alive") |
| `src/simulation.py` | Virtual-time glue (sender -> channel -> receiver + monitor) |
| `src/metrics.py` | Detection rate, false-positive rate, loss accounting, outage latency |
| `src/campaign.py`, `run_campaign.py` | Scenarios x seeds and parameter sweeps -> `results/` |
| `run_demo.py` | Live UDP-socket demo on localhost |
| `tests/` | 66 pytest tests |

## Run
```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m pytest -q          # unit tests + acceptance campaign
python run_campaign.py       # full campaign (20 seeds x 2000 frames) -> results/
python run_demo.py           # UDP demo
```
