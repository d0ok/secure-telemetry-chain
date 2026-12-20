"""Automated test campaign: scenarios x seeds, plus parameter sweeps."""
import csv
import json
import os
from functools import lru_cache
from typing import Dict, List, Sequence

from .channel import Channel, ChannelConfig
from .metrics import compute
from .simulation import make_frames, run_link

KEY = b"campaign-key-0123456789abcdef!!!"[:32]
ATK = ("duplicate", "replay", "tampered")

OUTAGES = ((500.0, 600.0), (1200.0, 1250.0))

SCENARIOS: Dict[str, dict] = {
    "clean":        {},
    "loss":         dict(p_loss=.10),
    "duplication":  dict(p_dup=.10),
    "replay":       dict(p_replay=.10),
    "tampering":    dict(p_tamper=.10),
    "reordering":   dict(p_reorder=.10, reorder_max_delay=5.0),
    "outages":      dict(outages=OUTAGES),
    "combined":     dict(p_loss=.05, p_dup=.05, p_replay=.05, p_tamper=.05,
                         p_reorder=.05, reorder_max_delay=5.0, outages=OUTAGES),
    "harsh":        dict(p_loss=.20, p_dup=.20, p_replay=.20, p_tamper=.20,
                         p_reorder=.20, reorder_max_delay=5.0, outages=OUTAGES),
}


@lru_cache(maxsize=None)
def _frames(n: int):
    return make_frames(n, KEY)


def run_point(cfg_kwargs: dict, seeds: Sequence[int], n: int = 2000,
              **run_kw) -> dict:
    """Run one configuration over many seeds and aggregate the counts."""
    agg = {"runs": len(seeds), "frames": n,
           "genuine_n": 0, "false_positives": 0,
           "outages": 0, "outages_detected": 0, "link_false_alarms": 0,
           "loss_mismatch_runs": 0}
    for k in ATK:
        agg[f"{k}_n"] = 0
        agg[f"{k}_detected"] = 0
    lat: List[float] = []
    for s in seeds:
        cfg = ChannelConfig(seed=s, **cfg_kwargs)
        chan = Channel(cfg).transmit(_frames(n))
        out = run_link(KEY, chan, t_end=float(n), **run_kw)
        m = compute(out, chan, cfg.outages)
        for k in ATK:
            agg[f"{k}_n"] += m[k]["n"]
            agg[f"{k}_detected"] += m[k]["detected"]
        agg["genuine_n"] += m["genuine"]["n"]
        agg["false_positives"] += m["genuine"]["false_positives"]
        agg["loss_mismatch_runs"] += int(m["loss"]["reported_by_receiver"]
                                         != m["loss"]["truly_missing_in_stream"])
        L = m["link"]
        agg["outages"] += L["outages"]
        agg["outages_detected"] += L["detected"]
        agg["link_false_alarms"] += L["false_alarms"]
        if L["detect_latency_mean"] is not None:
            lat.append(L["detect_latency_mean"])
    n_att = sum(agg[f"{k}_n"] for k in ATK)
    n_det = sum(agg[f"{k}_detected"] for k in ATK)
    for k in ATK:
        agg[f"{k}_rate"] = agg[f"{k}_detected"] / agg[f"{k}_n"] if agg[f"{k}_n"] else None
    agg["attack_detection_rate"] = n_det / n_att if n_att else None
    agg["fp_rate"] = agg["false_positives"] / agg["genuine_n"] if agg["genuine_n"] else None
    agg["detect_latency_mean"] = sum(lat) / len(lat) if lat else None
    return agg


def run_scenarios(seeds, n=2000) -> List[dict]:
    rows = []
    for name, kw in SCENARIOS.items():
        r = run_point(kw, seeds, n)
        r["scenario"] = name
        rows.append(r)
    return rows


# --- sweeps ------------------------------------------------------------------
def sweep_freshness(seeds, n=2000, values=(5, 10, 20, 30, 60)) -> List[dict]:
    """Freshness limit (max_skew) vs false positives when genuine frames are delayed."""
    base = dict(p_reorder=.10, reorder_max_delay=40.0, p_replay=.10)
    rows = []
    for v in values:
        r = run_point(base, seeds, n, max_skew=v, window=128)
        r["param"] = v
        rows.append(r)
    return rows


def sweep_window(seeds, n=2000, values=(8, 16, 32, 64, 128)) -> List[dict]:
    """Anti-replay window size vs false positives (late frames) with generous freshness."""
    base = dict(p_reorder=.10, reorder_max_delay=40.0, p_replay=.10)
    rows = []
    for v in values:
        r = run_point(base, seeds, n, max_skew=120, window=v)
        r["param"] = v
        rows.append(r)
    return rows


def sweep_outage_threshold(seeds, n=2000, values=(2, 3, 5, 8, 12)) -> List[dict]:
    """Missed-periods threshold vs link false alarms and detection latency."""
    base = dict(p_loss=.30, outages=((500.0, 540.0), (1200.0, 1240.0)))
    rows = []
    for v in values:
        r = run_point(base, seeds, n, miss_threshold=v)
        r["param"] = v
        rows.append(r)
    return rows


# --- output ------------------------------------------------------------------
def _write_csv(path, rows, first):
    cols = [first] + [c for c in rows[0] if c != first]
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)


def plots(outdir, fresh, window, thr):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    def line(rows, ykey, xlabel, ylabel, title, fname, scale=100):
        plt.figure(figsize=(5.5, 3.6))
        plt.plot([r["param"] for r in rows], [scale * r[ykey] for r in rows], "o-")
        plt.xlabel(xlabel); plt.ylabel(ylabel); plt.title(title); plt.grid(alpha=.3)
        plt.tight_layout(); plt.savefig(os.path.join(outdir, fname), dpi=140); plt.close()

    line(fresh, "fp_rate", "freshness limit max_skew (s)", "false positives (%)",
         "False positives vs freshness limit", "sweep_freshness.png")
    line(window, "fp_rate", "anti-replay window (frames)", "false positives (%)",
         "False positives vs replay window", "sweep_window.png")

    fig, ax1 = plt.subplots(figsize=(5.8, 3.8))
    xs = [r["param"] for r in thr]
    ax1.plot(xs, [r["link_false_alarms"] for r in thr], "o-", color="tab:red")
    ax1.set_xlabel("missed-period threshold"); ax1.set_ylabel("link false alarms", color="tab:red")
    ax1.set_yscale("symlog")
    ax2 = ax1.twinx()
    ax2.plot(xs, [r["detect_latency_mean"] for r in thr], "s--", color="tab:blue")
    ax2.set_ylabel("outage detection latency (s)", color="tab:blue")
    plt.title("Outage threshold trade-off (30% loss)"); fig.tight_layout()
    plt.savefig(os.path.join(outdir, "sweep_outage_threshold.png"), dpi=140); plt.close()


def main(outdir="results", n_seeds=20, n=2000):
    os.makedirs(outdir, exist_ok=True)
    seeds = list(range(n_seeds))
    scen = run_scenarios(seeds, n)
    fresh = sweep_freshness(seeds, n)
    window = sweep_window(seeds, n)
    thr = sweep_outage_threshold(seeds, n)
    _write_csv(os.path.join(outdir, "scenarios.csv"), scen, "scenario")
    _write_csv(os.path.join(outdir, "sweep_freshness.csv"), fresh, "param")
    _write_csv(os.path.join(outdir, "sweep_window.csv"), window, "param")
    _write_csv(os.path.join(outdir, "sweep_outage_threshold.csv"), thr, "param")
    with open(os.path.join(outdir, "campaign.json"), "w") as f:
        json.dump({"seeds": seeds, "frames_per_run": n, "scenarios": scen,
                   "sweep_freshness": fresh, "sweep_window": window,
                   "sweep_outage_threshold": thr}, f, indent=2)
    plots(outdir, fresh, window, thr)
    return scen, fresh, window, thr
