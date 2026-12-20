"""Detection / false-positive metrics from ground truth vs receiver verdicts."""
from collections import Counter
from typing import Dict, Sequence, Tuple

from .channel import ChannelResult, Kind
from .link import LinkState
from .receiver import ACCEPTED
from .simulation import RunOutput

ATTACKS = (Kind.DUPLICATE, Kind.REPLAY, Kind.TAMPERED)


def _rate(num: int, den: int):
    return num / den if den else None


def compute(out: RunOutput, chan: ChannelResult,
            outages: Sequence[Tuple[float, float]] = ()) -> Dict:
    m: Dict = {}

    # --- per attack type: detection rate + which check caught it -------------
    for kind in ATTACKS:
        rows = [(d, r) for d, r in out.outcomes if d.kind is kind]
        detected = [r for _, r in rows if r.verdict not in ACCEPTED]
        m[kind.value] = {
            "n": len(rows),
            "detected": len(detected),
            "missed": len(rows) - len(detected),
            "detection_rate": _rate(len(detected), len(rows)),
            "by_verdict": dict(Counter(r.verdict.value for r in detected)),
        }

    # --- false positives: genuine frames that were rejected ------------------
    gen = [(d, r) for d, r in out.outcomes if d.kind is Kind.GENUINE]
    fps = [r for _, r in gen if r.verdict not in ACCEPTED]
    m["genuine"] = {
        "n": len(gen),
        "false_positives": len(fps),
        "fp_rate": _rate(len(fps), len(gen)),
        "by_verdict": dict(Counter(r.verdict.value for r in fps)),
    }

    # --- overall attack detection ---------------------------------------------
    n_att = sum(m[k.value]["n"] for k in ATTACKS)
    n_det = sum(m[k.value]["detected"] for k in ATTACKS)
    m["overall"] = {"attacks": n_att, "detected": n_det,
                    "detection_rate": _rate(n_det, n_att)}

    # --- loss accounting: do the receiver's gap counters match reality? ------
    acc = [(d, r) for d, r in out.outcomes if r.verdict in ACCEPTED]
    if acc:
        base = acc[0][0].seq
        seqs = {d.seq for d, _ in acc if d.seq >= base}
        truth = (max(seqs) - base + 1) - len(seqs)
        reported = sum(r.missing for _, r in acc) - sum(
            1 for d, r in acc if r.verdict.value == "ok_late" and d.seq > base)
    else:
        truth = reported = 0
    m["loss"] = {"injected": len(chan.lost), "truly_missing_in_stream": truth,
                 "reported_by_receiver": reported}

    # --- link outages ---------------------------------------------------------
    downs = [e for e in out.link_events if e.state is LinkState.DOWN]
    ups = [e for e in out.link_events if e.state is LinkState.UP]
    # DOWN intervals: an outage counts as detected if the monitor is DOWN at any
    # moment during it (it may already be DOWN from an earlier loss burst).
    intervals, cur = [], None
    for e in out.link_events:
        if e.state is LinkState.DOWN:
            cur = e.t
        elif cur is not None:
            intervals.append((cur, e.t))
            cur = None
    if cur is not None:
        intervals.append((cur, float("inf")))
    detected_lat, restored_lat, missed = [], [], 0
    matched_downs = set()
    for a, b in outages:
        cover = [iv for iv in intervals if iv[0] <= b and iv[1] > a]
        if not cover:
            missed += 1
            continue
        detected_lat.append(max(0.0, min(iv[0] for iv in cover) - a))
        for e in downs:                       # DOWN events raised during the outage
            if a <= e.t <= b:
                matched_downs.add(id(e))
        up = next((e for e in ups if e.t >= b), None)
        if up:
            restored_lat.append(up.t - b)
    m["link"] = {
        "outages": len(outages),
        "detected": len(outages) - missed,
        "missed": missed,
        "false_alarms": sum(1 for e in downs if id(e) not in matched_downs),
        "detect_latency_mean": (sum(detected_lat) / len(detected_lat)) if detected_lat else None,
        "detect_latency_max": max(detected_lat) if detected_lat else None,
        "restore_latency_mean": (sum(restored_lat) / len(restored_lat)) if restored_lat else None,
    }
    return m


def format_summary(m: Dict) -> str:
    def pct(x):
        return "n/a" if x is None else f"{100 * x:.2f}%"
    lines = []
    for k in ATTACKS:
        v = m[k.value]
        lines.append(f"{k.value:<10} n={v['n']:<5} detected={pct(v['detection_rate']):>8}  {v['by_verdict']}")
    g = m["genuine"]
    lines.append(f"{'genuine':<10} n={g['n']:<5} false-pos={pct(g['fp_rate']):>8}  {g['by_verdict']}")
    lines.append(f"overall attack detection: {pct(m['overall']['detection_rate'])}")
    l = m["loss"]
    lines.append(f"loss: injected={l['injected']} in-stream={l['truly_missing_in_stream']} reported={l['reported_by_receiver']}")
    k = m["link"]
    lines.append(f"link: outages={k['outages']} detected={k['detected']} false-alarms={k['false_alarms']} "
                 f"latency(mean/max)={k['detect_latency_mean']}/{k['detect_latency_max']}")
    return "\n".join(lines)
