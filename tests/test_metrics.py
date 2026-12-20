import pytest
from src.channel import Channel, ChannelConfig
from src.metrics import compute
from src.simulation import make_frames, run_link

KEY = b"k" * 32
N = 2000


def campaign(**kw):
    cfg = ChannelConfig(**kw)
    chan = Channel(cfg).transmit(make_frames(N, KEY))
    out = run_link(KEY, chan, t_end=N)
    return compute(out, chan, cfg.outages)


def test_clean_channel_is_perfect():
    m = campaign()
    assert m["genuine"]["fp_rate"] == 0
    assert m["overall"]["attacks"] == 0
    assert m["link"]["false_alarms"] == 0


def test_all_attack_types_fully_detected_without_false_positives():
    m = campaign(p_loss=.05, p_dup=.05, p_replay=.05, p_tamper=.05,
                 p_reorder=.05, reorder_max_delay=5, seed=21)
    for k in ("duplicate", "replay", "tampered"):
        assert m[k]["n"] > 0
        assert m[k]["detection_rate"] == 1.0, k
    assert m["genuine"]["fp_rate"] == 0


def test_tamper_split_between_bad_tag_and_bad_structure():
    m = campaign(p_tamper=.2, seed=2)
    assert set(m["tampered"]["by_verdict"]) <= {"bad_tag", "bad_structure"}
    assert m["tampered"]["by_verdict"].get("bad_tag", 0) > 0


def test_loss_counters_match_reality():
    m = campaign(p_loss=.1, p_tamper=.05, p_reorder=.1, reorder_max_delay=5, seed=8)
    assert m["loss"]["reported_by_receiver"] == m["loss"]["truly_missing_in_stream"]


def test_outage_metrics():
    m = campaign(outages=[(300, 400), (900, 950)], seed=1)
    assert m["link"]["detected"] == 2 and m["link"]["false_alarms"] == 0
    assert m["link"]["detect_latency_max"] <= 5.5


def test_false_positives_are_measured_when_delay_exceeds_freshness():
    # genuine frames delayed >30 s are (correctly by design) rejected as stale:
    # the metric must expose that as a false positive, not hide it.
    m = campaign(p_reorder=.2, reorder_max_delay=100, seed=5)
    assert m["genuine"]["false_positives"] > 0
    assert set(m["genuine"]["by_verdict"]) <= {"stale", "replay", "duplicate"}
