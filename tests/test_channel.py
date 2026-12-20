from src.sender import Sender
from src.channel import Channel, ChannelConfig, Kind, LossReason

KEY = b"k" * 32


def frames(n=500):
    s = Sender(KEY, 0x12, lambda: 0.0)
    return [s.next(b"x") for _ in range(n)]


def run(**kw):
    return Channel(ChannelConfig(**kw)).transmit(frames(), period=1.0)


def test_perfect_channel_is_identity():
    fr = frames()
    res = Channel(ChannelConfig()).transmit(fr)
    assert [d.raw for d in res.deliveries] == fr
    assert all(d.kind == Kind.GENUINE for d in res.deliveries)
    assert res.lost == []


def test_same_seed_same_result():
    a = run(p_loss=.1, p_dup=.1, p_replay=.1, p_tamper=.1, p_reorder=.1, seed=7)
    b = run(p_loss=.1, p_dup=.1, p_replay=.1, p_tamper=.1, p_reorder=.1, seed=7)
    assert [(d.raw, d.t, d.kind) for d in a.deliveries] == \
           [(d.raw, d.t, d.kind) for d in b.deliveries]


def test_different_seed_differs():
    a = run(p_loss=.2, seed=1)
    b = run(p_loss=.2, seed=2)
    assert [l.seq for l in a.lost] != [l.seq for l in b.lost]


def test_every_sent_frame_is_accounted_for():
    n = 500
    res = run(p_loss=.1, p_tamper=.1, seed=3)
    genuine_or_tampered = [d for d in res.deliveries
                           if d.kind in (Kind.GENUINE, Kind.TAMPERED)]
    assert len(genuine_or_tampered) + len(res.lost) == n


def test_loss_rate_roughly_matches_config():
    res = run(p_loss=.2, seed=5)
    assert 0.14 < len(res.lost) / 500 < 0.26


def test_outage_drops_everything_inside_window():
    res = run(outages=[(100, 200)])
    assert len(res.lost) == 100
    assert all(l.reason == LossReason.OUTAGE and 100 <= l.seq < 200 for l in res.lost)


def test_tampered_frames_really_differ_from_original():
    fr = frames()
    res = Channel(ChannelConfig(p_tamper=1.0, seed=1)).transmit(fr)
    assert all(d.raw != fr[d.seq] for d in res.deliveries)


def test_duplicate_arrives_after_its_original():
    res = run(p_dup=.5, seed=9)
    first = {}
    for d in res.deliveries:
        if d.kind == Kind.GENUINE:
            first[d.seq] = d.t
        elif d.kind == Kind.DUPLICATE:
            assert d.t > first[d.seq]


def test_replays_are_old_frames_arriving_after_original():
    res = run(p_replay=.3, seed=11)
    orig = {d.seq: d for d in res.deliveries if d.kind == Kind.GENUINE}
    reps = [d for d in res.deliveries if d.kind == Kind.REPLAY]
    assert reps
    assert all(d.t > orig[d.seq].t and d.raw == orig[d.seq].raw for d in reps)
