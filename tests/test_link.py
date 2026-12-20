from src.channel import Channel, ChannelConfig
from src.link import LinkMonitor, LinkState
from src.receiver import Receiver, ACCEPTED
from src.sender import Sender
from src.simulation import VClock, make_frames, run_link

KEY = b"k" * 32


def test_clean_link_never_alarms():
    res = Channel(ChannelConfig()).transmit(make_frames(300, KEY))
    out = run_link(KEY, res, t_end=300)
    assert out.link_events == []


def test_outage_detected_then_restored():
    cfg = ChannelConfig(outages=[(100, 200)])
    res = Channel(cfg).transmit(make_frames(300, KEY))
    out = run_link(KEY, res, t_end=300, miss_threshold=5, tick=0.5)
    down, up = out.link_events
    assert down.state is LinkState.DOWN and up.state is LinkState.UP
    # last frame before the cut arrived at ~99.01 -> alarm within timeout + one tick
    assert 104 < down.t <= 105
    assert 200 <= up.t < 201            # first frame after the outage


def test_random_loss_does_not_trigger_false_alarm():
    res = Channel(ChannelConfig(p_loss=0.1, seed=4)).transmit(make_frames(1000, KEY))
    out = run_link(KEY, res, t_end=1000)
    assert out.link_events == []


def test_replays_cannot_mask_an_outage():
    clk = VClock()
    tx = Sender(KEY, 1, clk)
    rx = Receiver(KEY, clock=clk)
    mon = LinkMonitor(period=1.0, miss_threshold=5)
    frames = []
    for i in range(10):
        clk.t = float(i)
        frames.append(tx.next(b"x"))
        mon.observe(clk.t, rx.process(frames[-1]).verdict in ACCEPTED)
    # real sender goes silent; attacker keeps replaying the last frame
    for t in range(10, 30):
        clk.t = float(t)
        res = rx.process(frames[-1])
        assert res.verdict not in ACCEPTED
        mon.observe(clk.t, res.verdict in ACCEPTED)
        mon.tick(clk.t)
    assert mon.state is LinkState.DOWN


def test_forged_frames_cannot_mask_an_outage():
    clk = VClock()
    rx = Receiver(KEY, clock=clk)
    mon = LinkMonitor(period=1.0, miss_threshold=5)
    for t in range(1, 20):
        clk.t = float(t)
        res = rx.process(b"\x00" * 40)
        mon.observe(clk.t, res.verdict in ACCEPTED)
        mon.tick(clk.t)
    assert mon.state is LinkState.DOWN
