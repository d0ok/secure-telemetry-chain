"""Virtual-time glue: build frames, push channel output through receiver + monitor."""
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from .channel import ChannelResult, Delivery
from .link import LinkEvent, LinkMonitor
from .receiver import ACCEPTED, Receiver, Result
from .sender import Sender


class VClock:
    def __init__(self, t: float = 0.0):
        self.t = t

    def __call__(self) -> float:
        return self.t


def make_frames(n: int, key: bytes, apid: int = 0x12, period: float = 1.0,
                payload: bytes = b"x") -> List[bytes]:
    clk = VClock()
    tx = Sender(key, apid, clk)
    frames = []
    for i in range(n):
        clk.t = i * period
        frames.append(tx.next(payload))
    return frames


@dataclass
class RunOutput:
    outcomes: List[Tuple[Delivery, Result]] = field(default_factory=list)
    link_events: List[LinkEvent] = field(default_factory=list)


def run_link(key: bytes, chan: ChannelResult, t_end: float, period: float = 1.0,
             tick: float = 0.5, miss_threshold: int = 5,
             window: int = 64, max_skew: float = 30) -> RunOutput:
    """Feed deliveries to a fresh Receiver + LinkMonitor in time order."""
    clk = VClock()
    rx = Receiver(key, window=window, max_skew=max_skew, clock=clk)
    mon = LinkMonitor(period, miss_threshold)
    out = RunOutput()
    next_tick = tick
    for d in chan.deliveries:
        while next_tick <= min(d.t, t_end):   # no watchdog ticks after the sender stopped
            clk.t = next_tick
            mon.tick(next_tick)
            next_tick += tick
        clk.t = d.t
        res = rx.process(d.raw)
        mon.observe(d.t, res.verdict in ACCEPTED)
        out.outcomes.append((d, res))
    while next_tick <= t_end:
        clk.t = next_tick
        mon.tick(next_tick)
        next_tick += tick
    out.link_events = mon.events
    return out
