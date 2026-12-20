"""Simulated lossy / hostile link with ground-truth labelling.

The channel works in *virtual time* (no sleeping), so campaigns run in
milliseconds and are fully reproducible from a seed.

Every frame that comes out of the channel is tagged with what REALLY
happened to it (``Kind``). The metrics step later compares this ground
truth with the receiver's verdict to compute detection / false-positive rates.
"""
import random
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional, Sequence, Tuple


class Kind(Enum):
    GENUINE = "genuine"      # untouched original (possibly delayed / reordered)
    DUPLICATE = "duplicate"  # second copy of a genuine frame (link-level dup)
    REPLAY = "replay"        # old genuine frame re-injected by an attacker
    TAMPERED = "tampered"    # bits flipped in transit (replaces the original)


class LossReason(Enum):
    RANDOM = "random_loss"
    OUTAGE = "outage"


@dataclass
class ChannelConfig:
    p_loss: float = 0.0
    p_dup: float = 0.0
    p_replay: float = 0.0        # per sent frame: chance to also inject an old one
    p_tamper: float = 0.0
    p_reorder: float = 0.0       # chance a genuine frame is delayed
    reorder_max_delay: float = 0.5   # seconds, extra delay when reordered
    base_latency: float = 0.01   # seconds
    replay_min_age: float = 1.0  # seconds a frame must be old before replay
    max_bit_flips: int = 3
    outages: Sequence[Tuple[float, float]] = field(default_factory=tuple)  # (start, end)
    seed: int = 0


@dataclass
class Delivery:
    raw: bytes
    t: float                     # virtual delivery time
    kind: Kind
    seq: int                     # sequence number of the ORIGINAL frame


@dataclass
class Lost:
    seq: int
    reason: LossReason


@dataclass
class ChannelResult:
    deliveries: List[Delivery]   # sorted by delivery time
    lost: List[Lost]


def _seq_of(raw: bytes) -> int:
    # header layout (see frame.HDR_FMT): sync(2) ver(1) apid(2) seq(4) ...
    return int.from_bytes(raw[5:9], "big")


class Channel:
    def __init__(self, cfg: ChannelConfig):
        self.cfg = cfg
        self.rng = random.Random(cfg.seed)

    def _in_outage(self, t: float) -> bool:
        return any(a <= t < b for a, b in self.cfg.outages)

    def _tamper(self, raw: bytes) -> bytes:
        bad = bytearray(raw)
        for _ in range(self.rng.randint(1, self.cfg.max_bit_flips)):
            i = self.rng.randrange(len(bad) * 8)
            bad[i // 8] ^= 1 << (i % 8)
        # an even number of flips on the same bit could cancel out: make sure it differs
        if bytes(bad) == raw:
            bad[0] ^= 0x01
        return bytes(bad)

    def transmit(self, frames: Sequence[bytes], t0: float = 0.0,
                 period: float = 1.0) -> ChannelResult:
        """Send ``frames`` at t0, t0+period, ... through the channel."""
        c, rng = self.cfg, self.rng
        out: List[Delivery] = []
        lost: List[Lost] = []
        delivered_genuine: List[Delivery] = []   # candidates for replay

        for i, raw in enumerate(frames):
            t_send = t0 + i * period
            seq = _seq_of(raw)

            if self._in_outage(t_send):
                lost.append(Lost(seq, LossReason.OUTAGE))
                continue
            if rng.random() < c.p_loss:
                lost.append(Lost(seq, LossReason.RANDOM))
                continue

            t_arr = t_send + c.base_latency
            if rng.random() < c.p_tamper:
                out.append(Delivery(self._tamper(raw), t_arr, Kind.TAMPERED, seq))
            else:
                if rng.random() < c.p_reorder:
                    t_arr += rng.uniform(0, c.reorder_max_delay)
                d = Delivery(raw, t_arr, Kind.GENUINE, seq)
                out.append(d)
                delivered_genuine.append(d)
                if rng.random() < c.p_dup:
                    # the copy always arrives after the original -> unambiguous label
                    out.append(Delivery(raw, t_arr + rng.uniform(1e-4, 0.05),
                                        Kind.DUPLICATE, seq))

            # attacker re-injects an old, already-delivered frame
            if rng.random() < c.p_replay:
                t_rep = t_send + c.base_latency
                pool = [d for d in delivered_genuine
                        if d.t < t_rep and t_rep - d.t >= c.replay_min_age]
                if pool and not self._in_outage(t_send):
                    old = rng.choice(pool)
                    out.append(Delivery(old.raw, t_rep + 1e-3, Kind.REPLAY, old.seq))

        out.sort(key=lambda d: d.t)
        return ChannelResult(out, lost)
