import time
from dataclasses import dataclass
from enum import Enum
from typing import Optional
from .frame import parse, Frame, FrameError, BadTag

class Verdict(Enum):
    OK = "ok"                  # next expected frame
    OK_GAP = "ok_gap"          # accepted, but frames were lost before it
    OK_LATE = "ok_late"        # accepted, reordered (arrived late, in window)
    DUPLICATE = "duplicate"    # already seen, inside window
    REPLAY = "replay"          # too old, outside window
    STALE = "stale"            # timestamp too far from receiver clock
    BAD_STRUCTURE = "bad_structure"
    BAD_TAG = "bad_tag"

ACCEPTED = {Verdict.OK, Verdict.OK_GAP, Verdict.OK_LATE}

@dataclass
class Result:
    verdict: Verdict
    frame: Optional[Frame] = None
    missing: int = 0           # frames lost just before this one

class Receiver:
    def __init__(self, key, window=64, max_skew=30, clock=time.time):
        self.key, self.window, self.max_skew, self.clock = key, window, max_skew, clock
        self.mask = (1 << window) - 1
        self.state = {}        # apid -> [highest_seq, bitmap] (bit0 = highest)

    def process(self, raw: bytes) -> Result:
        # 1. Authenticate first. Nothing below runs on an unauthenticated frame.
        try:
            f = parse(self.key, raw)
        except BadTag:
            return Result(Verdict.BAD_TAG)
        except FrameError:
            return Result(Verdict.BAD_STRUCTURE)

        # 2. Freshness
        if abs(self.clock() - f.timestamp) > self.max_skew:
            return Result(Verdict.STALE, f)

        # 3. Sequence tracking (sliding window, as in IPsec anti-replay)
        st = self.state.get(f.apid)
        if st is None:
            self.state[f.apid] = [f.seq, 1]
            return Result(Verdict.OK, f)

        hi, bm = st
        if f.seq > hi:
            d = f.seq - hi
            st[1] = ((bm << d) | 1) & self.mask if d < self.window else 1
            st[0] = f.seq
            return Result(Verdict.OK if d == 1 else Verdict.OK_GAP, f, d - 1)

        d = hi - f.seq
        if d >= self.window:
            return Result(Verdict.REPLAY, f)
        if (bm >> d) & 1:
            return Result(Verdict.DUPLICATE, f)
        st[1] = bm | (1 << d)
        return Result(Verdict.OK_LATE, f)