import time
from .frame import Frame, build

class Sender:
    def __init__(self, key: bytes, apid: int, clock=time.time):
        self.key, self.apid, self.clock = key, apid, clock
        self.seq = 0

    def next(self, payload: bytes) -> bytes:
        f = Frame(self.apid, self.seq, int(self.clock()), payload)
        self.seq = (self.seq + 1) & 0xFFFFFFFF
        return build(self.key, f)