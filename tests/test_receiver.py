import pytest
from src.sender import Sender
from src.receiver import Receiver, Verdict as V

KEY = b"k" * 32

class Clock:
    def __init__(self): self.t = 1000.0
    def __call__(self): return self.t

@pytest.fixture
def env():
    clk = Clock()
    return Sender(KEY, 0x12, clk), Receiver(KEY, clock=clk), clk

def test_in_order_all_ok(env):
    s, r, _ = env
    assert all(r.process(s.next(b"x")).verdict == V.OK for _ in range(100))

def test_loss_reports_gap(env):
    s, r, _ = env
    frames = [s.next(b"x") for _ in range(5)]
    r.process(frames[0])
    res = r.process(frames[3])          # frames 1 and 2 lost
    assert res.verdict == V.OK_GAP and res.missing == 2

def test_duplicate_rejected(env):
    s, r, _ = env
    raw = s.next(b"x")
    assert r.process(raw).verdict == V.OK
    assert r.process(raw).verdict == V.DUPLICATE

def test_reordering_accepted_once(env):
    s, r, _ = env
    f = [s.next(b"x") for _ in range(3)]
    r.process(f[0]); r.process(f[2])
    assert r.process(f[1]).verdict == V.OK_LATE
    assert r.process(f[1]).verdict == V.DUPLICATE

def test_old_frame_is_replay(env):
    s, r, _ = env
    first = s.next(b"x")
    r.process(first)
    for _ in range(100):
        r.process(s.next(b"x"))
    assert r.process(first).verdict == V.REPLAY

def test_tampered_frame_does_not_move_window(env):
    s, r, _ = env
    r.process(s.next(b"x"))
    genuine = s.next(b"x")
    forged = bytearray(genuine); forged[8] ^= 0xFF        # corrupt the seq field
    assert r.process(bytes(forged)).verdict == V.BAD_TAG
    assert r.process(genuine).verdict == V.OK             # window not moved: genuine frame still accepted

def test_stale_timestamp_rejected(env):
    s, r, clk = env
    raw = s.next(b"x")
    clk.t += 120
    assert r.process(raw).verdict == V.STALE

def test_garbage_is_structural_error(env):
    _, r, _ = env
    assert r.process(b"\x00" * 40).verdict == V.BAD_STRUCTURE