import pytest
from src.frame import Frame, build, parse, FrameError

KEY = b"k" * 32

def test_roundtrip():
    f = Frame(apid=0x12, seq=7, timestamp=1000, payload=b"batt=7.4V")
    assert parse(KEY, build(KEY, f)) == f

def test_every_single_bit_flip_is_rejected():
    raw = build(KEY, Frame(1, 1, 1, b"hello"))
    for i in range(len(raw) * 8):
        bad = bytearray(raw)
        bad[i // 8] ^= 1 << (i % 8)
        with pytest.raises(FrameError):
            parse(KEY, bytes(bad))

def test_wrong_key_rejected():
    raw = build(KEY, Frame(1, 1, 1, b"x"))
    with pytest.raises(FrameError):
        parse(b"z" * 32, raw)

def test_truncated_rejected():
    raw = build(KEY, Frame(1, 1, 1, b"hello"))
    with pytest.raises(FrameError):
        parse(KEY, raw[:-1])