import hmac, hashlib, struct
from dataclasses import dataclass

SYNC = b"\xEB\x90"
VERSION = 1
HDR_FMT = ">2sBHIIH"          # sync, version, apid, seq, timestamp, length
HDR_LEN = struct.calcsize(HDR_FMT)   # 15 bytes
TAG_LEN = 16
MAX_PAYLOAD = 1024

class FrameError(Exception):
    """Structurally invalid frame (before any crypto check)."""

class BadTag(FrameError):
    """HMAC verification failed."""

@dataclass
class Frame:
    apid: int
    seq: int
    timestamp: int
    payload: bytes

def _tag(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()[:TAG_LEN]

def build(key: bytes, f: Frame) -> bytes:
    if len(f.payload) > MAX_PAYLOAD:
        raise ValueError("payload too large")
    hdr = struct.pack(HDR_FMT, SYNC, VERSION, f.apid, f.seq,
                      f.timestamp, len(f.payload))
    body = hdr + f.payload
    return body + _tag(key, body)

def parse(key: bytes, raw: bytes) -> Frame:
    """Raises FrameError (structure) or BadTag (HMAC failure)."""
    if len(raw) < HDR_LEN + TAG_LEN:
        raise FrameError("too short")
    sync, ver, apid, seq, ts, ln = struct.unpack(HDR_FMT, raw[:HDR_LEN])
    if sync != SYNC:
        raise FrameError("bad sync")
    if ver != VERSION:
        raise FrameError("bad version")
    if ln > MAX_PAYLOAD or len(raw) != HDR_LEN + ln + TAG_LEN:
        raise FrameError("bad length")
    body, tag = raw[:-TAG_LEN], raw[-TAG_LEN:]
    if not hmac.compare_digest(tag, _tag(key, body)):
        raise BadTag("bad tag")
    return Frame(apid, seq, ts, raw[HDR_LEN:HDR_LEN + ln])