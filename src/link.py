"""Link-outage detection (watchdog on authenticated, fresh frames)."""
from dataclasses import dataclass
from enum import Enum
from typing import List, Optional


class LinkState(Enum):
    UP = "up"
    DOWN = "down"


@dataclass
class LinkEvent:
    state: LinkState      # state the link just entered
    t: float              # time the monitor noticed
    last_ok: float        # time of the last accepted frame before the event


class LinkMonitor:
    """Declares the link DOWN when no frame has been *accepted* for
    ``miss_threshold`` expected periods, and UP again on the next accepted frame.

    Only accepted frames refresh the watchdog: replays, duplicates, stale and
    forged frames do not, so an attacker cannot mask an outage.
    """

    def __init__(self, period: float, miss_threshold: int = 5, t_start: float = 0.0):
        self.timeout = period * miss_threshold
        self.state = LinkState.UP
        self.last_ok = t_start
        self.events: List[LinkEvent] = []

    def observe(self, t: float, accepted: bool) -> Optional[LinkEvent]:
        """Call for every frame the receiver processed."""
        if not accepted:
            return None
        ev = None
        if self.state is LinkState.DOWN:
            ev = LinkEvent(LinkState.UP, t, self.last_ok)
            self.events.append(ev)
            self.state = LinkState.UP
        self.last_ok = t
        return ev

    def tick(self, t: float) -> Optional[LinkEvent]:
        """Call periodically (and at end of run) to check the watchdog."""
        if self.state is LinkState.UP and t - self.last_ok > self.timeout:
            self.state = LinkState.DOWN
            ev = LinkEvent(LinkState.DOWN, t, self.last_ok)
            self.events.append(ev)
            return ev
        return None
