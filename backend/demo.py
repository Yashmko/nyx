"""Synthetic traffic generator for demo mode.

Produces flow-level feature dicts matching monitor.FEATURE_NAMES so the rest
of the pipeline behaves identically whether traffic is live or synthetic.
Generates a mix of benign baseline flows and labeled attack patterns
(port scan, brute force, DoS, C2 beacon) for a controlled, reproducible demo.
"""

from __future__ import annotations

import random
import threading
import time
from typing import Callable, Dict, Iterator, Optional

from monitor import FEATURE_NAMES, PROTO_MAP


def _proto(name: str) -> float:
    return float(PROTO_MAP.get(name, 0))


def benign_flow() -> Dict[str, float]:
    """Typical, low-anomaly traffic."""
    duration = round(random.uniform(0.5, 30.0), 4)
    packets = random.randint(5, 200)
    return {
        "duration": duration,
        "protocol": _proto(random.choice(["TCP", "UDP"])),
        "src_bytes": float(random.randint(200, 50_000)),
        "dst_bytes": float(random.randint(200, 80_000)),
        "packet_rate": round(packets / duration, 4) if duration else float(packets),
        "connection_count": float(random.randint(1, 4)),
        "port_diversity": float(random.randint(1, 5)),
    }


def port_scan_flow() -> Dict[str, float]:
    """High port diversity, low bytes per connection -> T1046."""
    duration = round(random.uniform(1.0, 8.0), 4)
    packets = random.randint(200, 1200)
    return {
        "duration": duration,
        "protocol": _proto("TCP"),
        "src_bytes": float(random.randint(40, 600)),
        "dst_bytes": float(random.randint(0, 200)),
        "packet_rate": round(packets / duration, 4) if duration else float(packets),
        "connection_count": float(random.randint(20, 80)),
        "port_diversity": float(random.randint(60, 400)),
    }


def brute_force_flow() -> Dict[str, float]:
    """Many connections to a single service -> T1110."""
    duration = round(random.uniform(5.0, 60.0), 4)
    packets = random.randint(400, 3000)
    return {
        "duration": duration,
        "protocol": _proto("TCP"),
        "src_bytes": float(random.randint(2_000, 40_000)),
        "dst_bytes": float(random.randint(1_000, 20_000)),
        "packet_rate": round(packets / duration, 4) if duration else float(packets),
        "connection_count": float(random.randint(120, 600)),
        "port_diversity": float(random.randint(1, 3)),
    }


def dos_flow() -> Dict[str, float]:
    """Extreme packet rate -> T1498."""
    duration = round(random.uniform(1.0, 10.0), 4)
    packets = random.randint(5000, 50_000)
    return {
        "duration": duration,
        "protocol": _proto(random.choice(["TCP", "UDP"])),
        "src_bytes": float(random.randint(100_000, 2_000_000)),
        "dst_bytes": float(random.randint(0, 5_000)),
        "packet_rate": round(packets / duration, 4) if duration else float(packets),
        "connection_count": float(random.randint(1, 10)),
        "port_diversity": float(random.randint(1, 5)),
    }


def c2_beacon_flow() -> Dict[str, float]:
    """Low-and-slow regular callbacks -> T1071."""
    duration = round(random.uniform(20.0, 120.0), 4)
    packets = random.randint(4, 30)
    return {
        "duration": duration,
        "protocol": _proto("TCP"),
        "src_bytes": float(random.randint(200, 2_000)),
        "dst_bytes": float(random.randint(200, 2_000)),
        "packet_rate": round(packets / duration, 4) if duration else float(packets),
        "connection_count": float(1),
        "port_diversity": float(1),
    }


ATTACK_PATTERNS: Dict[str, Callable[[], Dict[str, float]]] = {
    "port_scan": port_scan_flow,
    "brute_force": brute_force_flow,
    "dos": dos_flow,
    "c2_beacon": c2_beacon_flow,
}


def generate_event(attack: Optional[str] = None) -> Dict[str, float]:
    """Generate one feature dict.

    If ``attack`` is None, returns benign traffic. Otherwise returns the named
    attack pattern. Raises KeyError for unknown attack names.
    """
    if attack is None:
        return benign_flow()
    return ATTACK_PATTERNS[attack]()


def stream(
    rate: float = 1.0,
    attack_probability: float = 0.15,
    seed: Optional[int] = None,
) -> Iterator[Dict[str, float]]:
    """Yield synthetic events forever at roughly ``rate`` events/sec.

    ``attack_probability`` is the chance any given event is an attack pattern
    (chosen uniformly among ATTACK_PATTERNS).
    """
    rng = random.Random(seed)
    interval = 1.0 / rate if rate > 0 else 0.0
    while True:
        if rng.random() < attack_probability:
            attack = rng.choice(list(ATTACK_PATTERNS))
            yield generate_event(attack)
        else:
            yield generate_event(None)
        if interval:
            time.sleep(interval)


class DemoGenerator:
    """Threaded demo source mirroring the Monitor interface."""

    def __init__(
        self,
        on_flow: Callable[[Dict[str, float]], None],
        rate: float = 1.0,
        attack_probability: float = 0.15,
        seed: Optional[int] = None,
    ):
        self._on_flow = on_flow
        self._rate = rate
        self._attack_probability = attack_probability
        self._seed = seed
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def _run(self) -> None:
        for event in stream(self._rate, self._attack_probability, self._seed):
            if self._stop.is_set():
                break
            try:
                self._on_flow(event)
            except Exception:
                pass

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2.0)

    def trigger(self, attack: str) -> Dict[str, float]:
        """Emit a single attack event on demand (for /api/demo/trigger)."""
        event = generate_event(attack)
        self._on_flow(event)
        return event


if __name__ == "__main__":
    count = 0
    for evt in stream(rate=5.0, attack_probability=0.3, seed=42):
        ordered = {k: evt[k] for k in FEATURE_NAMES}
        print(ordered)
        count += 1
        if count >= 20:
            break
