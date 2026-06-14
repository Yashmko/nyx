"""Live packet capture and flow-level feature extraction.

Reads traffic from a network interface using Scapy, aggregates packets into
short-lived flows keyed by (src, dst, proto, dport), and emits a fixed set of
flow-level features for the anomaly detector.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

try:
    from scapy.all import IP, TCP, UDP, sniff
    from scapy.packet import Packet
    SCAPY_AVAILABLE = True
except Exception:  # pragma: no cover - scapy optional at import time
    SCAPY_AVAILABLE = False
    Packet = object  # type: ignore


# Canonical feature order. Every consumer (detector, explainer, audit) relies
# on this exact ordering.
FEATURE_NAMES: List[str] = [
    "duration",
    "protocol",
    "src_bytes",
    "dst_bytes",
    "packet_rate",
    "connection_count",
    "port_diversity",
]

# Numeric encoding for the protocol feature.
PROTO_MAP: Dict[str, int] = {"TCP": 6, "UDP": 17, "OTHER": 0}

# Flows older than this (seconds since last packet) are flushed and emitted.
FLOW_TIMEOUT = 5.0

FlowKey = Tuple[str, str, str, int]


@dataclass
class FlowState:
    """Mutable accumulator for a single flow."""

    src: str
    dst: str
    proto: str
    dport: int
    first_seen: float
    last_seen: float
    src_bytes: int = 0
    dst_bytes: int = 0
    packet_count: int = 0
    dst_ports: set = field(default_factory=set)
    peers: set = field(default_factory=set)

    def update(self, pkt_len: int, forward: bool, dport: int, peer: str) -> None:
        now = time.time()
        self.last_seen = now
        self.packet_count += 1
        if forward:
            self.src_bytes += pkt_len
        else:
            self.dst_bytes += pkt_len
        self.dst_ports.add(dport)
        self.peers.add(peer)

    def to_features(self) -> Dict[str, float]:
        duration = max(self.last_seen - self.first_seen, 0.0)
        packet_rate = self.packet_count / duration if duration > 0 else float(self.packet_count)
        return {
            "duration": round(duration, 4),
            "protocol": float(PROTO_MAP.get(self.proto, 0)),
            "src_bytes": float(self.src_bytes),
            "dst_bytes": float(self.dst_bytes),
            "packet_rate": round(packet_rate, 4),
            "connection_count": float(len(self.peers)),
            "port_diversity": float(len(self.dst_ports)),
        }


def features_to_vector(features: Dict[str, float]) -> List[float]:
    """Convert a feature dict into an ordered vector for the model."""
    return [float(features[name]) for name in FEATURE_NAMES]


class FlowTracker:
    """Aggregates packets into flows and emits features on flow completion."""

    def __init__(self, on_flow: Callable[[Dict[str, float]], None], timeout: float = FLOW_TIMEOUT):
        self._flows: Dict[FlowKey, FlowState] = {}
        self._on_flow = on_flow
        self._timeout = timeout
        self._lock = threading.Lock()

    def _key(self, src: str, dst: str, proto: str, dport: int) -> FlowKey:
        # Normalize so both directions map to the same flow.
        if (src, dport) <= (dst, dport):
            return (src, dst, proto, dport)
        return (dst, src, proto, dport)

    def process(self, packet: Packet) -> None:
        if not packet.haslayer(IP):
            return

        ip = packet[IP]
        src, dst = ip.src, ip.dst
        pkt_len = int(len(packet))

        if packet.haslayer(TCP):
            proto, dport = "TCP", int(packet[TCP].dport)
        elif packet.haslayer(UDP):
            proto, dport = "UDP", int(packet[UDP].dport)
        else:
            proto, dport = "OTHER", 0

        key = self._key(src, dst, proto, dport)
        now = time.time()

        with self._lock:
            flow = self._flows.get(key)
            if flow is None:
                flow = FlowState(
                    src=src, dst=dst, proto=proto, dport=dport,
                    first_seen=now, last_seen=now,
                )
                self._flows[key] = flow
            forward = src == flow.src
            flow.update(pkt_len, forward, dport, peer=dst if forward else src)
            self._flush_expired(now)

    def _flush_expired(self, now: float) -> None:
        expired = [k for k, f in self._flows.items() if now - f.last_seen > self._timeout]
        for k in expired:
            flow = self._flows.pop(k)
            self._emit(flow)

    def flush_all(self) -> None:
        with self._lock:
            for flow in self._flows.values():
                self._emit(flow)
            self._flows.clear()

    def _emit(self, flow: FlowState) -> None:
        try:
            self._on_flow(flow.to_features())
        except Exception:
            pass


class Monitor:
    """Live capture monitor. Falls back gracefully if Scapy is unavailable."""

    def __init__(
        self,
        on_flow: Callable[[Dict[str, float]], None],
        interface: Optional[str] = None,
        bpf_filter: str = "ip",
    ):
        self.interface = interface
        self.bpf_filter = bpf_filter
        self.tracker = FlowTracker(on_flow)
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    @property
    def available(self) -> bool:
        return SCAPY_AVAILABLE

    def _run(self) -> None:
        sniff(
            iface=self.interface,
            filter=self.bpf_filter,
            prn=self.tracker.process,
            store=False,
            stop_filter=lambda _pkt: self._stop.is_set(),
        )
        self.tracker.flush_all()

    def start(self) -> None:
        if not SCAPY_AVAILABLE:
            raise RuntimeError("Scapy not available; use demo mode instead.")
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2.0)
        self.tracker.flush_all()


if __name__ == "__main__":
    def _print(features: Dict[str, float]) -> None:
        print(features)

    mon = Monitor(_print)
    if not mon.available:
        print("Scapy unavailable. Run demo.py instead.")
    else:
        print("Sniffing... Ctrl+C to stop.")
        try:
            mon.start()
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            mon.stop()
            print("Stopped.")
