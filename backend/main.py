"""Nyx FastAPI app and WebSocket hub.

Wires the full per-event pipeline:
    features -> detector -> explainer -> MITRE mapper -> Gemini -> audit
and broadcasts each processed event to all connected WebSocket clients.

Traffic enters from either the live Scapy Monitor or the synthetic
DemoGenerator; both call the same ``process_flow`` callback.

Run:
    cd backend && uvicorn main:app --reload
"""

from __future__ import annotations

import asyncio
import os
import time
from collections import deque
from typing import Any, Deque, Dict, List, Optional

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from monitor import FEATURE_NAMES, Monitor
from demo import DemoGenerator, ATTACK_PATTERNS
from ml.detector import get_detector, Detection
from ml.explainer import explain as explain_detection
from mitre import map_to_attack
from audit import get_audit_log

try:
    from agent import summarize as gemini_summarize  # type: ignore
    AGENT_AVAILABLE = True
except Exception:  # agent.py optional / Gemini key may be missing
    AGENT_AVAILABLE = False

    def gemini_summarize(*_args, **_kwargs) -> Optional[Dict[str, Any]]:  # type: ignore
        return None


NYX_HOST = os.getenv("NYX_HOST", "0.0.0.0")
NYX_PORT = int(os.getenv("NYX_PORT", "8000"))
NYX_INTERFACE = os.getenv("NYX_INTERFACE") or None
DEMO_MODE = os.getenv("NYX_DEMO", "1") == "1"

MAX_EVENTS = 500  # in-memory ring buffer for /api/events

app = FastAPI(title="Nyx", description="Explainable live anomaly detector")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class ConnectionManager:
    """Tracks connected WebSocket clients and broadcasts events."""

    def __init__(self) -> None:
        self._clients: List[WebSocket] = []
        self._lock = asyncio.Lock()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        async with self._lock:
            self._clients.append(ws)

    async def disconnect(self, ws: WebSocket) -> None:
        async with self._lock:
            if ws in self._clients:
                self._clients.remove(ws)

    async def broadcast(self, message: Dict[str, Any]) -> None:
        async with self._lock:
            clients = list(self._clients)
        dead: List[WebSocket] = []
        for ws in clients:
            try:
                await ws.send_json(message)
            except Exception:
                dead.append(ws)
        if dead:
            async with self._lock:
                for ws in dead:
                    if ws in self._clients:
                        self._clients.remove(ws)

    @property
    def count(self) -> int:
        return len(self._clients)


class Pipeline:
    """Per-event processing pipeline and event store."""

    def __init__(self) -> None:
        self.detector = get_detector()
        self.audit = get_audit_log()
        self.manager = ConnectionManager()
        self.events: Deque[Dict[str, Any]] = deque(maxlen=MAX_EVENTS)
        self.events_by_id: Dict[str, Dict[str, Any]] = {}
        self.loop: Optional[asyncio.AbstractEventLoop] = None
        self.total_processed = 0
        self.total_flagged = 0
        self.started_at = time.time()

    def process_flow(self, features: Dict[str, float]) -> None:
        """Callback for monitor/demo sources. Runs from a worker thread."""
        try:
            event = self._run_pipeline(features)
        except Exception:
            return
        # Hand the broadcast back to the asyncio loop from this worker thread.
        if self.loop is not None:
            asyncio.run_coroutine_threadsafe(
                self.manager.broadcast(event), self.loop
            )

    def _run_pipeline(self, features: Dict[str, float]) -> Dict[str, Any]:
        detection: Detection = self.detector.score(features)
        shap_top = explain_detection(detection)
        mitre = map_to_attack(features)

        gemini: Optional[Dict[str, Any]] = None
        if AGENT_AVAILABLE and detection.flagged:
            try:
                gemini = gemini_summarize(
                    risk=detection.risk,
                    shap_top=shap_top,
                    mitre=mitre,
                )
            except Exception:
                gemini = None

        stored = self.audit.record(
            features=features,
            risk=detection.risk,
            mitre=mitre,
            gemini=gemini,
        )

        event = {
            "event_id": stored["event_id"],
            "timestamp": stored["timestamp"],
            "features": features,
            "risk": detection.risk,
            "flagged": detection.flagged,
            "shap": [{"feature": f, "contribution": c} for f, c in shap_top],
            "mitre": mitre,
            "gemini": gemini,
            "curr_hash": stored["curr_hash"],
        }

        self.events.append(event)
        self.events_by_id[event["event_id"]] = event
        self.total_processed += 1
        if detection.flagged:
            self.total_flagged += 1
        return event


pipeline = Pipeline()

# Traffic sources. Demo is the default; live capture used when NYX_DEMO=0.
demo_source = DemoGenerator(pipeline.process_flow, rate=1.0, attack_probability=0.2)
monitor_source: Optional[Monitor] = None


@app.on_event("startup")
async def _startup() -> None:
    pipeline.loop = asyncio.get_running_loop()
    global monitor_source
    if DEMO_MODE:
        demo_source.start()
    else:
        monitor_source = Monitor(pipeline.process_flow, interface=NYX_INTERFACE)
        if monitor_source.available:
            monitor_source.start()
        else:
            demo_source.start()


@app.on_event("shutdown")
async def _shutdown() -> None:
    demo_source.stop()
    if monitor_source is not None:
        monitor_source.stop()


@app.get("/health")
async def health() -> Dict[str, Any]:
    return {
        "status": "ok",
        "mode": "demo" if DEMO_MODE else "live",
        "agent": AGENT_AVAILABLE,
        "uptime": round(time.time() - pipeline.started_at, 1),
    }


@app.websocket("/ws/events")
async def ws_events(ws: WebSocket) -> None:
    await pipeline.manager.connect(ws)
    try:
        while True:
            # Keep the connection open; clients are receive-only.
            await ws.receive_text()
    except WebSocketDisconnect:
        await pipeline.manager.disconnect(ws)
    except Exception:
        await pipeline.manager.disconnect(ws)


@app.get("/api/events")
async def get_events(limit: int = 100, flagged_only: bool = False) -> Dict[str, Any]:
    items = list(pipeline.events)
    if flagged_only:
        items = [e for e in items if e["flagged"]]
    items = items[-limit:][::-1]  # newest first
    return {"count": len(items), "events": items}


@app.get("/api/events/{event_id}/shap")
async def get_event_shap(event_id: str) -> Dict[str, Any]:
    event = pipeline.events_by_id.get(event_id)
    if event is None:
        raise HTTPException(status_code=404, detail="event not found")
    return {"event_id": event_id, "shap": event["shap"]}


@app.get("/api/audit")
async def get_audit() -> Dict[str, Any]:
    rows = pipeline.audit.all()
    verification = pipeline.audit.verify_chain()
    return {"count": len(rows), "verification": verification, "entries": rows}


@app.post("/api/mitigate/{event_id}")
async def mitigate(event_id: str) -> Dict[str, Any]:
    event = pipeline.events_by_id.get(event_id)
    if event is None:
        raise HTTPException(status_code=404, detail="event not found")

    gemini = event.get("gemini")
    if gemini and gemini.get("mitigations"):
        mitigations = gemini["mitigations"]
    else:
        # Fall back to a generated summary on demand.
        generated = None
        if AGENT_AVAILABLE:
            try:
                generated = gemini_summarize(
                    risk=event["risk"],
                    shap_top=[(s["feature"], s["contribution"]) for s in event["shap"]],
                    mitre=event["mitre"],
                )
            except Exception:
                generated = None
        mitigations = (generated or {}).get("mitigations", [])

    return {"event_id": event_id, "mitigations": mitigations}


@app.post("/api/demo/trigger")
async def demo_trigger(attack: Optional[str] = None) -> Dict[str, Any]:
    if attack is not None and attack not in ATTACK_PATTERNS:
        raise HTTPException(
            status_code=400,
            detail=f"unknown attack '{attack}'. valid: {list(ATTACK_PATTERNS)}",
        )
    if attack is None:
        import random
        attack = random.choice(list(ATTACK_PATTERNS))
    event = demo_source.trigger(attack)
    return {"triggered": attack, "features": event}


@app.get("/api/stats")
async def stats() -> Dict[str, Any]:
    return {
        "total_processed": pipeline.total_processed,
        "total_flagged": pipeline.total_flagged,
        "flag_rate": round(
            pipeline.total_flagged / pipeline.total_processed, 4
        ) if pipeline.total_processed else 0.0,
        "connected_clients": pipeline.manager.count,
        "buffered_events": len(pipeline.events),
        "feature_names": FEATURE_NAMES,
        "uptime": round(time.time() - pipeline.started_at, 1),
    }


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host=NYX_HOST, port=NYX_PORT, reload=True)
