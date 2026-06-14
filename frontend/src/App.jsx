import { useEffect, useRef, useState, useCallback } from 'react';
import NyxCat from './components/NyxCat.jsx';
import ThreatFeed from './components/ThreatFeed.jsx';
import RiskGauge from './components/RiskGauge.jsx';
import ShapPanel from './components/ShapPanel.jsx';
import MitreTag from './components/MitreTag.jsx';
import AgentCard from './components/AgentCard.jsx';
import AuditLog from './components/AuditLog.jsx';

// Max events kept in memory for the live feed.
const MAX_EVENTS = 100;
// How long the cat / critical pulse stays in the alert state.
const ALERT_MS = 2000;
// Auto-reconnect delay after a dropped WebSocket.
const RECONNECT_MS = 2000;

// Resolve the WebSocket URL relative to the current host (proxied in dev).
function wsUrl() {
  const proto = window.location.protocol === 'https:' ? 'wss' : 'ws';
  return `${proto}://${window.location.host}/ws/events`;
}

export default function App() {
  const [events, setEvents] = useState([]);
  const [riskScore, setRiskScore] = useState(0);
  const [latestAlert, setLatestAlert] = useState(false);
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [auditList, setAuditList] = useState([]);
  const [chainStatus, setChainStatus] = useState(null);
  const [isVerifying, setIsVerifying] = useState(false);
  const [connected, setConnected] = useState(false);

  const wsRef = useRef(null);
  const alertTimer = useRef(null);

  const triggerAlert = useCallback(() => {
    setLatestAlert(true);
    if (alertTimer.current) clearTimeout(alertTimer.current);
    alertTimer.current = setTimeout(() => setLatestAlert(false), ALERT_MS);
  }, []);

  // ---- Audit fetch ---------------------------------------------------------
  const fetchAudit = useCallback(async () => {
    try {
      const res = await fetch('/api/audit');
      if (!res.ok) return;
      const data = await res.json();
      setAuditList(Array.isArray(data.entries) ? data.entries : []);
      setChainStatus(data.verification ?? null);
    } catch {
      // Backend may not be up yet; leave existing state.
    }
  }, []);

  const handleVerify = useCallback(async () => {
    setIsVerifying(true);
    try {
      await fetchAudit();
    } finally {
      setIsVerifying(false);
    }
  }, [fetchAudit]);

  useEffect(() => {
    fetchAudit();
  }, [fetchAudit]);

  // ---- WebSocket -----------------------------------------------------------
  useEffect(() => {
    let closed = false;
    let reconnectTimer = null;

    const connect = () => {
      const ws = new WebSocket(wsUrl());
      wsRef.current = ws;

      ws.onopen = () => setConnected(true);

      ws.onmessage = (msg) => {
        let event;
        try {
          event = JSON.parse(msg.data);
        } catch {
          return;
        }
        setEvents((prev) => [event, ...prev].slice(0, MAX_EVENTS));
        if (typeof event.risk === 'number') setRiskScore(event.risk);
        if (event.flagged) {
          triggerAlert();
          // Keep the audit trail roughly in sync as flagged events land.
          fetchAudit();
        }
      };

      ws.onclose = () => {
        setConnected(false);
        if (!closed) reconnectTimer = setTimeout(connect, RECONNECT_MS);
      };

      ws.onerror = () => ws.close();
    };

    connect();

    return () => {
      closed = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      if (alertTimer.current) clearTimeout(alertTimer.current);
      if (wsRef.current) wsRef.current.close();
    };
  }, [triggerAlert, fetchAudit]);

  return (
    <div className="h-screen overflow-hidden bg-bg text-text font-sans flex flex-col">
      <NyxCat alert={latestAlert} />

      {/* Top bar */}
      <header className="flex items-center justify-between px-8 py-4 border-b border-border shrink-0">
        <h1 className="text-2xl text-accent">Nyx</h1>

        <div className="flex items-center gap-2 text-xs font-mono">
          <span
            className={`inline-block h-2.5 w-2.5 rounded-full ${
              connected ? 'bg-emerald-400' : 'bg-danger'
            }`}
          />
          <span className="text-muted">
            {connected ? 'connected' : 'disconnected'}
          </span>
        </div>

        <div className="text-xs font-mono text-muted">
          <span className="text-text">{events.length}</span> events monitored
        </div>
      </header>

      {/* Main grid */}
      <main className="flex-1 min-h-0 grid grid-cols-10 gap-4 p-4">
        {/* Left column — 30% */}
        <section className="col-span-3 min-h-0 overflow-y-auto pr-1">
          <ThreatFeed
            events={events}
            selectedId={selectedEvent?.event_id}
            onSelect={setSelectedEvent}
          />
        </section>

        {/* Center column — 40% */}
        <section className="col-span-4 min-h-0 overflow-y-auto flex flex-col gap-4 pr-1">
          <RiskGauge riskScore={riskScore} />
          <ShapPanel shap={selectedEvent?.shap ?? undefined} />
          <MitreTag mitre={selectedEvent?.mitre ?? undefined} />
        </section>

        {/* Right column — 30% */}
        <section className="col-span-3 min-h-0 overflow-y-auto flex flex-col gap-4 pr-1">
          <AgentCard
            gemini={selectedEvent?.gemini ?? undefined}
            selected={!!selectedEvent}
          />
          <AuditLog
            audit={auditList}
            chainStatus={chainStatus}
            onVerify={handleVerify}
          />
        </section>
      </main>
    </div>
  );
}
