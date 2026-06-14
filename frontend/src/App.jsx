import { useEffect, useRef, useState, useCallback } from 'react';
import NyxCat from './components/NyxCat.jsx';

// Max events kept in memory for the live feed.
const MAX_EVENTS = 100;
// How long the cat / critical pulse stays in the alert state.
const ALERT_MS = 2000;

// Resolve the WebSocket URL relative to the current host (proxied in dev).
function wsUrl() {
  const proto = window.location.protocol === 'https:' ? 'wss' : 'ws';
  return `${proto}://${window.location.host}/ws/events`;
}

export default function App() {
  const [events, setEvents] = useState([]);
  const [riskScore, setRiskScore] = useState(0);
  const [latestAlert, setLatestAlert] = useState(false);
  const [connected, setConnected] = useState(false);

  const wsRef = useRef(null);
  const alertTimer = useRef(null);

  const triggerAlert = useCallback(() => {
    setLatestAlert(true);
    if (alertTimer.current) clearTimeout(alertTimer.current);
    alertTimer.current = setTimeout(() => setLatestAlert(false), ALERT_MS);
  }, []);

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
        if (event.flagged) triggerAlert();
      };

      ws.onclose = () => {
        setConnected(false);
        if (!closed) {
          reconnectTimer = setTimeout(connect, 1500);
        }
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
  }, [triggerAlert]);

  return (
    <div className="min-h-screen bg-bg text-text font-sans">
      <NyxCat alert={latestAlert} />

      <header className="flex items-center justify-between px-8 py-5 border-b border-border">
        <div>
          <h1 className="text-2xl text-text">NYX</h1>
          <p className="text-xs text-muted tracking-widest uppercase">
            Watching from the dark
          </p>
        </div>
        <div className="flex items-center gap-2 text-xs font-mono">
          <span
            className={`inline-block h-2 w-2 rounded-full ${
              connected ? 'bg-accent' : 'bg-danger'
            }`}
          />
          <span className="text-muted">
            {connected ? 'LIVE' : 'RECONNECTING'}
          </span>
        </div>
      </header>

      <main className="p-8">
        {/* Components (ThreatFeed, RiskGauge, ShapPanel, MitreTag,
            AgentCard, AuditLog) are wired in the next step. The state
            they consume — events, riskScore, latestAlert — is ready here. */}
        <div
          className={`card p-6 ${latestAlert ? 'animate-pulse-once' : ''}`}
        >
          <p className="text-muted text-sm">
            {events.length === 0
              ? 'Idle. Waiting for traffic…'
              : `${events.length} event(s) received. Latest risk: ${riskScore}/100`}
          </p>
        </div>
      </main>
    </div>
  );
}
