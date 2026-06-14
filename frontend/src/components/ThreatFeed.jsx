import { useEffect, useState } from 'react';

// Live list of suspicious events. Newest at top, max 50 shown.
// Props:
//   events: array of event objects from App.jsx
//   selectedId: event_id of the currently selected event
//   onSelect: (event) => void

const MAX_SHOWN = 50;
const LIVE_WINDOW_MS = 5000;

function riskClasses(risk) {
  if (risk >= 70) return 'bg-danger/15 text-danger animate-pulse-once';
  if (risk >= 40) return 'bg-warning/15 text-warning';
  return 'bg-emerald-500/15 text-emerald-400';
}

function formatTime(ts) {
  // Backend timestamps are epoch seconds (floats).
  const d = new Date((ts || 0) * 1000);
  if (Number.isNaN(d.getTime())) return '--:--:--';
  return d.toLocaleTimeString('en-GB', { hour12: false });
}

function topShap(event) {
  const shap = event.shap;
  if (!Array.isArray(shap) || shap.length === 0) return null;
  const first = shap[0];
  const arrow = (first.contribution ?? 0) >= 0 ? '\u2191' : '\u2193';
  return `${first.feature} ${arrow}`;
}

// Ticks once per second so the LIVE dot can expire without new events.
function useNow(intervalMs = 1000) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), intervalMs);
    return () => clearInterval(id);
  }, [intervalMs]);
  return now;
}

export default function ThreatFeed({ events = [], selectedId, onSelect }) {
  const now = useNow();
  const shown = events.slice(0, MAX_SHOWN);

  return (
    <div className="flex flex-col gap-3">
      <div className="flex items-center justify-between">
        <h3 className="text-lg text-text">Threat Feed</h3>
        <span className="text-xs font-mono text-muted">{shown.length}</span>
      </div>

      {shown.length === 0 && (
        <div className="card p-4 text-sm text-muted">No events yet.</div>
      )}

      <div className="flex flex-col gap-3">
        {shown.map((event) => {
          const isSelected = event.event_id === selectedId;
          const isLive = now - (event.timestamp || 0) * 1000 < LIVE_WINDOW_MS;
          const shap = topShap(event);
          return (
            <button
              key={event.event_id}
              type="button"
              onClick={() => onSelect && onSelect(event)}
              className={`card p-3 text-left w-full animate-slide-in-right transition-colors ${
                isSelected ? 'border-accent' : ''
              }`}
              style={isSelected ? { borderColor: '#7c3aed' } : undefined}
            >
              <div className="flex items-center justify-between mb-1.5">
                <div className="flex items-center gap-2">
                  {isLive && (
                    <span className="inline-block h-2 w-2 rounded-full bg-accent animate-pulse" />
                  )}
                  <span className="text-xs font-mono text-muted">
                    {formatTime(event.timestamp)}
                  </span>
                </div>
                <span
                  className={`text-xs font-mono font-bold px-2 py-0.5 rounded-md ${riskClasses(
                    event.risk
                  )}`}
                >
                  {Math.round(event.risk)}
                </span>
              </div>

              <div className="text-sm text-text truncate">
                {event.mitre?.technique || 'Unknown technique'}
              </div>

              {shap && (
                <div className="text-xs font-mono text-muted mt-0.5 truncate">
                  {shap}
                </div>
              )}
            </button>
          );
        })}
      </div>
    </div>
  );
}
