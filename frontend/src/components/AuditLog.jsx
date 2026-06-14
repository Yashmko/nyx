import { useState } from 'react';

// Hash-chained audit trail and chain verification status.
// Props:
//   audit: array of entries { event_id, timestamp, risk, mitre,
//                             curr_hash, prev_hash }
//   chainStatus: { intact, count, broken_at, reason }
//   onVerify: async () => void  (re-runs verification)

const MAX_SHOWN = 20;

function riskClasses(risk) {
  if (risk >= 70) return 'bg-danger/15 text-danger';
  if (risk >= 40) return 'bg-warning/15 text-warning';
  return 'bg-emerald-500/15 text-emerald-400';
}

function formatTime(ts) {
  // Accept epoch seconds (number) or an ISO string.
  let d;
  if (typeof ts === 'number') d = new Date(ts * 1000);
  else d = new Date(ts);
  if (Number.isNaN(d.getTime())) return '--:--:--';
  return d.toLocaleTimeString('en-GB', { hour12: false });
}

function hashPreview(hash) {
  if (!hash || typeof hash !== 'string') return '\u2014';
  return `${hash.slice(0, 8)}\u2026`;
}

export default function AuditLog({ audit = [], chainStatus, onVerify }) {
  const [verifying, setVerifying] = useState(false);

  const status = chainStatus || {
    intact: true,
    count: audit.length,
    broken_at: null,
    reason: null,
  };

  // Newest first, capped.
  const shown = [...audit].reverse().slice(0, MAX_SHOWN);

  const handleVerify = async () => {
    if (!onVerify || verifying) return;
    try {
      setVerifying(true);
      await onVerify();
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="card p-5">
      <div className="flex items-center justify-between mb-4">
        <h3 className="text-lg text-text">Audit Trail</h3>
        <button
          type="button"
          onClick={handleVerify}
          disabled={verifying}
          className="text-xs font-mono px-3 py-1.5 rounded-md transition-colors disabled:opacity-50"
          style={{
            border: '1px solid #7c3aed',
            background: 'transparent',
            color: '#e2e8f0',
          }}
        >
          {verifying ? 'Verifying\u2026' : 'Verify Chain'}
        </button>
      </div>

      {/* Chain status bar */}
      <div
        className="px-4 py-3 mb-4"
        style={{ background: '#1e1e2e', borderRadius: '12px' }}
      >
        {status.intact ? (
          <div className="flex items-center gap-2">
            <span className="inline-block h-2 w-2 rounded-full bg-emerald-400" />
            <span className="text-sm text-text">
              Chain intact
              <span className="text-muted">
                {' \u00b7 '}
                {status.count ?? audit.length} events
              </span>
            </span>
          </div>
        ) : (
          <div className="flex flex-col gap-1">
            <div className="flex items-center gap-2">
              <span className="inline-block h-2 w-2 rounded-full bg-danger" />
              <span className="text-sm text-danger font-mono">
                Chain broken at {hashPreview(status.broken_at) === '\u2014'
                  ? status.broken_at
                  : `${String(status.broken_at).slice(0, 8)}\u2026`}
              </span>
            </div>
            {status.reason && (
              <span className="text-xs text-muted italic pl-4">
                {status.reason}
              </span>
            )}
          </div>
        )}
      </div>

      {/* Entries */}
      {shown.length === 0 ? (
        <p className="text-sm text-muted text-center py-8">
          No events recorded yet
        </p>
      ) : (
        <div className="flex flex-col gap-2 max-h-80 overflow-y-auto">
          {shown.map((entry) => {
            const tampered =
              status.broken_at && entry.event_id === status.broken_at;
            return (
              <div
                key={entry.event_id}
                className="flex items-center gap-3 px-3 py-2"
                style={{
                  background: tampered ? 'rgba(239,68,68,0.08)' : 'transparent',
                  borderRadius: '12px',
                }}
              >
                <span className="text-xs font-mono text-muted shrink-0">
                  {formatTime(entry.timestamp)}
                </span>

                <span
                  className={`text-xs font-mono font-bold px-2 py-0.5 rounded-md shrink-0 ${riskClasses(
                    entry.risk
                  )}`}
                >
                  {Math.round(entry.risk)}
                </span>

                <span className="text-sm text-muted truncate flex-1">
                  {entry.mitre?.technique || 'Unknown'}
                </span>

                <span className="text-[10px] font-mono text-muted shrink-0">
                  {hashPreview(entry.curr_hash)}
                </span>

                {tampered && (
                  <span className="flex items-center gap-1 text-xs text-danger shrink-0">
                    <span aria-hidden="true">{'\u26a0'}</span>
                    tampered
                  </span>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
