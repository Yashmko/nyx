// MITRE ATT&CK mapping for the selected event.
// Props:
//   mitre: {
//     technique_id, technique, tactic_id, tactic, confidence
//   }

function confidenceStyle(confidence) {
  switch ((confidence || '').toLowerCase()) {
    case 'high':
      return { background: '#ef4444', color: '#ffffff', label: 'HIGH' };
    case 'medium':
      return { background: '#f59e0b', color: '#0a0a0f', label: 'MEDIUM' };
    case 'low':
    default:
      return { background: '#1e1e2e', color: '#64748b', label: 'LOW CONFIDENCE' };
  }
}

export default function MitreTag({ mitre }) {
  const hasData = mitre && mitre.technique_id;

  return (
    <div className="card p-5">
      <h3 className="text-lg text-text mb-4">Likely Technique</h3>

      {!hasData ? (
        <p className="text-sm text-muted text-center py-8">
          Select an event to see likely technique
        </p>
      ) : (
        <div className="flex flex-col gap-4">
          {/* Technique badge */}
          <div
            className="flex items-center justify-between gap-3 px-4 py-3 w-full"
            style={{
              background: '#1e1e2e',
              border: '1px solid #7c3aed',
              borderRadius: '12px',
            }}
          >
            <span className="font-mono text-sm text-accent">
              {mitre.technique_id}
            </span>
            <span className="text-sm text-text text-right">
              {mitre.technique}
            </span>
          </div>

          {/* Tactic row */}
          <div className="flex items-center justify-between">
            <div className="flex flex-col">
              <span className="text-xs text-muted uppercase tracking-wide">
                Tactic
              </span>
              <span className="text-sm text-text">{mitre.tactic}</span>
            </div>
            <span className="font-mono text-xs text-muted">
              {mitre.tactic_id}
            </span>
          </div>

          {/* Confidence pill */}
          <div className="flex justify-end">
            {(() => {
              const c = confidenceStyle(mitre.confidence);
              return (
                <span
                  className="text-xs font-semibold uppercase tracking-wider px-3 py-1 rounded-full"
                  style={{ background: c.background, color: c.color }}
                >
                  {c.label}
                </span>
              );
            })()}
          </div>

          {/* Honesty disclaimer */}
          <p className="text-xs text-muted italic">
            Heuristic mapping — starting point only
          </p>
        </div>
      )}
    </div>
  );
}
