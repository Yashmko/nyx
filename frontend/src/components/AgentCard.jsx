// Gemini analyst summary for the selected event.
// Props:
//   gemini: { summary, severity, mitigations[], analyst_note }
//           - undefined  => no event selected (empty state)
//           - null       => event selected but no Gemini output / no API key
//   selected: optional boolean to disambiguate the two empty states

function severityStyle(severity) {
  switch ((severity || '').toLowerCase()) {
    case 'critical':
      return { background: '#ef4444', color: '#ffffff', label: 'CRITICAL', pulse: true };
    case 'high':
      return { background: '#ef4444', color: '#ffffff', label: 'HIGH', pulse: false };
    case 'medium':
      return { background: '#f59e0b', color: '#0a0a0f', label: 'MEDIUM', pulse: false };
    case 'low':
    default:
      return { background: '#22c55e', color: '#0a0a0f', label: 'LOW', pulse: false };
  }
}

export default function AgentCard({ gemini, selected }) {
  // Treat an explicitly passed `selected` flag first; otherwise infer from prop.
  const isSelected = selected !== undefined ? selected : gemini !== undefined;

  let body;
  if (!isSelected) {
    body = (
      <p className="text-sm text-muted text-center py-8">
        Select an event to see analyst summary
      </p>
    );
  } else if (gemini == null) {
    body = (
      <p className="text-sm text-muted text-center py-8">
        No API key configured — Gemini summary unavailable
      </p>
    );
  } else {
    const sev = severityStyle(gemini.severity);
    const mitigations = Array.isArray(gemini.mitigations)
      ? gemini.mitigations.slice(0, 3)
      : [];
    body = (
      <div className="flex flex-col gap-4">
        {/* Summary */}
        <p className="text-sm text-text leading-relaxed">{gemini.summary}</p>

        {/* Divider */}
        <div style={{ borderTop: '1px solid #1e1e2e' }} />

        {/* Mitigations */}
        {mitigations.length > 0 && (
          <div className="flex flex-col gap-2">
            <span className="text-xs text-muted uppercase tracking-wide">
              What to do
            </span>
            {mitigations.map((item, i) => (
              <div key={i} className="flex items-start gap-2.5">
                <span
                  className="mt-1.5 h-1.5 w-1.5 rounded-full shrink-0"
                  style={{ background: '#7c3aed' }}
                />
                <span className="text-sm text-text">{item}</span>
              </div>
            ))}
          </div>
        )}

        {/* Analyst note */}
        {gemini.analyst_note && (
          <div className="flex flex-col gap-1">
            <span className="text-xs text-muted uppercase tracking-wide">
              Investigate next
            </span>
            <span className="font-mono text-xs text-muted italic">
              {gemini.analyst_note}
            </span>
          </div>
        )}
      </div>
    );
  }

  // Severity badge only shown when we actually have a summary.
  const showBadge = isSelected && gemini != null;
  const sev = showBadge ? severityStyle(gemini.severity) : null;

  return (
    <div className="card p-5">
      <div className="flex items-center justify-between mb-4">
        <h3 className="text-lg text-text">Analyst Summary</h3>
        {showBadge && (
          <span
            className={`text-xs font-semibold uppercase tracking-wider px-3 py-1 rounded-full ${
              sev.pulse ? 'animate-pulse-once' : ''
            }`}
            style={{ background: sev.background, color: sev.color }}
          >
            {sev.label}
          </span>
        )}
      </div>
      {body}
    </div>
  );
}
