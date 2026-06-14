// Explainability panel: top SHAP feature attributions for the selected event.
// Props:
//   shap: array of either
//          [["port_diversity", 0.42], ...]  (tuples)
//       or [{ feature, contribution }, ...]  (WebSocket event shape)
//
// Shows the top 3 features and why the event was flagged.

const MAX_ROWS = 3;

const LABELS = {
  port_diversity: 'Port Diversity',
  packet_rate: 'Packet Rate',
  connection_count: 'Connection Count',
  src_bytes: 'Source Bytes',
  dst_bytes: 'Destination Bytes',
  duration: 'Duration',
  protocol: 'Protocol',
};

function labelFor(name) {
  return LABELS[name] || name;
}

// Normalize either input shape into { feature, contribution }.
function normalize(shap) {
  if (!Array.isArray(shap)) return [];
  return shap
    .map((item) => {
      if (Array.isArray(item)) {
        return { feature: item[0], contribution: Number(item[1]) || 0 };
      }
      if (item && typeof item === 'object') {
        return {
          feature: item.feature,
          contribution: Number(item.contribution) || 0,
        };
      }
      return null;
    })
    .filter(Boolean)
    .slice(0, MAX_ROWS);
}

export default function ShapPanel({ shap }) {
  const rows = normalize(shap);

  return (
    <div className="card p-5">
      <h3 className="text-lg text-text mb-4">Why this was flagged</h3>

      {rows.length === 0 ? (
        <p className="text-sm text-muted text-center py-8">
          Select an event to see why it was flagged
        </p>
      ) : (
        <div className="flex flex-col gap-3">
          {rows.map(({ feature, contribution }) => {
            const positive = contribution >= 0;
            const pct = Math.min(Math.abs(contribution) * 100, 100);
            return (
              <div key={feature} className="flex flex-col gap-1">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-sm text-text">
                    {labelFor(feature)}
                  </span>
                  <span className="flex items-center gap-1.5 font-mono text-sm">
                    <span
                      style={{ color: positive ? '#ef4444' : '#22c55e' }}
                    >
                      {positive ? '\u2191' : '\u2193'}
                    </span>
                    <span className="text-muted">
                      {contribution.toFixed(2)}
                    </span>
                  </span>
                </div>

                {/* Contribution bar: full width = 1.0 */}
                <div
                  className="h-2 w-full rounded-md overflow-hidden"
                  style={{ background: '#1e1e2e' }}
                >
                  <div
                    className="h-full rounded-md"
                    style={{
                      width: `${pct}%`,
                      background: '#7c3aed',
                      transition: 'width 300ms ease',
                    }}
                  />
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
