// Circular arc risk gauge. Pure SVG, no charting library.
// Props:
//   riskScore: number 0-100
//
// Geometry: 240° sweep, symmetric about vertical, starting bottom-left
// (150°) sweeping clockwise to bottom-right (390° / 30°).

const SIZE = 200;
const CENTER = SIZE / 2;
const RADIUS = 78;
const STROKE = 14;
const START_ANGLE = 150; // degrees
const SWEEP = 240; // degrees total

function colorFor(score) {
  if (score >= 70) return '#ef4444';
  if (score >= 40) return '#f59e0b';
  return '#22c55e';
}

// Convert polar (degrees, clockwise from +x axis in screen space) to x/y.
function polar(cx, cy, r, angleDeg) {
  const rad = (angleDeg * Math.PI) / 180;
  return { x: cx + r * Math.cos(rad), y: cy + r * Math.sin(rad) };
}

// Build an SVG arc path from startAngle spanning `span` degrees clockwise.
function arcPath(cx, cy, r, startAngle, span) {
  const start = polar(cx, cy, r, startAngle);
  const end = polar(cx, cy, r, startAngle + span);
  const largeArc = span > 180 ? 1 : 0;
  return `M ${start.x} ${start.y} A ${r} ${r} 0 ${largeArc} 1 ${end.x} ${end.y}`;
}

export default function RiskGauge({ riskScore = 0 }) {
  const score = Math.min(Math.max(riskScore, 0), 100);
  const color = colorFor(score);

  // Full background track and the fraction filled by the score.
  const fullPath = arcPath(CENTER, CENTER, RADIUS, START_ANGLE, SWEEP);
  const arcLength = (SWEEP / 360) * 2 * Math.PI * RADIUS;
  const filled = (score / 100) * arcLength;

  // Needle dot position at the current score along the arc.
  const needleAngle = START_ANGLE + (score / 100) * SWEEP;
  const needle = polar(CENTER, CENTER, RADIUS, needleAngle);

  return (
    <div className="card p-5 flex flex-col items-center justify-center">
      <svg width={SIZE} height={SIZE} viewBox={`0 0 ${SIZE} ${SIZE}`}>
        {/* Background arc */}
        <path
          d={fullPath}
          fill="none"
          stroke="#1e1e2e"
          strokeWidth={STROKE}
          strokeLinecap="round"
        />

        {/* Filled arc — animated via stroke-dashoffset transition */}
        <path
          d={fullPath}
          fill="none"
          stroke={color}
          strokeWidth={STROKE}
          strokeLinecap="round"
          strokeDasharray={arcLength}
          strokeDashoffset={arcLength - filled}
          style={{
            transition:
              'stroke-dashoffset 600ms ease, stroke 600ms ease',
          }}
        />

        {/* Needle dot at current position */}
        <circle
          cx={needle.x}
          cy={needle.y}
          r={6}
          fill="#0a0a0f"
          stroke={color}
          strokeWidth={3}
          style={{ transition: 'fill 600ms ease, stroke 600ms ease' }}
        />

        {/* Score number */}
        <text
          x={CENTER}
          y={CENTER + 6}
          textAnchor="middle"
          fontFamily="'JetBrains Mono', monospace"
          fontSize="48"
          fontWeight="700"
          fill={color}
          style={{ transition: 'fill 600ms ease' }}
        >
          {Math.round(score)}
        </text>
      </svg>

      <span className="text-xs text-muted tracking-widest uppercase -mt-2">
        Risk Score
      </span>
    </div>
  );
}
