import { useEffect, useRef, useState, useCallback } from 'react';

// Companion cat that floats toward the cursor with a curious lag.
// Props:
//   alert: boolean — when true, eyes turn red, cat does one bounce.

const SIZE = 72;
const HALF = SIZE / 2;
const LERP = 0.12; // ~120ms-feel easing toward the cursor
const BOUNCE_MS = 300;

export default function NyxCat({ alert = false }) {
  // Live cursor target (updated by mousemove, no re-render).
  const target = useRef({ x: window.innerWidth / 2, y: window.innerHeight / 2 });
  // Current rendered position.
  const pos = useRef({ x: target.current.x, y: target.current.y });
  const frame = useRef(null);

  const [render, setRender] = useState({ x: pos.current.x, y: pos.current.y });
  const [facingRight, setFacingRight] = useState(true);
  const [bounce, setBounce] = useState(false);
  const [eyesRed, setEyesRed] = useState(false);

  // Track cursor.
  useEffect(() => {
    const onMove = (e) => {
      target.current = { x: e.clientX, y: e.clientY };
    };
    window.addEventListener('mousemove', onMove);
    return () => window.removeEventListener('mousemove', onMove);
  }, []);

  // Animation loop: ease toward cursor, clamp to viewport, set facing.
  useEffect(() => {
    const tick = () => {
      const t = target.current;
      const p = pos.current;
      const nx = p.x + (t.x - p.x) * LERP;
      const ny = p.y + (t.y - p.y) * LERP;

      const dx = nx - p.x;
      if (Math.abs(dx) > 0.4) {
        setFacingRight((prev) => (dx > 0 ? true : dx < 0 ? false : prev));
      }

      const maxX = window.innerWidth - HALF;
      const maxY = window.innerHeight - HALF;
      const cx = Math.min(Math.max(nx, HALF), maxX);
      const cy = Math.min(Math.max(ny, HALF), maxY);

      pos.current = { x: cx, y: cy };
      setRender({ x: cx, y: cy });
      frame.current = requestAnimationFrame(tick);
    };
    frame.current = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame.current);
  }, []);

  // Alert handling: one bounce + red eyes that fade back after 2s.
  const alertTimer = useRef(null);
  const bounceTimer = useRef(null);
  useEffect(() => {
    if (!alert) return;
    setEyesRed(true);
    setBounce(true);
    if (bounceTimer.current) clearTimeout(bounceTimer.current);
    bounceTimer.current = setTimeout(() => setBounce(false), BOUNCE_MS);
    if (alertTimer.current) clearTimeout(alertTimer.current);
    alertTimer.current = setTimeout(() => setEyesRed(false), 2000);
    return () => {
      if (alertTimer.current) clearTimeout(alertTimer.current);
      if (bounceTimer.current) clearTimeout(bounceTimer.current);
    };
  }, [alert]);

  const eyeColor = eyesRed ? '#ef4444' : '#ffffff';
  const eyeGlow = eyesRed ? '#ef4444' : '#ffffff';

  // Loose halftone halo: deterministic scattered dots in an orbit.
  const haloDots = useCallback(() => {
    const dots = [];
    const count = 9;
    const cx = 36;
    const cy = 32;
    for (let i = 0; i < count; i++) {
      const angle = (i / count) * Math.PI * 2 + (i % 2) * 0.4;
      const radius = 30 + (i % 3) * 4;
      const x = cx + Math.cos(angle) * radius;
      const y = cy + Math.sin(angle) * radius * 0.8;
      const r = 1.4 + (i % 3) * 0.6;
      dots.push(<circle key={i} cx={x} cy={y} r={r} fill="#3b82f6" opacity="0.4" />);
    }
    return dots;
  }, []);

  return (
    <div
      aria-hidden="true"
      style={{
        position: 'fixed',
        left: render.x - HALF,
        top: render.y - HALF,
        width: SIZE,
        height: SIZE,
        zIndex: 9999,
        pointerEvents: 'none',
        transform: `scaleX(${facingRight ? 1 : -1})`,
      }}
    >
      <div className={bounce ? 'animate-cat-bounce' : ''}>
        <div className="animate-bob">
          <svg
            width={SIZE}
            height={SIZE}
            viewBox="0 0 72 72"
            fill="none"
            xmlns="http://www.w3.org/2000/svg"
          >
            {/* Blue halftone dot halo */}
            {haloDots()}

            {/* Soft floating shadow ellipse below body */}
            <ellipse cx="36" cy="64" rx="14" ry="3.5" fill="#000000" opacity="0.35" />

            {/* Spiky head silhouette with 6 rounded ear spikes */}
            <path
              d="M20 30
                 L16 16 L24 24
                 L28 12 L33 23
                 L36 9 L39 23
                 L44 12 L48 24
                 L56 16 L52 30
                 C56 36 54 46 36 47
                 C18 46 16 36 20 30 Z"
              fill="#0a0a0f"
              stroke="#0a0a0f"
              strokeWidth="1"
              strokeLinejoin="round"
            />

            {/* Tiny round body below head */}
            <ellipse cx="36" cy="55" rx="11" ry="9" fill="#0a0a0f" />

            {/* Two glowing eyes */}
            <g style={{ filter: `drop-shadow(0 0 3px ${eyeGlow})` }}>
              <circle cx="30" cy="32" r="2.6" fill={eyeColor} />
              <circle cx="42" cy="32" r="2.6" fill={eyeColor} />
            </g>
          </svg>
        </div>
      </div>
    </div>
  );
}
