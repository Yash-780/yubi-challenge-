import React, { useEffect, useState } from 'react';

interface WaveformStripProps {
  active: boolean;
  scaleMultiplier: number;
  violationSpike: boolean;
}

export const WaveformStrip: React.FC<WaveformStripProps> = ({ active, scaleMultiplier, violationSpike }) => {
  const [phase, setPhase] = useState(0);

  useEffect(() => {
    if (!active) return;
    const id = setInterval(() => {
      setPhase((p) => (p + 0.45) % (Math.PI * 2));
    }, 90);
    return () => clearInterval(id);
  }, [active]);

  const bars = 28;
  return (
    <svg width="168" height="32" viewBox="0 0 168 32" aria-label="Live Voice Stream Telemetry">
      {Array.from({ length: bars }, (_, i) => {
        const norm = active
          ? Math.abs(Math.sin(phase + i * 0.42) * Math.cos(phase * 0.6 + i * 0.21))
          : 0.12;
        const amp = 4 + norm * (14 + Math.min(10, scaleMultiplier));
        const h = Math.min(28, amp);
        const y = (32 - h) / 2;
        const color = violationSpike && i % 3 === 0 ? '#f43f5e' : i > bars - 6 ? '#38bdf8' : '#10b981';
        return (
          <rect
            key={i}
            x={i * 6}
            y={y}
            width={3.5}
            height={h}
            rx={1.5}
            fill={color}
            opacity={active ? 0.88 : 0.35}
          />
        );
      })}
    </svg>
  );
};
