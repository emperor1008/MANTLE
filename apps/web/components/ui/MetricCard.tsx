import React, { useState } from 'react';

interface MetricCardProps {
  label: string;
  value: string | number;
  subtitle: string;
  accent?: 'jade' | 'success' | 'danger' | 'warning';
  icon?: React.ReactNode;
}

const ACCENT_STYLES = {
  jade: {
    bar: 'bg-jade',
    badge: 'bg-[#EAF5EF] text-evergreen border-[#B8E3C6]',
  },
  success: {
    bar: 'bg-success',
    badge: 'bg-[#E9F6EF] text-[#16593C] border-[#B8E3C6]',
  },
  danger: {
    bar: 'bg-danger',
    badge: 'bg-[#FCECE8] text-[#8E3524] border-[#F0BFB5]',
  },
  warning: {
    bar: 'bg-warning',
    badge: 'bg-[#FDF4E4] text-[#8B5D14] border-[#EED29B]',
  },
};

export const MetricCard: React.FC<MetricCardProps> = ({
  label,
  value,
  subtitle,
  accent = 'jade',
  icon,
}) => {
  const [tilt, setTilt] = useState({ rx: 0, ry: 0 });
  const styles = ACCENT_STYLES[accent];

  const handleMouseMove = (event: React.MouseEvent<HTMLDivElement>) => {
    if (
      typeof window !== 'undefined' &&
      window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
    ) {
      return;
    }
    const rect = event.currentTarget.getBoundingClientRect();
    const x = (event.clientX - rect.left) / rect.width - 0.5;
    const y = (event.clientY - rect.top) / rect.height - 0.5;
    setTilt({ rx: Number((-y * 3).toFixed(2)), ry: Number((x * 3).toFixed(2)) });
  };

  const handleMouseLeave = () => {
    setTilt({ rx: 0, ry: 0 });
  };

  return (
    <div className="mantle-perspective">
      <div
        onMouseMove={handleMouseMove}
        onMouseLeave={handleMouseLeave}
        style={{
          transform: `rotateX(${tilt.rx}deg) rotateY(${tilt.ry}deg) translateZ(0)`,
        }}
        className="mantle-card-3d relative overflow-hidden rounded-2xl border border-border bg-surface p-5 shadow-emerald"
      >
        <div className={`absolute inset-x-0 top-0 h-1 ${styles.bar}`} aria-hidden="true" />
        <div className="flex items-start justify-between gap-3">
          <div>
            <p className="text-xs font-semibold uppercase tracking-wider text-muted">
              {label}
            </p>
            <p className="mt-2 font-mono text-3xl font-bold tabular-nums text-evergreen">
              {value}
            </p>
          </div>
          {icon ? (
            <div
              className={`flex h-10 w-10 items-center justify-center rounded-xl border ${styles.badge}`}
            >
              {icon}
            </div>
          ) : null}
        </div>
        <p className="mt-3 text-xs text-muted">{subtitle}</p>
      </div>
    </div>
  );
};
